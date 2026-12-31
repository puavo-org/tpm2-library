// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

mod authorize;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::Write,
    path::Path,
};

use crate::{
    error::device_err,
    handle::{Parent, persistent_hierarchy},
};

use anyhow::{Context, Result, anyhow, ensure};
use tpm2_cli::storage_primary_command;
use tpm2_crypto::tpm_make_name;
use tpm2_device::{
    TpmDevice, TpmDeviceError, TpmHmacAuth, TpmHmacSession, TpmPassword, TpmPolicySession,
    TpmSession,
};
use tpm2_policy_language::TpmPolicyError;
use tpm2_protocol::{
    basic::{TpmHandle, TpmInt32, TpmList},
    constant::MAX_HANDLES,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bName, Tpm2bNonce,
        Tpm2bPrivate, Tpm2bPublic, TpmAlgId, TpmCc, TpmHt, TpmRc, TpmRcBase, TpmRcFmt1, TpmRcIndex,
        TpmRh, TpmsContext, TpmsNvPublic, TpmtPublic, TpmtSymDefObject,
    },
    frame::{
        TpmAuthCommands, TpmCreatePrimaryResponse, TpmEvictControlCommand, TpmEvictControlResponse,
        TpmFrame, TpmImportCommand, TpmImportResponse, TpmLoadCommand, TpmPolicySecretCommand,
        TpmPolicySecretResponse, TpmResponse,
    },
};
use tpm2_vtpm::{VtpmCache, VtpmPolicyCommand, VtpmPolicySecretCommand};

/// Interface for reporting progress of long-running TPM operations.
pub trait TaskStateProgress {
    fn start(&self);
    fn stop(&self);
}

#[derive(Clone, PartialEq, Eq)]
pub enum Auth {
    Password(Tpm2bAuth),
    Hmac(Tpm2bAuth),
    Policy(TpmHandle, Option<Tpm2bAuth>),
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::Hmac(_) => f.write_str("Hmac(<redacted>)"),
            Self::Policy(handle, _) => f.debug_tuple("Policy").field(handle).finish(),
        }
    }
}

impl Default for Auth {
    fn default() -> Self {
        Self::Password(Tpm2bAuth::default())
    }
}

pub struct TaskContext<'a> {
    device: Option<&'a mut TpmDevice>,
    state: TaskState,
}

#[derive(Default)]
pub struct TaskState {
    /// The vTPM cache. When `None`, transient handles are physical handles.
    pub cache: Option<VtpmCache>,
    pub progress: Option<Box<dyn TaskStateProgress>>,
    hmac: Option<TpmHmacSession>,
    names: HashMap<TpmHandle, Tpm2bName>,
    /// Temporary policy sessions indexed by their virtual handle.
    pub sessions: HashMap<TpmHandle, TpmPolicySession>,
    /// Maps cached handles to loaded objects in `phys_handles`.
    virt_handles: HashMap<TpmHandle, TpmHandle>,
    /// Transient objects to flush when the task ends.
    phys_handles: HashSet<TpmHandle>,
    /// Authentication values indexed by handle.
    pub auth_map: HashMap<TpmHandle, Auth>,
}

impl<'a> TaskContext<'a> {
    /// Creates a task context and validates cached persistent handles.
    ///
    /// If a TPM device and cache are available, this collects the persistent
    /// Names under the cache lock and drops cached entries that no longer exist
    /// in the TPM or whose public area has changed.
    ///
    /// # Errors
    ///
    /// Returns an error if reading public areas from the TPM fails, computing a
    /// name for a cached key fails, or a cache operation fails.
    pub(crate) fn new(
        mut device: Option<&'a mut TpmDevice>,
        cache_dir: Option<&Path>,
        progress: Option<Box<dyn TaskStateProgress>>,
        auth_map: HashMap<TpmHandle, Auth>,
    ) -> Result<Self> {
        let cache = if let Some(dir) = cache_dir {
            let mut cache = VtpmCache::new(dir, HashMap::new())?;
            if let Some(dev) = device.as_deref_mut() {
                let snapshot = TaskState::fetch_device_names(dev, TpmHt::Persistent)?;
                cache.reconcile_persistent(snapshot)?;
            }
            Some(cache)
        } else {
            None
        };
        let state = TaskState {
            cache,
            progress,
            auth_map,
            ..TaskState::default()
        };
        Ok(Self { device, state })
    }

    pub(crate) fn parts(&mut self) -> Result<(&mut TpmDevice, &mut TaskState)> {
        let device = self
            .device
            .as_deref_mut()
            .ok_or(TpmDeviceError::MissingDevice)?;
        Ok((device, &mut self.state))
    }
}

impl TaskState {
    /// Removes a session from the task's state and flushes it from the TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if the session does not exist or the flush fails.
    pub fn remove_session(&mut self, device: &mut TpmDevice, vhandle: TpmHandle) -> Result<()> {
        let session = self
            .sessions
            .get(&vhandle)
            .ok_or_else(|| anyhow!("handle not found: {vhandle:08x}"))?;
        session.flush(device).map_err(device_err)?;
        self.sessions.remove(&vhandle);
        Ok(())
    }

    /// Tracks a transient handle for automatic cleanup.
    ///
    /// If the handle is already tracked, the new instance (which is presumed
    /// to be active on the TPM) is flushed immediately to prevent a resource leak.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is already being tracked.
    pub fn track(&mut self, device: &mut TpmDevice, phys_handle: TpmHandle) -> Result<()> {
        if !self.phys_handles.insert(phys_handle) {
            device.flush_context(phys_handle).map_err(device_err)?;
            self.untrack(phys_handle);
            return Err(anyhow!("handle already tracked: {phys_handle:08x}"));
        }
        Ok(())
    }

    /// Writes and flushes the handle for a tracked transient object.
    ///
    /// With a vTPM cache, save the context and flush the physical handle before
    /// publishing the virtual handle. Roll back the new record if saving or
    /// delivery fails. Without a cache, leave the object loaded only after its
    /// handle is delivered.
    ///
    /// # Errors
    ///
    /// Returns an error if saving the context, updating the cache, or writing
    /// or flushing the handle fails.
    pub(crate) fn publish_transient(
        &mut self,
        device: &mut TpmDevice,
        writer: &mut dyn Write,
        handle: TpmHandle,
        public: TpmtPublic,
        parent_public: TpmtPublic,
        policy: Vec<VtpmPolicyCommand>,
    ) -> Result<()> {
        let mut write_handle = |handle: TpmHandle| {
            writeln!(writer, "{handle:08x}")?;
            writer.flush()
        };
        if self.cache.is_some() {
            let context = device.save_context(handle).map_err(device_err)?;
            device.flush_context(handle).map_err(device_err)?;
            self.untrack(handle);
            let cache = self.cache.as_mut().expect("cache enabled");
            let vhandle = cache.save_transient(context, public, parent_public, policy)?;
            let result = cache
                .flush()
                .map_err(anyhow::Error::from)
                .and_then(|()| write_handle(vhandle).map_err(anyhow::Error::from));
            if result.is_err()
                && let Err(err) = cache.rollback_transient(vhandle)
            {
                log::error!(
                    "failed to roll back vTPM record {vhandle:08x}: {:#}",
                    anyhow::Error::from(err)
                );
            }
            result
        } else {
            write_handle(handle)?;
            self.untrack(handle);
            Ok(())
        }
    }

    /// Returns the authorization for a handle, or the default empty password.
    #[must_use]
    pub fn auth_for(&self, handle: TpmHandle) -> Auth {
        self.auth_map.get(&handle).cloned().unwrap_or_default()
    }

    /// Removes a handle from the live handle tracking list.
    pub fn untrack(&mut self, handle: TpmHandle) {
        self.phys_handles.remove(&handle);
        self.names.remove(&handle);
        self.virt_handles.retain(|_, v| *v != handle);
    }

    /// Refreshes the cache by checking validity of the keys.
    ///
    /// # Errors
    ///
    /// Returns an error if a TPM context load or flush fails, or if removing a
    /// stale entry from the cache fails.
    pub fn refresh_cache(&mut self, device: &mut TpmDevice) -> Result<()> {
        let Some(cache) = &self.cache else {
            return Ok(());
        };
        let mut handles: Vec<_> = cache
            .key_iter()
            .map(|(handle, _)| handle)
            .filter(|handle| TpmHt::from_handle(handle.value()) == Some(TpmHt::Transient))
            .collect();
        let mut first_error = None;

        handles.retain(|&vhandle| {
            let Some(key) = self
                .cache
                .as_ref()
                .and_then(|cache| cache.find_by_handle(vhandle))
            else {
                return false;
            };
            match self.refresh_key(device, vhandle, key.context().clone()) {
                Ok(valid) => !valid,
                Err(e) => {
                    log::warn!("{vhandle:08x}: {e:#}");
                    first_error.get_or_insert(e);
                    false
                }
            }
        });

        if let Some(cache) = &mut self.cache {
            for (vhandle, result) in cache.remove_many(handles) {
                if let Err(e) = result {
                    log::error!("{vhandle:08x}: {e}");
                    first_error.get_or_insert_with(|| e.into());
                }
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    pub(crate) fn resolve_parent<T: Default>(
        &mut self,
        device: &mut TpmDevice,
        parent: Parent,
        command: TpmCc,
        prepare: impl FnOnce(&TpmtPublic) -> T,
    ) -> Result<(TpmHandle, T, Auth)> {
        match parent {
            Parent::Hierarchy(hierarchy) => {
                let hierarchy_handle = parent.handle();
                let cmd = storage_primary_command(hierarchy);
                let auth = self.auth_for(hierarchy_handle);
                let resp = self.execute(device, &cmd, Some(&auth))?;
                let [handle] = resp.unmarshal::<TpmCreatePrimaryResponse>()?.handles;
                self.track(device, handle)?;
                // A generated hierarchy parent has no cache entry.
                Ok((handle, T::default(), Auth::default()))
            }
            Parent::Object(handle) => {
                self.resolve_auth_with(device, handle.into(), command, |public| Ok(prepare(public)))
            }
        }
    }

    /// Resolves authorization for a given object.
    ///
    /// # Errors
    ///
    /// Returns an error if reading the policy fails, a TPM command fails, or a
    /// policy session cannot be created or run.
    pub fn resolve_auth(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
        command: TpmCc,
    ) -> Result<(TpmHandle, TpmAlgId, Auth)> {
        self.resolve_auth_with(device, handle, command, |public| Ok(public.name_alg))
    }

    pub(crate) fn resolve_auth_with<T>(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
        command: TpmCc,
        prepare: impl FnOnce(&TpmtPublic) -> Result<T>,
    ) -> Result<(TpmHandle, T, Auth)> {
        let mut auth = self.auth_map.get(&handle).cloned();
        let hmac = matches!(auth, Some(Auth::Hmac(_)));
        let (Some(cache), Some(TpmHt::Transient)) =
            (&self.cache, TpmHt::from_handle(handle.value()))
        else {
            let phys_handle = self.load_key_by_handle(device, handle)?;
            let (public, name) = device.read_public(phys_handle).map_err(device_err)?;
            if hmac {
                self.remember_object_name(phys_handle, &public, name)?;
            }
            return Ok((phys_handle, prepare(&public)?, auth.unwrap_or_default()));
        };

        let key = cache
            .find_by_handle(handle)
            .ok_or_else(|| anyhow!("handle not found: {handle:08x}"))?;
        let public = key.public();
        let prepared = prepare(public)?;
        let name_alg = public.name_alg;
        // PolicyAuthValue uses the supplied secret in the policy session's
        // HMAC. It must not select a separate password or HMAC session.
        let requires_auth = key
            .policy()
            .iter()
            .any(|step| step.cc() == TpmCc::PolicyAuthValue)
            && !public
                .object_attributes
                .contains(tpm2_protocol::data::TpmaObject::USER_WITH_AUTH);
        let policy_auth = if requires_auth {
            match auth.take() {
                Some(Auth::Password(value) | Auth::Hmac(value)) => Some(value),
                _ => {
                    return Err(anyhow!(
                        "authvalue() requires authorization for {handle:08x}"
                    ));
                }
            }
        } else {
            None
        };
        let name = (hmac || requires_auth)
            .then(|| tpm_make_name(public))
            .transpose()?;
        let policy = if auth.is_none() {
            key.policy().to_vec()
        } else {
            Vec::new()
        };

        let phys_handle = self.load_key_by_handle(device, handle)?;
        if let Some(name) = name {
            self.names.insert(phys_handle, name);
        }
        if let Some(auth) = auth {
            return Ok((phys_handle, prepared, auth));
        }

        if !policy.is_empty() {
            let session = TpmPolicySession::builder()
                .with_auth_hash(name_alg)
                .open(device)
                .map_err(device_err)?;
            let vhandle = session.handle();
            if self.sessions.contains_key(&vhandle) {
                self.remove_session(device, vhandle)?;
                return Err(anyhow!("session already tracked: {vhandle:08x}"));
            }
            let result = self.run_policy(device, &session, &policy, command);
            self.sessions.insert(vhandle, session);
            if let Err(e) = result {
                if let Err(err) = self.remove_session(device, vhandle) {
                    log::error!("failed to flush policy session {vhandle:08x}: {err:#}");
                }
                return Err(e);
            }
            return Ok((phys_handle, prepared, Auth::Policy(vhandle, policy_auth)));
        }

        Ok((phys_handle, prepared, Auth::default()))
    }

    /// Import a duplicate and pair the resulting private area with its public area.
    pub(crate) fn import_key(
        &mut self,
        device: &mut TpmDevice,
        parent_handle: TpmHandle,
        object_public: Tpm2bPublic,
        duplicate: Tpm2bPrivate,
        in_sym_seed: &Tpm2bEncryptedSecret,
        auth: &Auth,
    ) -> Result<TpmLoadCommand> {
        let import_cmd = TpmImportCommand {
            encryption_key: Tpm2bData::default(),
            object_public,
            duplicate,
            in_sym_seed: *in_sym_seed,
            symmetric_alg: TpmtSymDefObject::default(),
            handles: [parent_handle],
        };

        let response = self.execute(device, &import_cmd, Some(auth))?;
        Ok(TpmLoadCommand {
            handles: import_cmd.handles,
            in_public: import_cmd.object_public,
            in_private: response.unmarshal::<TpmImportResponse>()?.out_private,
        })
    }

    /// Loads a TPM context from a handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the target handle cannot be found, the context load
    /// fails, or the loaded handle is already tracked.
    pub fn load_key_by_handle(
        &mut self,
        device: &mut TpmDevice,
        target: TpmHandle,
    ) -> Result<TpmHandle> {
        if let Some(&phandle) = self.virt_handles.get(&target) {
            return Ok(phandle);
        }

        if TpmHt::from_handle(target.value()) == Some(TpmHt::Persistent) {
            return Ok(target);
        }

        let Some(cache) = &self.cache else {
            return Ok(target);
        };

        let key = cache
            .find_by_handle(target)
            .ok_or_else(|| anyhow!("handle not found: {target:08x}"))?;
        let loaded_phandle = device
            .load_context(key.context().clone())
            .map_err(device_err)?;
        self.track(device, loaded_phandle)?;
        self.virt_handles.insert(target, loaded_phandle);
        Ok(loaded_phandle)
    }

    fn device_name(
        handle: TpmHandle,
        response: Result<(TpmtPublic, Tpm2bName), TpmDeviceError>,
    ) -> Result<Option<Tpm2bName>> {
        let (public, name) = match response {
            Ok(object) => object,
            Err(err) if err.is_missing_handle() => return Ok(None),
            Err(err) => {
                return Err(device_err(err))
                    .with_context(|| format!("reading public area of {handle:08x}"));
            }
        };
        if TpmHt::from_handle(handle.value()) == Some(TpmHt::Persistent) {
            ensure!(
                tpm_make_name(&public)? == name,
                "object Name mismatch: {handle:08x}"
            );
        }
        Ok(Some(name))
    }

    /// Takes a snapshot for cache reconciliation or reverse Name lookup.
    /// Skip vanished handles, but never return a partial map on a read error.
    fn fetch_device_names(
        device: &mut TpmDevice,
        class: TpmHt,
    ) -> Result<HashMap<TpmHandle, Tpm2bName>> {
        let handles = device.fetch_handles(class).map_err(device_err)?;
        let mut names = HashMap::with_capacity(handles.len());
        for handle in handles {
            if let Some(name) = Self::device_name(handle, device.read_public(handle))? {
                names.insert(handle, name);
            }
        }
        Ok(names)
    }

    /// Resolve a policy object once, failing if it is absent. A transient
    /// handle in a cache never refers to a physical slot with the same number.
    /// Persistent Names always come from the live TPM.
    pub(crate) fn resolve_object_name(
        &self,
        device: &mut TpmDevice,
        handle: TpmHandle,
    ) -> Result<Option<Tpm2bName>> {
        let class = TpmHt::from_handle(handle.value());
        let name = match (&self.cache, class) {
            (Some(cache), Some(TpmHt::Transient)) => cache.cached_name(handle).copied(),
            (_, Some(TpmHt::Transient | TpmHt::Persistent)) => match device.read_public(handle) {
                Err(TpmDeviceError::TpmRc(TpmRc::Fmt1(TpmRcFmt1 {
                    base: TpmRcBase::Value,
                    index: Some(TpmRcIndex::Handle(1)),
                }))) if class == Some(TpmHt::Transient) => None,
                response => Self::device_name(handle, response)?,
            },
            _ => return Ok(None),
        };
        let name = name
            .ok_or(TpmPolicyError::MissingName(handle.value()))
            .context("policy")?;
        Ok(Some(name))
    }

    /// Resolves an object Name to its virtual or physical handle.
    ///
    /// Prefers `hint` if its Name is already known to match. Without a vTPM
    /// cache, searches the hinted handle's class first.
    ///
    /// # Errors
    ///
    /// Returns an error if enumeration fails or the name cannot be found.
    fn resolve_handle_by_name(
        &self,
        device: &mut TpmDevice,
        name: &Tpm2bName,
        hint: TpmHandle,
    ) -> Result<TpmHandle> {
        if let Some(cache) = &self.cache {
            if cache.has_handle_with_name(hint, name) {
                return Ok(hint);
            }
            if let Some(handle) = cache.handle_by_name(name) {
                return Ok(handle);
            }
        } else {
            let classes = if TpmHt::from_handle(hint.value()) == Some(TpmHt::Transient) {
                [TpmHt::Transient, TpmHt::Persistent]
            } else {
                [TpmHt::Persistent, TpmHt::Transient]
            };
            for class in classes {
                let names = Self::fetch_device_names(device, class)?;
                if names.get(&hint) == Some(name) {
                    return Ok(hint);
                }
                if let Some(handle) = names
                    .into_iter()
                    .filter_map(|(handle, found)| (found == *name).then_some(handle))
                    .min()
                {
                    return Ok(handle);
                }
            }
        }

        Err(anyhow!(
            "handle name not found: {}",
            hex::encode(name.as_ref())
        ))
    }

    /// Executes a TPM command with an optional authorization.
    ///
    /// # Errors
    ///
    /// Returns an error if a referenced session handle is missing, building an
    /// auth session fails, or the TPM transmission fails.
    pub fn execute<'device, C: TpmFrame + AsRef<[TpmHandle]>>(
        &mut self,
        device: &'device mut TpmDevice,
        command: &C,
        auth: Option<&Auth>,
    ) -> Result<&'device TpmResponse> {
        if let Some(p) = &self.progress {
            p.start();
        }

        let result = match auth {
            Some(Auth::Policy(vhandle, None)) => self
                .sessions
                .get_mut(vhandle)
                .ok_or_else(|| anyhow!("handle not found: {vhandle:08x}"))
                .and_then(|session| {
                    device
                        .transmit_authorized(command, session)
                        .map_err(device_err)
                }),
            Some(Auth::Policy(handle, Some(value))) => {
                self.execute_hmac(device, command, value, Some(*handle))
            }
            Some(Auth::Hmac(value)) => self.execute_hmac(device, command, value, None),
            Some(Auth::Password(password)) => device
                .transmit_authorized(command, &mut TpmPassword(password.as_ref()))
                .map_err(device_err),
            None => device.transmit(command, &[]).map_err(device_err),
        };

        if let Some(p) = &self.progress {
            p.stop();
        }

        result
    }

    fn execute_hmac<'device>(
        &mut self,
        device: &'device mut TpmDevice,
        command: &(impl TpmFrame + AsRef<[TpmHandle]>),
        auth_value: &Tpm2bAuth,
        policy: Option<TpmHandle>,
    ) -> Result<&'device TpmResponse> {
        let mut names = TpmList::<Tpm2bName, MAX_HANDLES>::new();
        for &handle in command.as_ref() {
            let name = if let Some(&name) = self.names.get(&handle) {
                name
            } else if matches!(
                TpmHt::from_handle(handle.value()),
                Some(TpmHt::Transient | TpmHt::Persistent)
            ) {
                let (public, name) = device.read_public(handle).map_err(device_err)?;
                self.remember_object_name(handle, &public, name)?;
                name
            } else {
                continue;
            };
            names.try_push(name)?;
        }
        let input = TpmHmacAuth {
            auth_value,
            names: &names,
        };
        if let Some(handle) = policy {
            let session = self
                .sessions
                .get_mut(&handle)
                .ok_or_else(|| anyhow!("handle not found: {handle:08x}"))?;
            device.transmit_authorized_with(command, session, &input)
        } else {
            let session = self.hmac_session(device)?;
            device.transmit_authorized_with(command, session, &input)
        }
        .map_err(device_err)
    }

    pub(crate) fn hmac_session(&mut self, device: &mut TpmDevice) -> Result<&mut TpmHmacSession> {
        Ok(match &mut self.hmac {
            Some(session) => session,
            slot @ None => slot.insert(TpmHmacSession::builder().open(device).map_err(device_err)?),
        })
    }

    pub(crate) fn remember_object_name(
        &mut self,
        handle: TpmHandle,
        public: &TpmtPublic,
        name: Tpm2bName,
    ) -> Result<()> {
        if tpm_make_name(public)? != name {
            return Err(anyhow!("object Name mismatch: {handle:08x}"));
        }
        self.names.insert(handle, name);
        Ok(())
    }

    pub(crate) fn read_nv_public(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
    ) -> Result<TpmsNvPublic> {
        let (public, name) = self.verified_nv_public(device, handle)?;
        self.names.insert(handle, name);
        Ok(public)
    }

    pub(crate) fn verified_nv_public(
        &self,
        device: &mut TpmDevice,
        handle: TpmHandle,
    ) -> Result<(TpmsNvPublic, Tpm2bName)> {
        if let Some(p) = &self.progress {
            p.start();
        }
        let result = device.read_nv_public(handle).map_err(device_err);
        if let Some(p) = &self.progress {
            p.stop();
        }
        result
    }

    /// Evicts a persistent object or makes a transient object persistent.
    ///
    /// # Errors
    ///
    /// Returns an error if `persistent_handle` is not a persistent handle, the
    /// transmission fails or the TPM returns an unexpected response.
    pub fn evict_control(
        &mut self,
        device: &mut TpmDevice,
        object_to_evict: TpmHandle,
        persistent_handle: TpmHandle,
    ) -> Result<()> {
        let auth_handle = persistent_hierarchy(persistent_handle)
            .ok_or_else(|| anyhow!("expected a persistent handle: {persistent_handle:08x}"))?
            .value()
            .into();

        let auth = self.auth_for(auth_handle);

        let cmd = TpmEvictControlCommand {
            persistent_handle,
            handles: [auth_handle, object_to_evict],
        };

        let resp = self.execute(device, &cmd, Some(&auth))?;
        resp.unmarshal::<TpmEvictControlResponse>()?;
        self.names.remove(&persistent_handle);
        Ok(())
    }

    fn refresh_key(
        &mut self,
        device: &mut TpmDevice,
        vhandle: TpmHandle,
        context: TpmsContext,
    ) -> Result<bool> {
        match device.load_context(context) {
            Ok(handle) => {
                self.track(device, handle)?;
                device.flush_context(handle).map_err(device_err)?;
                self.untrack(handle);
                Ok(true)
            }
            Err(TpmDeviceError::TpmRc(rc))
                if matches!(
                    rc.base(),
                    TpmRcBase::ReferenceH0
                        | TpmRcBase::Integrity
                        | TpmRcBase::Hierarchy
                        | TpmRcBase::Value
                        | TpmRcBase::Handle
                ) =>
            {
                log::debug!("{vhandle:08x}: {rc}");
                Ok(false)
            }
            Err(e) => Err(device_err(e)),
        }
    }

    pub(crate) fn run_policy(
        &mut self,
        device: &mut TpmDevice,
        session: &TpmPolicySession,
        policy: &[VtpmPolicyCommand],
        command: TpmCc,
    ) -> Result<()> {
        // Reject NV secrets before either branch replay or the empty-password path.
        for step in policy {
            if let VtpmPolicyCommand::Secret(secret) = step
                && TpmHt::from_handle(secret.object_handle_hint.value()) == Some(TpmHt::NvIndex)
            {
                return Err(anyhow!(
                    "tpm2sh cannot authorize PolicySecret with NV index {:08x}",
                    secret.object_handle_hint
                ));
            }
        }
        let policy = authorize::run_paths(device, session, policy, command)?;
        for cmd in policy {
            if let VtpmPolicyCommand::Secret(secret) = cmd {
                self.run_policy_secret(device, session.handle(), secret)?;
            } else {
                session
                    .run(device, [(cmd.to_command()?, TpmAuthCommands::new())])
                    .map_err(device_err)?;
            }
        }
        Ok(())
    }

    fn run_policy_secret(
        &mut self,
        device: &mut TpmDevice,
        session: TpmHandle,
        vtpm_secret_cmd: &VtpmPolicySecretCommand,
    ) -> Result<()> {
        let name = vtpm_secret_cmd.object_name;
        let hint = vtpm_secret_cmd.object_handle_hint;
        let (live_handle, auth) = if TpmHt::from_handle(hint.value()) == Some(TpmHt::Permanent) {
            anyhow::ensure!(
                matches!(
                    TpmRh::try_from(hint.value()),
                    Ok(TpmRh::Owner | TpmRh::Endorsement | TpmRh::Platform | TpmRh::Lockout)
                ) && name.as_ref() == hint.as_bytes(),
                "invalid PolicySecret hierarchy Name"
            );
            (hint, self.auth_for(hint))
        } else if name.is_empty() {
            if self.auth_map.contains_key(&hint) {
                return Err(anyhow!(
                    "PolicySecret requires a Name for explicit authorization"
                ));
            }
            log::warn!("PolicySecret uses handle hint {hint:08x} without an object Name");
            (hint, Auth::default())
        } else {
            let vhandle = self.resolve_handle_by_name(device, &name, hint)?;
            let handle = self.load_key_by_handle(device, vhandle)?;
            if vhandle == hint && self.cache.is_some() {
                // The hint matched metadata, which may no longer describe the
                // live object. Check it before using handle-specific auth.
                let (public, live_name) = device.read_public(handle).map_err(device_err)?;
                anyhow::ensure!(live_name == name, "object Name mismatch: {handle:08x}");
                self.remember_object_name(handle, &public, live_name)?;
            } else {
                self.names.insert(handle, name);
            }
            (handle, self.auth_for(vhandle))
        };

        let tpm_cmd = TpmPolicySecretCommand {
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: vtpm_secret_cmd.policy_ref,
            expiration: TpmInt32::new(0),
            handles: [live_handle, session],
        };
        self.execute(device, &tpm_cmd, Some(&auth))?
            .unmarshal::<TpmPolicySecretResponse>()?;
        Ok(())
    }
}

impl Drop for TaskContext<'_> {
    fn drop(&mut self) {
        let Some(dev) = self.device.as_deref_mut() else {
            return;
        };
        for handle in self.state.phys_handles.drain() {
            if let Err(err) = dev.flush_context(handle) {
                log::error!("{handle}: {err}");
            }
        }
        if let Some(session) = &self.state.hmac
            && let Err(e) = session.flush(dev)
        {
            log::error!("{:08x}: {e}", session.handle());
        }
        for session in self.state.sessions.values() {
            if let Err(e) = session.flush(dev) {
                log::error!("{:08x}: {e}", session.handle());
            }
        }
    }
}
