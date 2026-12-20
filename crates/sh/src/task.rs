// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

mod authorize;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::Path,
};

use crate::{command::common::fetch_device_names, error::device_err};

use anyhow::{Result, anyhow};
use tpm2_crypto::tpm_make_name;
use tpm2_device::{
    TpmDevice, TpmDeviceError, TpmHmacAuth, TpmHmacSession, TpmPassword, TpmPolicySession,
    TpmSession,
};
use tpm2_protocol::{
    TpmWriter,
    basic::{TpmHandle, TpmInt32, TpmList},
    constant::{MAX_HANDLES, TPM_MAX_COMMAND_SIZE},
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bName, Tpm2bNonce,
        Tpm2bNvPublic, Tpm2bPrivate, Tpm2bPublic, TpmAlgId, TpmCc, TpmHt, TpmRcBase, TpmRh, TpmSt,
        TpmsContext, TpmtPublic, TpmtSymDefObject,
    },
    frame::{
        TpmAuthCommands, TpmCommand as TpmCommandFrame, TpmCommandValue as TpmCommand,
        TpmEvictControlCommand, TpmEvictControlResponse, TpmFrame, TpmImportCommand,
        TpmImportResponse, TpmNvReadPublicCommand, TpmNvReadPublicResponse, TpmPolicySecretCommand,
        TpmPolicySecretResponse, TpmResponse,
    },
};
use tpm2_tpmkey::{TpmKeyAuthPolicy, TpmKeyPolicyCommand};
use tpm2_vtpm::{VtpmCache, VtpmPolicyCommand, VtpmPolicySecretCommand};
use zeroize::{Zeroize, Zeroizing};

/// Interface for reporting progress of long-running TPM operations.
pub trait TaskStateProgress {
    fn start(&self);
    fn stop(&self);
}

#[derive(Clone, PartialEq, Eq)]
pub enum Auth {
    Password(Tpm2bAuth),
    Hmac(Tpm2bAuth),
    Policy(TpmHandle),
}

impl Drop for Auth {
    fn drop(&mut self) {
        match self {
            Self::Password(value) | Self::Hmac(value) => value.as_mut().zeroize(),
            Self::Policy(_) => {}
        }
    }
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::Hmac(_) => f.write_str("Hmac(<redacted>)"),
            Self::Policy(handle) => f.debug_tuple("Policy").field(handle).finish(),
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
    state: TaskState<'a>,
}

#[derive(Default)]
pub struct TaskState<'a> {
    /// The vTPM cache. When `None`, transient handles are physical handles.
    pub cache: Option<VtpmCache<'a>>,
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
    /// If a TPM device is available, this scans persistent entries in the vTPM
    /// cache and drops those that no longer exist in the TPM or whose public
    /// area has changed.
    ///
    /// # Errors
    ///
    /// Returns an error if reading public areas from the TPM fails, computing a
    /// name for a cached key fails, or a cache operation fails.
    pub(crate) fn new(
        mut device: Option<&'a mut TpmDevice>,
        cache_dir: Option<&'a Path>,
        progress: Option<Box<dyn TaskStateProgress>>,
        auth_map: HashMap<TpmHandle, Auth>,
    ) -> Result<Self> {
        let cache = match (cache_dir, device.as_deref_mut()) {
            (Some(dir), Some(dev)) => {
                let names = fetch_device_names(dev, TpmHt::Persistent)?;
                Some(VtpmCache::from_snapshot(dir, names)?)
            }
            (Some(dir), None) => Some(VtpmCache::new(dir, HashMap::new())?),
            (None, _) => None,
        };
        let state = TaskState {
            cache,
            progress,
            auth_map,
            ..TaskState::default()
        };
        Ok(Self { device, state })
    }

    pub(crate) fn parts(&mut self) -> Result<(&mut TpmDevice, &mut TaskState<'a>)> {
        let device = self
            .device
            .as_deref_mut()
            .ok_or(TpmDeviceError::MissingDevice)?;
        Ok((device, &mut self.state))
    }
}

impl TaskState<'_> {
    /// Removes a session from the task's state and flushes it from the TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if the session does not exist or the flush fails.
    pub fn remove_session(&mut self, device: &mut TpmDevice, vhandle: TpmHandle) -> Result<()> {
        let session = self
            .sessions
            .remove(&vhandle)
            .ok_or_else(|| anyhow!("handle not found: {vhandle:08x}"))?;
        session.flush(device).map_err(device_err)?;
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
            let _ = device.flush_context(phys_handle);
            return Err(anyhow!("handle already tracked: {phys_handle}"));
        }
        Ok(())
    }

    /// Publishes a tracked transient object and returns the handle that refers
    /// to it.
    ///
    /// With a vTPM cache, the object context is saved to the cache and the
    /// virtual handle is returned. Without a cache, the object is untracked so
    /// that it stays loaded and its physical handle is returned.
    ///
    /// # Errors
    ///
    /// Returns an error if saving the context or a cache operation fails.
    pub fn save_transient(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
        public: TpmtPublic,
        parent_public: TpmtPublic,
        policy: Vec<VtpmPolicyCommand>,
    ) -> Result<TpmHandle> {
        let Some(cache) = self.cache.as_mut() else {
            self.untrack(handle);
            return Ok(handle);
        };
        let context = device.save_context(handle).map_err(device_err)?;
        let handle = cache.save_transient(context, public, parent_public, policy)?;
        cache.flush()?;
        Ok(handle)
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
        let Some(cache) = self.cache.as_mut() else {
            return Ok(());
        };
        let mut first_error: Option<anyhow::Error> = None;
        let mut handles_to_remove = Vec::new();

        for (vhandle, key) in cache.key_iter() {
            if TpmHt::from_handle(vhandle.value()) == Some(TpmHt::Persistent) {
                continue;
            }
            match Self::refresh_key(device, vhandle, key.context().clone()) {
                Ok(true) => (),
                Ok(false) => handles_to_remove.push(vhandle),
                Err(e) => {
                    log::warn!("{vhandle:08x}: {e}");
                    first_error.get_or_insert_with(|| device_err(e));
                }
            }
        }

        for vhandle in handles_to_remove {
            if let Err(e) = cache.remove(vhandle) {
                log::error!("{vhandle:08x}: {e}");
                first_error.get_or_insert_with(|| e.into());
            }
        }

        first_error.map_or(Ok(()), Err)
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
        let auth = self.auth_map.get(&handle).cloned();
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
        let name = hmac.then(|| tpm_make_name(public)).transpose()?;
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
            if let Err(e) = self.run_policy(device, &session, &policy, command) {
                if let Err(err) = session.flush(device) {
                    log::error!("{:08x}: {err}", session.handle());
                }
                return Err(e);
            }
            let vhandle = session.handle();
            self.sessions.insert(vhandle, session);
            return Ok((phys_handle, prepared, Auth::Policy(vhandle)));
        }

        Ok((phys_handle, prepared, Auth::default()))
    }

    /// Converts policy commands to [`TpmKeyPolicyCommand`] entries for a key file.
    ///
    /// # Errors
    ///
    /// Returns an error if the TPM transmission fails or a response is invalid.
    pub fn save_key_policy(
        &self,
        device: &mut TpmDevice,
        commands: Vec<(TpmCommand, TpmAuthCommands)>,
    ) -> Result<(Vec<TpmKeyPolicyCommand>, Vec<TpmKeyAuthPolicy>)> {
        let mut paths = Vec::new();
        let mut policy = Vec::new();
        let mut prefix = None;
        for cmd in self.save_vtpm_policy(device, commands)? {
            let step = TpmKeyPolicyCommand::new(cmd.cc(), cmd.into_body()?);
            if step.cc() == TpmCc::PolicyOr {
                paths.push(TpmKeyAuthPolicy::new(None, std::mem::take(&mut policy)));
                prefix = Some(step);
            } else {
                policy.push(step);
            }
        }
        if let Some(prefix) = prefix {
            policy.insert(0, prefix);
        }
        Ok((policy, paths))
    }

    /// Runs the `TPM2_Import` command to load a duplicate blob into the TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if the TPM transaction fails or the response is invalid.
    pub fn import_key(
        &mut self,
        device: &mut TpmDevice,
        parent_handle: TpmHandle,
        public: &Tpm2bPublic,
        duplicate: &Tpm2bPrivate,
        in_sym_seed: &Tpm2bEncryptedSecret,
        auth: &Auth,
    ) -> Result<Tpm2bPrivate> {
        let import_cmd = TpmImportCommand {
            encryption_key: Tpm2bData::default(),
            object_public: public.clone(),
            duplicate: *duplicate,
            in_sym_seed: *in_sym_seed,
            symmetric_alg: TpmtSymDefObject::default(),
            handles: [parent_handle.value().into()],
        };

        let resp = self.execute(device, &import_cmd, Some(auth))?;
        let import_resp = resp.unmarshal::<TpmImportResponse>()?;

        Ok(import_resp.out_private)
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

    /// Resolves an object Name to its virtual or physical handle.
    ///
    /// Without a vTPM cache, the name is looked up from the persistent and
    /// transient handles of the TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if enumeration fails or the name cannot be found.
    fn resolve_handle_by_name(
        &self,
        device: &mut TpmDevice,
        name: &Tpm2bName,
    ) -> Result<TpmHandle> {
        if let Some(cache) = &self.cache {
            if let Some(handle) = cache.handle_by_name(name) {
                return Ok(handle);
            }
        } else {
            for class in [TpmHt::Persistent, TpmHt::Transient] {
                let names = fetch_device_names(device, class)?;
                if let Some((&handle, _)) = names.iter().find(|(_, n)| *n == name) {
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
            Some(Auth::Policy(vhandle)) => self
                .sessions
                .get_mut(vhandle)
                .ok_or_else(|| anyhow!("handle not found: {vhandle:08x}"))
                .and_then(|session| {
                    device
                        .transmit_authorized(command, session)
                        .map_err(device_err)
                }),
            Some(Auth::Hmac(value)) => self.execute_hmac(device, command, value),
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
        let session = self.hmac_session(device)?;
        let input = TpmHmacAuth {
            auth_value,
            names: &names,
        };
        device
            .transmit_authorized_with(command, session, &input)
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
    ) -> Result<Tpm2bNvPublic> {
        let cmd = TpmNvReadPublicCommand { handles: [handle] };
        let public = self
            .execute(device, &cmd, None)?
            .unmarshal::<TpmNvReadPublicResponse>()?;
        if public.nv_public.nv_index != handle {
            return Err(anyhow!("NV index mismatch: {handle:08x}"));
        }
        self.names.insert(handle, public.nv_name);
        Ok(public.nv_public)
    }

    /// Evicts a persistent object or makes a transient object persistent.
    ///
    /// # Errors
    ///
    /// Returns an error if the transmission fails or the TPM returns an
    /// unexpected response.
    pub fn evict_control(
        &mut self,
        device: &mut TpmDevice,
        object_to_evict: TpmHandle,
        persistent_handle: TpmHandle,
    ) -> Result<()> {
        let auth_handle: TpmHandle = if (persistent_handle.value() & 0x00FF_FFFF) <= 0x007F_FFFF {
            (TpmRh::Owner as u32).into()
        } else {
            (TpmRh::Platform as u32).into()
        };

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

    /// Converts an ephemeral list of TPM policy commands into a storable vTPM policy.
    ///
    /// # Errors
    ///
    /// Returns an error if reading a public area, computing a name, or creating
    /// a vTPM policy command fails.
    pub(crate) fn save_vtpm_policy(
        &self,
        device: &mut TpmDevice,
        commands: Vec<(TpmCommand, TpmAuthCommands)>,
    ) -> Result<Vec<VtpmPolicyCommand>> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }

        let mut vtpm_policy = Vec::with_capacity(commands.len());
        for (cmd, auths) in commands {
            let object_name = if let TpmCommand::PolicySecret(inner) = &cmd {
                let handle = inner.handles[0];
                if TpmHt::from_handle(handle.value()) == Some(TpmHt::Permanent) {
                    Tpm2bName::try_from(handle.value().to_be_bytes().as_slice())?
                } else if let Some(key) = self
                    .cache
                    .as_ref()
                    .and_then(|cache| cache.find_by_handle(handle))
                {
                    tpm_make_name(key.public())?
                } else {
                    let (_, name) = device.read_public(handle).map_err(device_err)?;
                    name
                }
            } else {
                Tpm2bName::default()
            };

            vtpm_policy.push(policy_step(&cmd, &auths, &object_name)?);
        }

        Ok(vtpm_policy)
    }

    fn refresh_key(
        device: &mut TpmDevice,
        vhandle: TpmHandle,
        context: TpmsContext,
    ) -> Result<bool, TpmDeviceError> {
        match device.load_context(context) {
            Ok(handle) => device.flush_context(handle).map(|()| true),
            Err(TpmDeviceError::TpmRc(rc)) => match rc.base() {
                TpmRcBase::ReferenceH0
                | TpmRcBase::Integrity
                | TpmRcBase::Hierarchy
                | TpmRcBase::Value
                | TpmRcBase::Handle => {
                    log::debug!("{vhandle:08x}: {rc}");
                    Ok(false)
                }
                _ => Err(TpmDeviceError::TpmRc(rc)),
            },
            Err(e) => Err(e),
        }
    }

    pub(crate) fn run_policy(
        &mut self,
        device: &mut TpmDevice,
        session: &TpmPolicySession,
        policy: &[VtpmPolicyCommand],
        command: TpmCc,
    ) -> Result<()> {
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
                ) && name.as_ref() == hint.value().to_be_bytes(),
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
            let vhandle = self.resolve_handle_by_name(device, &name)?;
            let handle = self.load_key_by_handle(device, vhandle)?;
            self.names.insert(handle, name);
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

pub(crate) fn policy_step(
    cmd: &TpmCommand,
    auths: &TpmAuthCommands,
    name: &Tpm2bName,
) -> Result<VtpmPolicyCommand> {
    let tag = if auths.is_empty() {
        TpmSt::NoSessions
    } else {
        TpmSt::Sessions
    };
    let mut frame = Zeroizing::new([0; TPM_MAX_COMMAND_SIZE]);
    let mut writer = TpmWriter::new(&mut *frame);
    cmd.marshal_frame(tag, auths, &mut writer)?;
    Ok(VtpmPolicyCommand::from_command(
        TpmCommandFrame::cast(writer.as_bytes())?,
        name,
    )?)
}
