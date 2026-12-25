// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Keep TPM 2.0 object contexts across invocations of a program.
//!
//! [`VtpmCache`] stores one [`VtpmKey`] record per file in a directory and maps
//! virtual handles and object Names to the saved contexts. The caller saves
//! and reloads the contexts on the TPM that created them.
//!
//! ```no_run
//! use std::collections::HashMap;
//! use std::path::Path;
//! use tpm2_vtpm::VtpmCache;
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let dir = std::env::args_os().nth(1).ok_or("missing directory")?;
//!     let cache = VtpmCache::new(Path::new(&dir), HashMap::new())?;
//!     for (handle, _) in cache.key_iter() {
//!         println!("{handle:08x}");
//!     }
//!     Ok(())
//! }
//! ```
//!
//! [`VtpmCache::new`] creates the directory if needed. Its second argument maps
//! Names to known persistent handles without reconciling records.
//!
//! # Save and reload a transient object
//!
//! 1. Run `TPM2_ContextSave` on the loaded object and pass the context, the
//!    public areas of the object and its parent and the replay policy to
//!    [`VtpmCache::save_transient`].
//! 2. Call [`VtpmCache::flush`] to check for write errors, then drop the cache
//!    before handing the returned virtual handle to another process. Dropping
//!    the cache only logs write failures. A failed flush keeps the previous
//!    record and can be retried.
//! 3. Reopen the directory and call [`VtpmCache::find_by_handle`] or
//!    [`VtpmCache::find_by_name`]. [`VtpmCache::fetch_ancestors`] lists the
//!    handles from the root to the requested object.
//! 4. Pass the saved context to `TPM2_ContextLoad` on the same TPM and use the
//!    handle it returns in later commands.
//!
//! A context may fail to load after a TPM reset, so keep the key file and
//! what is needed to recreate its parent.
//!
//! # Reconcile persistent objects
//!
//! [`VtpmCache::reconcile_persistent`] takes a map from every persistent handle
//! on the TPM to its Name. It removes missing or replaced records, keeping
//! their transient descendants if another live persistent handle has the
//! same Name. Open the cache before collecting the snapshot to serialize
//! discovery with other users of the same cache.
//! [`VtpmCache::from_snapshot`] is for callers that already have a snapshot and
//! can ensure it is still current. Do not reconcile if discovery fails: a
//! partial snapshot removes valid records.
//! [`VtpmCache::remove`] deletes a record and its transient descendants from
//! the cache and returns their handles, leaving the objects on the TPM.
//!
//! # Files and limits
//!
//! Opening the cache takes an exclusive advisory lock on `.lock` until the
//! cache is dropped, including its final flush. A second open fails immediately
//! instead of waiting. Use a private, writable directory on a filesystem that
//! supports file locking. Do not remove or replace `.lock` while the cache may
//! be in use.
//!
//! Each file is named after the eight-digit handle, for example
//! `80000000.bin`. A record holds at most 16 KiB, including the context, the
//! public areas and the replay policy, and up to 24 replay commands, where each
//! copy of `TPM2_PolicyOR` counts.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

mod policy;

pub use policy::*;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::{BTreeSet, HashMap, HashSet, hash_map::Entry},
    fs::{self, File, TryLockError},
    io::{self, Read, Write},
    mem::size_of,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use tpm2_crypto::{TpmCryptoError, tpm_make_name};
use tpm2_protocol::{
    TpmError, TpmMarshal, TpmSized, TpmUnmarshal, TpmWriter,
    basic::{TpmBuffer, TpmHandle, TpmUint32, TpmUint64},
    data::{Tpm2bName, TpmAlgId, TpmHt, TpmRh, TpmsContext, TpmtPublic},
};
use zeroize::{Zeroize, Zeroizing};

const VERSION: u32 = 0x0000_0005;
const TRANSIENT_START: u32 = TpmHt::Transient.first_handle();
const TRANSIENT_END: u32 = TRANSIENT_START | 0x00ff_ffff;

fn next_transient(handle: TpmHandle) -> u32 {
    if handle.value() >= TRANSIENT_END {
        TRANSIENT_START
    } else {
        handle.value() + 1
    }
}

/// Maximum size of a serialized cache record.
///
/// Bounds `public` (4096), `parent` (4096), `context` (~4114) and the policy
/// list, so a corrupt or hostile cache file cannot exhaust memory on load.
const MAX_RECORD_SIZE: usize = 16 * 1024;

/// A cached object: its saved context, public areas and replay policy.
#[derive(Debug, Clone)]
pub struct VtpmKey {
    handle: TpmHandle,
    public: TpmtPublic,
    parent: TpmtPublic,
    context: TpmsContext,
    policy: Vec<VtpmPolicyCommand>,
}

impl Drop for VtpmKey {
    fn drop(&mut self) {
        self.context.context_blob.as_mut().zeroize();
    }
}

impl VtpmKey {
    /// Returns the virtual or persistent handle used to index this record.
    #[must_use]
    pub fn handle(&self) -> TpmHandle {
        self.handle
    }

    /// Borrows the object's public area.
    #[must_use]
    pub fn public(&self) -> &TpmtPublic {
        &self.public
    }

    /// Borrows the parent public area recorded with the object.
    #[must_use]
    pub fn parent(&self) -> &TpmtPublic {
        &self.parent
    }

    /// Borrows the saved TPM context.
    #[must_use]
    pub fn context(&self) -> &TpmsContext {
        &self.context
    }

    /// Borrows the object's policy commands in execution order.
    #[must_use]
    pub fn policy(&self) -> &[VtpmPolicyCommand] {
        &self.policy
    }

    fn load(
        path: &Path,
        expected_handle: TpmHandle,
        buffer: &mut Zeroizing<Vec<u8>>,
    ) -> Result<Self, VtpmError> {
        let file = File::open(path)?;
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        buffer.reserve_exact(MAX_RECORD_SIZE + 2);
        file.take(MAX_RECORD_SIZE as u64 + 1).read_to_end(buffer)?;
        if buffer.len() > MAX_RECORD_SIZE {
            return Err(VtpmError::RecordTooLarge(buffer.len()));
        }
        let (version, tail) = TpmUint32::unmarshal(buffer).map_err(|_| VtpmError::StaleHandle)?;

        if version.value() != VERSION {
            return Err(VtpmError::StaleHandle);
        }

        let (handle, tail) = TpmHandle::unmarshal(tail).map_err(VtpmError::Unmarshal)?;

        if handle != expected_handle {
            return Err(VtpmError::StaleHandle);
        }

        let (public, tail) = TpmtPublic::unmarshal(tail).map_err(VtpmError::Unmarshal)?;
        let (parent, tail) = TpmtPublic::unmarshal(tail).map_err(VtpmError::Unmarshal)?;
        let (context, tail) = TpmsContext::unmarshal(tail).map_err(VtpmError::Unmarshal)?;
        // Let Drop scrub the context even if the remaining record is invalid.
        let mut key = Self {
            handle,
            public,
            parent,
            context,
            policy: Vec::new(),
        };
        let (policy, tail) = vtpm_unmarshal_policy_list(tail, key.public.name_alg)?;
        if !tail.is_empty() {
            return Err(VtpmError::Unmarshal(TpmError::TrailingData {
                offset: buffer.len() - tail.len(),
                actual: tail.len(),
            }));
        }

        key.policy = policy;
        Ok(key)
    }

    fn new(
        handle: TpmHandle,
        public: TpmtPublic,
        parent: TpmtPublic,
        context: TpmsContext,
        policy: Vec<VtpmPolicyCommand>,
    ) -> Result<Self, VtpmError> {
        let key = Self {
            handle,
            public,
            parent,
            context,
            policy,
        };
        key.serialized_len()?;
        for command in &key.policy {
            if let VtpmPolicyCommand::Parameters(params) = command
                && params.alg != key.public.name_alg
            {
                return Err(VtpmError::InvalidPolicy(params.cc()));
            }
        }
        Ok(key)
    }

    /// Returns the exact serialized length of this cache record.
    fn serialized_len(&self) -> Result<usize, VtpmError> {
        if self.policy.len() > MAX_POLICY_COMMANDS {
            return Err(VtpmError::TooManyPolicies(self.policy.len()));
        }
        let mut len = TpmUint32::SIZE
            + TpmSized::len(&self.handle)
            + TpmSized::len(&self.public)
            + TpmSized::len(&self.parent)
            + TpmSized::len(&self.context)
            + size_of::<u32>();
        for command in &self.policy {
            len = len.saturating_add(command.wire_len());
        }
        if len > MAX_RECORD_SIZE {
            return Err(VtpmError::RecordTooLarge(len));
        }
        Ok(len)
    }

    fn file_name(handle: TpmHandle) -> String {
        format!("{handle:08x}.bin")
    }

    fn path(&self, cache_dir: &Path) -> PathBuf {
        cache_dir.join(Self::file_name(self.handle))
    }

    fn save(&self, cache_dir: &Path, buffer: &mut [u8]) -> Result<(), VtpmError> {
        let mut writer = TpmWriter::new(buffer);
        TpmUint32::new(VERSION)
            .marshal(&mut writer)
            .map_err(VtpmError::Marshal)?;
        self.handle
            .marshal(&mut writer)
            .map_err(VtpmError::Marshal)?;
        self.public
            .marshal(&mut writer)
            .map_err(VtpmError::Marshal)?;
        self.parent
            .marshal(&mut writer)
            .map_err(VtpmError::Marshal)?;
        self.context
            .marshal(&mut writer)
            .map_err(VtpmError::Marshal)?;
        vtpm_marshal_policy_list(&self.policy, &mut writer)?;

        let mut file = NamedTempFile::new_in(cache_dir)?;
        file.write_all(writer.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(self.path(cache_dir))
            .map_err(|err| err.error)?;
        Ok(())
    }

    fn delete(&self, cache_dir: &Path) -> Result<(), VtpmError> {
        if let Err(e) = fs::remove_file(self.path(cache_dir))
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
        Ok(())
    }
}

/// Error type for VTPM cache operations and TPM serialization.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VtpmError {
    /// Another instance already holds the cache lock.
    #[error("vTPM cache is already in use: {0}")]
    CacheBusy(PathBuf),

    /// The cache lock file could not be opened or locked.
    #[error("cannot open or acquire exclusive advisory lock at {path}")]
    CacheLock {
        /// Path to the lock file.
        path: PathBuf,
        /// Underlying open or lock error, including unsupported file locking.
        #[source]
        source: io::Error,
    },

    /// A cryptographic operation failed.
    #[error("crypto")]
    Crypto(#[from] TpmCryptoError),

    /// Handle not found in the cache.
    #[error("handle not found: {:#010x}", .0.value())]
    HandleNotFound(TpmHandle),

    /// Command code in a policy command is not a valid `TPM_CC`.
    #[error("invalid command code: {0}")]
    InvalidCc(tpm2_protocol::data::TpmCc),

    /// Handle type byte is not valid.
    #[error("invalid handle type: 0x{0:02x}")]
    InvalidHandleType(u8),

    /// A policy command body is malformed or invalid for that command.
    #[error("invalid policy: {0}")]
    InvalidPolicy(tpm2_protocol::data::TpmCc),

    /// An I/O operation failed.
    #[error("I/O")]
    Io(#[from] io::Error),

    /// Marshaling a TPM protocol encoded object failed.
    #[error("marshal")]
    Marshal(#[source] TpmError),

    /// A parent key could not be found in the cache or persistent handles.
    #[error("parent not found")]
    ParentNotFound,

    /// A cache record exceeds the maximum accepted serialized size.
    #[error("record too large: {0} bytes")]
    RecordTooLarge(usize),

    /// A cached handle is stale or incompatible.
    #[error("stale handle")]
    StaleHandle,

    /// No free VTPM handle slots are available.
    #[error("too many handles")]
    TooManyHandles,

    /// A cache record declares more policy commands than allowed.
    #[error("too many policies: {0}")]
    TooManyPolicies(usize),

    /// A replayable `PolicySecret` cannot preserve these TPM parameters.
    #[error("PolicySecret requires an empty nonce and cpHashA and zero expiration")]
    UnsupportedPolicySecretParameters,

    /// Unmarshaling a TPM protocol encoded object failed.
    #[error("unmarshal")]
    Unmarshal(#[source] TpmError),
}

#[derive(Debug)]
struct CachedKey {
    name: Tpm2bName,
    key: VtpmKey,
}

impl CachedKey {
    fn new(key: VtpmKey) -> Result<Self, VtpmError> {
        let name = tpm_make_name(&key.public)?;
        Ok(Self { name, key })
    }
}

#[derive(Debug)]
struct HandleGroup {
    lowest: TpmHandle,
    others: BTreeSet<TpmHandle>,
}

impl HandleGroup {
    fn new(handle: TpmHandle) -> Self {
        Self {
            lowest: handle,
            others: BTreeSet::new(),
        }
    }

    fn insert(entry: Entry<'_, Tpm2bName, Self>, handle: TpmHandle) {
        let group = entry.or_insert_with(|| Self::new(handle));
        if handle != group.lowest {
            group.others.insert(group.lowest.max(handle));
            group.lowest = group.lowest.min(handle);
        }
    }

    fn contains(&self, handle: TpmHandle) -> bool {
        self.lowest == handle || self.others.contains(&handle)
    }

    fn retain_without(&mut self, handle: TpmHandle) -> bool {
        if handle != self.lowest {
            self.others.remove(&handle);
            return true;
        }
        let Some(next) = self.others.pop_first() else {
            return false;
        };
        self.lowest = next;
        true
    }
}

/// A directory of [`VtpmKey`] records indexed by virtual handle and Name.
#[derive(Debug)]
pub struct VtpmCache {
    /// Map from virtual handles to cached keys.
    // Keep multi-kilobyte contexts out of spare buckets and table relocations.
    contexts: HashMap<TpmHandle, Box<CachedKey>>,

    /// Cached handles grouped by Name.
    handles: HashMap<Tpm2bName, HandleGroup>,

    /// Live persistent handles reported by the caller, independent of cached records.
    persistent_handles: HashMap<Tpm2bName, HandleGroup>,

    /// Set of virtual handles, which must be persisted.
    dirty: BTreeSet<TpmHandle>,

    /// Cache root directory.
    cache_dir: PathBuf,

    /// Next available virtual handle.
    next_virtual_handle: u32,

    // Drop last, after teardown and the other fields. Leave the file in place.
    _lock: File,
}

impl VtpmCache {
    /// Creates a new cache and loads existing contexts from disk.
    ///
    /// The `handles` map contains persistent TPM handles indexed by their `Tpm2bName`.
    ///
    /// # Errors
    ///
    /// Returns [`VtpmError::CacheBusy`] if the cache is already open (without
    /// waiting) or [`VtpmError::CacheLock`] if opening or locking the lock file
    /// fails. Returns [`VtpmError::Io`] if resolving, creating or reading the
    /// cache directory or reading cache records fails.
    /// Returns [`InvalidHandleType`](crate::VtpmError::InvalidHandleType) if
    /// the provided handles map contains non-persistent handles.
    pub fn new(
        cache_dir: &Path,
        handles: HashMap<Tpm2bName, TpmHandle>,
    ) -> Result<Self, VtpmError> {
        for handle in handles.values() {
            Self::check_handle_type(*handle, TpmHt::Persistent)?;
        }

        // Anchor the path before locking without resolving symlinks.
        let cache_dir = std::path::absolute(cache_dir)?;
        fs::create_dir_all(&cache_dir)?;
        let lock = Self::lock_directory(&cache_dir)?;
        let mut cache = Self {
            contexts: HashMap::new(),
            handles: HashMap::new(),
            persistent_handles: handles
                .into_iter()
                .map(|(name, handle)| (name, HandleGroup::new(handle)))
                .collect(),
            dirty: BTreeSet::new(),
            cache_dir,
            next_virtual_handle: TRANSIENT_START,
            _lock: lock,
        };
        cache.load()?;

        if let Some(max_handle) = cache
            .contexts
            .keys()
            .filter(|handle| TpmHt::from_handle(handle.value()) == Some(TpmHt::Transient))
            .max()
        {
            cache.next_virtual_handle = next_transient(*max_handle);
        }

        Ok(cache)
    }

    fn lock_directory(cache_dir: &Path) -> Result<File, VtpmError> {
        let path = cache_dir.join(".lock");
        let mut options = File::options();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&path).map_err(|source| VtpmError::CacheLock {
            path: path.clone(),
            source,
        })?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(VtpmError::CacheBusy(cache_dir.to_path_buf())),
            Err(TryLockError::Error(source)) => Err(VtpmError::CacheLock { path, source }),
        }
    }

    /// Opens a cache using a complete snapshot of persistent handles and Names.
    /// Unlike [`Self::new`], this removes stale records as described by
    /// [`Self::reconcile_persistent`]. Never pass a partial or stale snapshot.
    /// To collect it under the cache lock, open the cache with [`Self::new`]
    /// and then reconcile it.
    ///
    /// # Errors
    ///
    /// Returns an error for non-persistent handles, if opening the cache fails
    /// (including [`VtpmError::CacheBusy`] on contention), or if removing stale
    /// records fails.
    pub fn from_snapshot(
        cache_dir: &Path,
        snapshot: HashMap<TpmHandle, Tpm2bName>,
    ) -> Result<Self, VtpmError> {
        Self::check_snapshot(&snapshot)?;
        let mut cache = Self::new(cache_dir, HashMap::new())?;
        cache.apply_snapshot(snapshot)?;
        Ok(cache)
    }

    /// Replaces the known live persistent handles and removes stale records.
    /// Descendants are kept if another live persistent handle has the same Name.
    /// Collect the complete snapshot while this cache holds its directory lock.
    ///
    /// # Errors
    ///
    /// Returns an error for non-persistent handles or if removing stale records
    /// fails.
    pub fn reconcile_persistent(
        &mut self,
        snapshot: HashMap<TpmHandle, Tpm2bName>,
    ) -> Result<(), VtpmError> {
        Self::check_snapshot(&snapshot)?;
        self.apply_snapshot(snapshot)
    }

    fn check_snapshot(snapshot: &HashMap<TpmHandle, Tpm2bName>) -> Result<(), VtpmError> {
        snapshot
            .keys()
            .try_for_each(|&handle| Self::check_handle_type(handle, TpmHt::Persistent))
    }

    fn apply_snapshot(&mut self, snapshot: HashMap<TpmHandle, Tpm2bName>) -> Result<(), VtpmError> {
        let mut stale: Vec<_> = self
            .contexts
            .iter()
            .filter_map(|(&handle, record)| {
                (TpmHt::from_handle(handle.value()) == Some(TpmHt::Persistent)
                    && snapshot.get(&handle) != Some(&record.name))
                .then_some(handle)
            })
            .collect();
        stale.sort_unstable();
        self.persistent_handles.clear();
        for (handle, name) in snapshot {
            HandleGroup::insert(self.persistent_handles.entry(name), handle);
        }
        for handle in stale {
            log::debug!("dropping stale persistent entry {handle:08x}");
            let name = &self.contexts[&handle].name;
            if self.persistent_handles.contains_key(name) {
                self.remove_record(handle)?;
            } else {
                self.remove(handle)?;
            }
        }
        Ok(())
    }

    fn check_handle_type(handle: TpmHandle, expected: TpmHt) -> Result<(), VtpmError> {
        let ht = handle.as_bytes()[0];
        if ht != expected.value() {
            return Err(VtpmError::InvalidHandleType(ht));
        }
        Ok(())
    }

    fn cache_key(&mut self, record: CachedKey) {
        let handle = record.key.handle;
        let name = record.name;
        if let Some(old) = self.contexts.insert(handle, Box::new(record)) {
            if old.name == name {
                return;
            }
            self.unpublish_name(handle, old.name);
        }
        HandleGroup::insert(self.handles.entry(name), handle);
    }

    fn unpublish_name(&mut self, handle: TpmHandle, name: Tpm2bName) {
        if let Entry::Occupied(mut entry) = self.handles.entry(name)
            && !entry.get_mut().retain_without(handle)
        {
            entry.remove();
        }
    }

    fn cached_handle_by_name(&self, name: &Tpm2bName) -> Option<TpmHandle> {
        self.handles.get(name).map(|group| group.lowest)
    }

    fn persistent_handle_by_name(&self, name: &Tpm2bName) -> Option<TpmHandle> {
        self.persistent_handles.get(name).map(|group| group.lowest)
    }

    /// Resolves a TPM Name to the lowest cached handle with that Name, or to
    /// the lowest known live persistent handle if no cached record matches.
    #[must_use]
    pub fn handle_by_name(&self, name: &Tpm2bName) -> Option<TpmHandle> {
        self.cached_handle_by_name(name)
            .or_else(|| self.persistent_handle_by_name(name))
    }

    /// Checks the Name of a handle in the cache or persistent snapshot.
    /// This does not recheck the handle with the TPM.
    #[must_use]
    pub fn has_handle_with_name(&self, handle: TpmHandle, name: &Tpm2bName) -> bool {
        self.contexts
            .get(&handle)
            .is_some_and(|record| record.name == *name)
            || self
                .persistent_handles
                .get(name)
                .is_some_and(|group| group.contains(handle))
    }

    /// Returns the cached object with the lowest handle under this TPM Name.
    #[must_use]
    pub fn find_by_name(&self, target_name: &Tpm2bName) -> Option<&VtpmKey> {
        self.find_by_handle(self.cached_handle_by_name(target_name)?)
    }

    /// Finds a VTPM key corresponding to a virtual handle.
    #[must_use]
    pub fn find_by_handle(&self, handle: TpmHandle) -> Option<&VtpmKey> {
        self.contexts.get(&handle).map(|record| &record.key)
    }

    /// Finds the ancestor chain for a given VTPM handle.
    ///
    /// Traverses up the parent hierarchy from the target `virtual_handle`, checking
    /// both the cache and persistent TPM handles, until it finds the root. The
    /// root can be a persistent physical handle or a non-persistent primary key
    /// stored in the VTPM cache.
    ///
    /// Returns a list of [`TpmHandle`]s representing the path from the
    /// root *down* to the target, ready for loading.
    ///
    /// # Errors
    ///
    /// Returns [`Marshal`](crate::VtpmError::Marshal) when serializing a
    /// public key fails.
    /// Returns [`HandleNotFound`](crate::VtpmError::HandleNotFound) when the
    /// `target_virtual_handle` does not exist in the cache.
    /// Returns [`ParentNotFound`](crate::VtpmError::ParentNotFound) when an
    /// intermediate parent cannot be found in the cache or as a persistent
    /// handle, or when the cached parent links form a cycle.
    pub fn fetch_ancestors(&self, target_handle: TpmHandle) -> Result<Vec<TpmHandle>, VtpmError> {
        let mut current_virtual_handle = target_handle;
        let mut chain = Vec::new();
        let mut visited = HashSet::new();

        if TpmHt::from_handle(target_handle.value()) == Some(TpmHt::Persistent)
            && (self.contexts.contains_key(&target_handle)
                || self
                    .persistent_handles
                    .values()
                    .any(|group| group.contains(target_handle)))
        {
            return Ok(vec![target_handle]);
        }

        loop {
            if !visited.insert(current_virtual_handle) {
                return Err(VtpmError::ParentNotFound);
            }

            let Some(key) = self.find_by_handle(current_virtual_handle) else {
                return Err(VtpmError::HandleNotFound(current_virtual_handle));
            };
            chain.push(current_virtual_handle);

            if TpmHt::from_handle(current_virtual_handle.value()) == Some(TpmHt::Persistent)
                || key.parent.object_type == TpmAlgId::Null
            {
                break;
            }

            if let Some(parent_virtual_handle) = self
                .key_iter()
                .filter_map(|(handle, parent)| (parent.public == key.parent).then_some(handle))
                .min()
            {
                current_virtual_handle = parent_virtual_handle;
            } else {
                let parent_name = tpm_make_name(&key.parent)?;
                let parent = self
                    .persistent_handle_by_name(&parent_name)
                    .ok_or(VtpmError::ParentNotFound)?;
                chain.push(parent);
                break;
            }
        }

        chain.reverse();
        Ok(chain)
    }

    /// Removes a cached object and its transient descendants, returning their
    /// handles in breadth-first order. Persistent objects are independent roots
    /// and must be removed separately. Deletion works from the leaves towards
    /// the root so that a partial failure can be retried from the same handle.
    ///
    /// # Errors
    ///
    /// Returns [`Io`](crate::VtpmError::Io) when removing a cache file fails.
    /// Returns [`VtpmError::Crypto`] if computing a parent Name fails.
    pub fn remove(&mut self, handle: TpmHandle) -> Result<Vec<TpmHandle>, VtpmError> {
        if !self.contexts.contains_key(&handle) {
            return Ok(Vec::new());
        }

        let mut children = HashMap::<Tpm2bName, Vec<TpmHandle>>::new();
        for (child, key) in self.key_iter() {
            if child != handle
                && TpmHt::from_handle(child.value()) == Some(TpmHt::Transient)
                && key.parent.object_type != TpmAlgId::Null
            {
                children
                    .entry(tpm_make_name(&key.parent)?)
                    .or_default()
                    .push(child);
            }
        }
        for siblings in children.values_mut() {
            siblings.sort_unstable();
        }

        // Use the Name to find candidates and compare public areas before deletion.
        let mut handles = vec![handle];
        let mut index = 0;
        while let Some(&next) = handles.get(index) {
            let record = &self.contexts[&next];
            if let Some(candidates) = children.get_mut(&record.name) {
                handles.extend(candidates.extract_if(.., |child| {
                    self.contexts[child].key.parent == record.key.public
                }));
            }
            index += 1;
        }

        for &next in handles.iter().rev() {
            self.remove_record(next)?;
        }
        Ok(handles)
    }

    fn remove_record(&mut self, handle: TpmHandle) -> Result<(), VtpmError> {
        if let Some(record) = self.contexts.get(&handle) {
            record.key.delete(&self.cache_dir)?;
            self.forget_record(handle);
        }
        Ok(())
    }

    fn forget_record(&mut self, handle: TpmHandle) -> Option<Box<CachedKey>> {
        self.dirty.remove(&handle);
        let record = self.contexts.remove(&handle)?;
        self.unpublish_name(handle, record.name);
        Some(record)
    }

    /// Flushes all dirty contexts to disk.
    ///
    /// # Errors
    ///
    /// Propagates any failure that occurs while saving dirty contexts.
    pub fn flush(&mut self) -> Result<(), VtpmError> {
        // Never reallocate live context bytes. For a single record allocate
        // only its actual length; for a batch reserve once for the largest.
        let mut buffer = Zeroizing::new(Vec::new());
        if self.dirty.len() > 1 {
            buffer.reserve_exact(MAX_RECORD_SIZE);
        }
        while let Some(&handle) = self.dirty.first() {
            if let Some(context) = self.find_by_handle(handle) {
                let len = context.serialized_len()?;
                if buffer.len() < len {
                    buffer.resize(len, 0);
                }
                context.save(&self.cache_dir, &mut buffer[..len])?;
            }
            // Leave failed and unvisited entries dirty for the next flush.
            self.dirty.pop_first();
        }
        Ok(())
    }

    /// Writes dirty contexts to disk and logs any error.
    ///
    /// Dropping the cache calls this method. Use [`Self::flush`] to handle
    /// write errors directly.
    pub fn teardown(&mut self) {
        if let Err(e) = self.flush() {
            log::error!("teardown: {e:#}");
        }
    }

    /// Caches a transient object's context and returns its virtual handle.
    ///
    /// The new [`VtpmKey`] is written to disk on the next [`Self::flush`].
    ///
    /// # Errors
    ///
    /// Returns [`VtpmError::TooManyHandles`] if no virtual handle is free.
    /// Returns [`TooManyPolicies`](crate::VtpmError::TooManyPolicies) or
    /// [`RecordTooLarge`](crate::VtpmError::RecordTooLarge) when the record
    /// would exceed the limits enforced on load.
    /// Returns [`VtpmError::Crypto`] if computing the object's Name fails.
    pub fn save_transient(
        &mut self,
        context: TpmsContext,
        public: TpmtPublic,
        parent_public: TpmtPublic,
        policy: Vec<VtpmPolicyCommand>,
    ) -> Result<TpmHandle, VtpmError> {
        let key = VtpmKey::new(
            TpmUint32::new(TRANSIENT_START),
            public,
            parent_public,
            context,
            policy,
        )?;
        let mut record = CachedKey::new(key)?;

        let start = self.next_virtual_handle;
        for value in (start..=TRANSIENT_END).chain(TRANSIENT_START..start) {
            let virtual_handle = TpmHandle::new(value);
            if let Entry::Vacant(entry) = self.contexts.entry(virtual_handle) {
                record.key.handle = virtual_handle;
                HandleGroup::insert(self.handles.entry(record.name), virtual_handle);
                entry.insert(Box::new(record));
                self.dirty.insert(virtual_handle);
                self.next_virtual_handle = next_transient(virtual_handle);
                return Ok(virtual_handle);
            }
        }
        Err(VtpmError::TooManyHandles)
    }

    /// Rolls back a record just added by [`Self::save_transient`] if publishing
    /// its handle fails. Call before reusing or modifying the record.
    /// Other records are left intact.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-transient handle or if deleting the flushed
    /// record fails. The record is forgotten even if deletion fails, so
    /// teardown cannot write it back.
    pub fn rollback_transient(&mut self, handle: TpmHandle) -> Result<(), VtpmError> {
        Self::check_handle_type(handle, TpmHt::Transient)?;
        // A newly saved record is dirty until its file is installed.
        let dirty = self.dirty.contains(&handle);
        if let Some(record) = self.forget_record(handle)
            && !dirty
        {
            record.key.delete(&self.cache_dir)?;
        }
        Ok(())
    }

    /// Caches metadata for a persistent key.
    ///
    /// The context is initialized to defaults, as persistent keys reside
    /// in the TPM's NVRAM.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHandleType`](crate::VtpmError::InvalidHandleType)
    /// if `handle` is not a persistent handle.
    /// Returns [`TooManyPolicies`](crate::VtpmError::TooManyPolicies) or
    /// [`RecordTooLarge`](crate::VtpmError::RecordTooLarge) when the record
    /// would exceed the limits enforced on load.
    /// Returns [`Crypto`](crate::VtpmError::Crypto) if name
    /// calculation fails.
    pub fn save_persistent(
        &mut self,
        handle: TpmHandle,
        public: TpmtPublic,
        parent_public: TpmtPublic,
        policy: Vec<VtpmPolicyCommand>,
    ) -> Result<(), VtpmError> {
        Self::check_handle_type(handle, TpmHt::Persistent)?;

        let key = VtpmKey::new(
            handle,
            public,
            parent_public,
            TpmsContext {
                sequence: TpmUint64::new(0),
                saved_handle: TpmHandle::default(),
                hierarchy: TpmRh::Owner,
                context_blob: TpmBuffer::default(),
            },
            policy,
        )?;

        let record = CachedKey::new(key)?;

        // A replaced record must not fall back to the old Name of this handle.
        self.persistent_handles
            .retain(|known_name, group| *known_name == record.name || group.retain_without(handle));
        self.cache_key(record);
        self.dirty.insert(handle);

        Ok(())
    }

    /// Moves a cached transient object's metadata to its new persistent handle.
    ///
    /// Call this only after `TPM2_EvictControl` makes the object persistent.
    /// Flushes the persistent record before retiring only the transient record;
    /// descendants refer to the parent by public area and do not need rewriting.
    ///
    /// # Errors
    ///
    /// Returns an error if the source record is missing, either handle has the
    /// wrong type, or saving or retiring a record fails.
    pub fn promote_transient(
        &mut self,
        transient: TpmHandle,
        persistent: TpmHandle,
    ) -> Result<(), VtpmError> {
        Self::check_handle_type(transient, TpmHt::Transient)?;
        let key = self
            .find_by_handle(transient)
            .ok_or(VtpmError::HandleNotFound(transient))?;
        self.save_persistent(
            persistent,
            key.public.clone(),
            key.parent.clone(),
            key.policy.clone(),
        )?;
        self.flush()?;
        // Persist the rename before unlinking the transient record.
        #[cfg(unix)]
        File::open(&self.cache_dir)?.sync_all()?;
        self.remove_record(transient)
    }

    /// Marks a context as dirty.
    pub fn mark_dirty(&mut self, handle: TpmHandle) {
        self.dirty.insert(handle);
    }

    /// Returns an iterator over the key contexts.
    pub fn key_iter(&self) -> impl Iterator<Item = (TpmHandle, &VtpmKey)> {
        self.contexts
            .iter()
            .map(|(&handle, record)| (handle, &record.key))
    }

    /// Returns each cached record's handle and Name, including duplicate Names.
    /// Persistent handles without a cache record are not included.
    pub fn name_iter(&self) -> impl Iterator<Item = (TpmHandle, Tpm2bName)> {
        self.contexts
            .iter()
            .map(|(&handle, record)| (handle, record.name))
    }

    fn load(&mut self) -> Result<(), VtpmError> {
        let entries = match fs::read_dir(&self.cache_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut buffer = Zeroizing::new(Vec::new());

        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("bin") {
                continue;
            }
            let Some(handle) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| u32::from_str_radix(stem, 16).ok())
                .map(TpmHandle::new)
                .filter(|&handle| entry.file_name() == VtpmKey::file_name(handle).as_str())
            else {
                log::warn!("invalid vTPM record filename: {}", path.display());
                continue;
            };

            match TpmHt::from_handle(handle.value()) {
                Some(TpmHt::Transient | TpmHt::Persistent) => {}
                Some(TpmHt::HmacSession | TpmHt::PolicySession) => {
                    log::debug!("removing stale session file: {}", path.display());
                    if let Err(e) = fs::remove_file(&path) {
                        log::warn!("failed to remove stale session {}: {}", path.display(), e);
                    }
                    continue;
                }
                _ => {
                    log::warn!("invalid type prefix: {}", path.display());
                    continue;
                }
            }
            match VtpmKey::load(&path, handle, &mut buffer) {
                Ok(key) => self.cache_key(CachedKey::new(key)?),
                Err(err @ VtpmError::Io(_)) => return Err(err),
                Err(e) => {
                    // Discard unusable records so they don't fail on every startup.
                    log::warn!("{}: {}", path.display(), e);
                    if let Err(err) = fs::remove_file(&path) {
                        log::warn!(
                            "failed to remove invalid vtpm file {}: {err}",
                            path.display()
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

impl Drop for VtpmCache {
    fn drop(&mut self) {
        self.teardown();
    }
}
