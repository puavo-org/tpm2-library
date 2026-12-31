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
//! [`VtpmCache::new`] creates the directory if needed. Reserve it for the
//! cache: even opening it to list handles can delete stale session files
//! and records that fail to decode.
//!
//! # Save and reload a transient object
//!
//! Pass the `TPM2_ContextSave` result, public areas and replay policy to
//! [`VtpmCache::save_transient`]. Check [`VtpmCache::flush`] and drop the
//! cache before handing off the handle. Failed and unvisited records stay
//! dirty; dropping the cache retries the flush but can only log errors.
//!
//! Reopen the cache and find the object with [`VtpmCache::find_by_handle`]
//! or [`VtpmCache::find_by_name`]. For its parent chain, use
//! [`VtpmCache::fetch_ancestors`]. Run `TPM2_ContextLoad` on the same TPM.
//! Keep the key file and parent inputs in case a reset invalidates the context.
//!
//! # Reconcile persistent objects
//!
//! Open the cache before collecting the complete handle-to-Name map for
//! [`VtpmCache::reconcile_persistent`]. Use [`VtpmCache::from_snapshot`]
//! only with a complete, current snapshot. Like [`VtpmCache::remove`],
//! reconciliation changes the cache, not the TPM.
//!
//! # Files and limits
//!
//! Opening takes an exclusive advisory lock on `.lock` until the cache is
//! dropped, including its final flush; a second open fails immediately. Use a
//! private, writable directory with file locking and do not replace `.lock`
//! while open. Record names are eight lowercase hexadecimal digits followed
//! by `.bin`, for example `80000000.bin`. Each record can hold at most 16 KiB
//! and [`MAX_POLICY_COMMANDS`] replay commands, counting each `TPM2_PolicyOR`
//! copy.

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
/// Applies to the entire record, including the header, public areas, saved
/// context and replay policy. Loading reads at most one extra byte to detect
/// an oversized file.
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

    /// Borrows the stored replay commands. If the policy contains alternatives,
    /// select a path before sending commands to the TPM.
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

    fn path(&self, cache_dir: &Path) -> PathBuf {
        cache_dir.join(format!("{:08x}.bin", self.handle))
    }

    fn save(&self, cache_dir: &Path, buffer: &mut [u8]) -> Result<(), VtpmError> {
        let mut writer = TpmWriter::new(buffer);
        marshal(&TpmUint32::new(VERSION), &mut writer)?;
        marshal(&self.handle, &mut writer)?;
        marshal(&self.public, &mut writer)?;
        marshal(&self.parent, &mut writer)?;
        marshal(&self.context, &mut writer)?;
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

struct ChildIndex {
    by_parent: HashMap<Tpm2bName, Vec<TpmHandle>>,
    skipped_root: Option<TpmHandle>,
}

impl ChildIndex {
    fn new(cache: &VtpmCache, root: TpmHandle) -> Result<Self, VtpmError> {
        let mut index = Self {
            by_parent: HashMap::new(),
            skipped_root: Some(root),
        };
        for (handle, key) in cache.key_iter() {
            if handle != root
                && let Some(siblings) = index.siblings_mut(key)?
            {
                siblings.push(handle);
            }
        }
        for siblings in index.by_parent.values_mut() {
            siblings.sort_unstable();
        }
        Ok(index)
    }

    fn include_skipped_root(
        &mut self,
        cache: &VtpmCache,
        root: TpmHandle,
    ) -> Result<(), VtpmError> {
        // The original root needs a parent Name only if it can be a descendant.
        let Some(skipped_root) = self.skipped_root.filter(|&handle| handle != root) else {
            return Ok(());
        };
        if let Some(key) = cache.find_by_handle(skipped_root)
            && let Some(siblings) = self.siblings_mut(key)?
        {
            let position = siblings.partition_point(|&child| child < skipped_root);
            siblings.insert(position, skipped_root);
        }
        self.skipped_root = None;
        Ok(())
    }

    fn siblings_mut(&mut self, key: &VtpmKey) -> Result<Option<&mut Vec<TpmHandle>>, VtpmError> {
        if TpmHt::from_handle(key.handle.value()) != Some(TpmHt::Transient)
            || key.parent.object_type == TpmAlgId::Null
        {
            return Ok(None);
        }
        let parent_name = tpm_make_name(&key.parent)?;
        Ok(Some(self.by_parent.entry(parent_name).or_default()))
    }
}

/// A directory of [`VtpmKey`] records indexed by virtual handle and Name.
#[derive(Debug)]
pub struct VtpmCache {
    /// Map from virtual handles to cached keys.
    // Keep multi-kilobyte contexts out of spare buckets and table relocations.
    contexts: HashMap<TpmHandle, Box<CachedKey>>,

    /// Cached handles grouped by Name.
    handles: HashMap<Tpm2bName, BTreeSet<TpmHandle>>,

    /// Live persistent handles reported by the caller, independent of cached records.
    persistent_handles: HashMap<Tpm2bName, BTreeSet<TpmHandle>>,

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
    /// This does not reconcile persistent records. Opening attempts to delete
    /// obsolete session files and malformed or incompatible object records.
    ///
    /// # Errors
    ///
    /// Returns [`VtpmError::CacheBusy`] if the cache is already open (without
    /// waiting) or [`VtpmError::CacheLock`] if opening or locking the lock file
    /// fails. Returns [`VtpmError::Io`] if resolving, creating or reading the
    /// cache directory or reading cache records fails.
    /// Returns [`VtpmError::Crypto`] if computing a loaded object's Name fails.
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
                .map(|(name, handle)| (name, BTreeSet::from([handle])))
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
            self.persistent_handles
                .entry(name)
                .or_default()
                .insert(handle);
        }
        let mut index = None;
        for handle in stale {
            log::debug!("dropping stale persistent entry {handle:08x}");
            let name = &self.contexts[&handle].name;
            if self.persistent_handles.contains_key(name) {
                self.remove_record(handle)?;
            } else {
                self.remove_indexed(handle, &mut index)?;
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
        self.handles.entry(name).or_default().insert(handle);
    }

    fn unpublish_name(&mut self, handle: TpmHandle, name: Tpm2bName) {
        if let Entry::Occupied(mut entry) = self.handles.entry(name) {
            entry.get_mut().remove(&handle);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }

    fn cached_handle_by_name(&self, name: &Tpm2bName) -> Option<TpmHandle> {
        self.handles
            .get(name)
            .and_then(|group| group.first().copied())
    }

    fn persistent_handle_by_name(&self, name: &Tpm2bName) -> Option<TpmHandle> {
        self.persistent_handles
            .get(name)
            .and_then(|group| group.first().copied())
    }

    /// Resolves a TPM Name to the lowest cached handle with that Name, or to
    /// the lowest known live persistent handle if no cached record matches.
    #[must_use]
    pub fn handle_by_name(&self, name: &Tpm2bName) -> Option<TpmHandle> {
        self.cached_handle_by_name(name)
            .or_else(|| self.persistent_handle_by_name(name))
    }

    /// Returns the Name stored in a cached record, not the persistent snapshot.
    #[must_use]
    pub fn cached_name(&self, handle: TpmHandle) -> Option<&Tpm2bName> {
        self.contexts.get(&handle).map(|record| &record.name)
    }

    /// Checks the Name of a handle in the cache or persistent snapshot.
    /// This does not recheck the handle with the TPM.
    #[must_use]
    pub fn has_handle_with_name(&self, handle: TpmHandle, name: &Tpm2bName) -> bool {
        self.cached_name(handle) == Some(name)
            || self
                .persistent_handles
                .get(name)
                .is_some_and(|group| group.contains(&handle))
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
    /// Returns handles from the root to `target_handle`, including both.
    /// A root is either a persistent handle or a cached primary.
    ///
    /// # Errors
    ///
    /// Returns [`VtpmError::Crypto`] if computing a parent Name fails,
    /// [`VtpmError::HandleNotFound`] if a required cache entry is missing, or
    /// [`VtpmError::ParentNotFound`] if a parent cannot be resolved or the cache
    /// contains a cycle.
    pub fn fetch_ancestors(&self, target_handle: TpmHandle) -> Result<Vec<TpmHandle>, VtpmError> {
        let mut current_virtual_handle = target_handle;
        let mut chain = Vec::new();
        let mut visited = HashSet::new();

        if TpmHt::from_handle(target_handle.value()) == Some(TpmHt::Persistent)
            && (self.contexts.contains_key(&target_handle)
                || self
                    .persistent_handles
                    .values()
                    .any(|group| group.contains(&target_handle)))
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
        self.remove_indexed(handle, &mut None)
    }

    /// Removes cached objects in the caller's order as the iterator is consumed.
    ///
    /// Each item pairs the requested handle with its [`Self::remove`] result.
    /// A missing handle yields an empty list. A failed removal may have deleted
    /// some descendants, but its result reports only the error. Iteration can
    /// continue with the next handle after an error.
    pub fn remove_many(
        &mut self,
        handles: impl IntoIterator<Item = TpmHandle>,
    ) -> impl Iterator<Item = (TpmHandle, Result<Vec<TpmHandle>, VtpmError>)> {
        let mut index = None;
        handles
            .into_iter()
            .map(move |handle| (handle, self.remove_indexed(handle, &mut index)))
    }

    fn remove_indexed(
        &mut self,
        handle: TpmHandle,
        index: &mut Option<ChildIndex>,
    ) -> Result<Vec<TpmHandle>, VtpmError> {
        if !self.contexts.contains_key(&handle) {
            return Ok(Vec::new());
        }

        let children = match index {
            Some(children) => {
                children.include_skipped_root(self, handle)?;
                children
            }
            None => index.insert(ChildIndex::new(self, handle)?),
        };

        // Use the Name to find candidates and compare public areas before deletion.
        let mut handles = vec![handle];
        let mut visited = HashSet::from([handle]);
        let mut cursor = 0;
        while let Some(&next) = handles.get(cursor) {
            let record = &self.contexts[&next];
            if let Some(candidates) = children.by_parent.get(&record.name) {
                handles.extend(candidates.iter().copied().filter(|child| {
                    self.contexts
                        .get(child)
                        .is_some_and(|candidate| candidate.key.parent == record.key.public)
                        && visited.insert(*child)
                }));
            }
            cursor += 1;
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
    /// Records are replaced individually, not as a transaction. If a write
    /// fails, earlier writes stand and a retry starts at the failed record.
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
                self.handles
                    .entry(record.name)
                    .or_default()
                    .insert(virtual_handle);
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
        self.persistent_handles.retain(|known_name, group| {
            *known_name == record.name || {
                group.remove(&handle);
                !group.is_empty()
            }
        });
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
                .filter(|stem| {
                    stem.len() == 8 && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
                .and_then(|stem| u32::from_str_radix(stem, 16).ok())
                .map(TpmHandle::new)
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

fn marshal<T: TpmMarshal>(value: &T, writer: &mut TpmWriter) -> Result<(), VtpmError> {
    value.marshal(writer).map_err(VtpmError::Marshal)
}
