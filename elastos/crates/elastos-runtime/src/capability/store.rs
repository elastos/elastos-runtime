//! Capability token storage and revocation
//!
//! Manages:
//! - Global revocation epoch (for mass revocation)
//! - Per-token use counts (for use-limited tokens)
//! - Revocation list (for individual token revocation)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::RwLock;

use super::token::TokenId;

/// Durable reason a granted capability token is permanently inactive across restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DurableInactivity {
    Expired,
    Revoked,
    Exhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TryUseFailure {
    LimitExceeded(u32),
    PersistenceFailed(String),
}

const DEFAULT_MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Capability store - manages token state
///
/// Owns the revocation epoch as an instance field (not process-global),
/// which makes it testable without `serial_test` and ready for
/// multi-runtime scenarios.
pub struct CapabilityStore {
    /// Revocation epoch — all tokens with epoch < this value are rejected.
    epoch: AtomicU64,

    /// Per-token use counts
    use_counts: RwLock<HashMap<TokenId, u32>>,

    /// Subset of `use_counts` durably persisted on disk.
    persisted_use_counts: RwLock<HashMap<TokenId, u32>>,

    /// Tokens that have exhausted their bounded `max_uses` (also mirrored into `revoked_tokens` on disk
    /// for `#706` Undo compatibility with older binaries while keeping `UseLimitExceeded` semantics).
    exhausted_tokens: RwLock<HashSet<TokenId>>,

    /// Individually revoked token IDs (in-memory fail-closed set).
    revoked_tokens: RwLock<HashSet<TokenId>>,

    /// Subset of `revoked_tokens` durably persisted on disk.
    persisted_revoked_tokens: RwLock<HashSet<TokenId>>,

    /// Epoch at which each revoked/counted token was observed, enabling safe epoch compaction.
    entry_epochs: RwLock<HashMap<TokenId, u64>>,

    /// Path for persistence (optional)
    storage_path: Option<PathBuf>,

    /// Maximum serialized size permitted for `revoked_tokens` and `use_counts`.
    max_state_file_bytes: u64,

    /// Tracks whether `epoch` advanced on disk before compacted state + `state_epoch` synced.
    state_epoch_dirty: AtomicBool,

    /// Serializes epoch persistence and in-memory update.
    epoch_write_lock: std::sync::Mutex<()>,
}

impl CapabilityStore {
    /// Create a new in-memory capability store
    pub fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            use_counts: RwLock::new(HashMap::new()),
            persisted_use_counts: RwLock::new(HashMap::new()),
            exhausted_tokens: RwLock::new(HashSet::new()),
            revoked_tokens: RwLock::new(HashSet::new()),
            persisted_revoked_tokens: RwLock::new(HashSet::new()),
            entry_epochs: RwLock::new(HashMap::new()),
            storage_path: None,
            max_state_file_bytes: DEFAULT_MAX_STATE_FILE_BYTES,
            state_epoch_dirty: AtomicBool::new(false),
            epoch_write_lock: std::sync::Mutex::new(()),
        }
    }

    /// Create a capability store with persistence
    pub async fn with_persistence(path: impl AsRef<Path>) -> std::io::Result<Self> {
        Self::with_persistence_and_limit(path, DEFAULT_MAX_STATE_FILE_BYTES).await
    }

    async fn with_persistence_and_limit(
        path: impl AsRef<Path>,
        max_state_file_bytes: u64,
    ) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();

        // Create directory if needed
        fs::create_dir_all(&path)?;

        let store = Self {
            epoch: AtomicU64::new(0),
            use_counts: RwLock::new(HashMap::new()),
            persisted_use_counts: RwLock::new(HashMap::new()),
            exhausted_tokens: RwLock::new(HashSet::new()),
            revoked_tokens: RwLock::new(HashSet::new()),
            persisted_revoked_tokens: RwLock::new(HashSet::new()),
            entry_epochs: RwLock::new(HashMap::new()),
            storage_path: Some(path.clone()),
            max_state_file_bytes,
            state_epoch_dirty: AtomicBool::new(false),
            epoch_write_lock: std::sync::Mutex::new(()),
        };

        // Load persisted state
        store.load_state().await?;

        Ok(store)
    }

    /// Get the current revocation epoch
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    fn write_state_file_atomic(
        dir: &Path,
        filename: &str,
        write_contents: impl FnOnce(&mut fs::File) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let target_path = dir.join(filename);
        let tmp_path = dir.join(format!("{filename}.tmp.{}", uuid::Uuid::new_v4()));
        let write_result = (|| -> std::io::Result<()> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = options.open(&tmp_path)?;
            write_contents(&mut file)?;
            file.sync_all()?;
            fs::rename(&tmp_path, &target_path)?;
            let dir_handle = fs::File::open(dir)?;
            dir_handle.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }

    fn write_u64_durable(path: &Path, filename: &str, value: u64) -> std::io::Result<()> {
        use std::io::Write;
        Self::write_state_file_atomic(path, filename, |file| {
            file.write_all(value.to_string().as_bytes())
        })
    }

    fn write_epoch_durable(path: &Path, epoch: u64) -> std::io::Result<()> {
        Self::write_u64_durable(path, "epoch", epoch)
    }

    fn compact_for_epoch_locked(
        current_epoch: u64,
        revoked: &mut HashSet<TokenId>,
        exhausted: &mut HashSet<TokenId>,
        counts: &mut HashMap<TokenId, u32>,
        epochs: &mut HashMap<TokenId, u64>,
    ) {
        revoked.retain(|id| epochs.get(id).copied().unwrap_or(current_epoch) >= current_epoch);
        exhausted.retain(|id| epochs.get(id).copied().unwrap_or(current_epoch) >= current_epoch);
        counts.retain(|id, _| epochs.get(id).copied().unwrap_or(current_epoch) >= current_epoch);
        epochs.retain(|id, ep| {
            *ep >= current_epoch
                && (revoked.contains(id) || exhausted.contains(id) || counts.contains_key(id))
        });
    }

    /// Advance the epoch durably and return `(old_epoch, new_epoch)` under the write lock.
    pub fn try_advance_epoch_pair(&self) -> std::io::Result<(u64, u64)> {
        let _guard = self
            .epoch_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_epoch = self.epoch.load(Ordering::SeqCst);
        let new_epoch = old_epoch.checked_add(1).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "capability revocation epoch overflow",
            )
        })?;

        if let Some(path) = &self.storage_path {
            // Record pre-advance `state_epoch` BEFORE updating `epoch` so any crash between
            // `write_epoch_durable` and compaction leaves `state_epoch < epoch` on reload.
            Self::write_u64_durable(path, "state_epoch", old_epoch)?;
            self.state_epoch_dirty.store(true, Ordering::SeqCst);
            if let Err(e) = Self::write_epoch_durable(path, new_epoch) {
                self.state_epoch_dirty.store(false, Ordering::SeqCst);
                let epoch_path = path.join("epoch");
                tracing::error!(
                    "CRITICAL: Failed to durably persist epoch to {}: {}. Epoch advance aborted.",
                    epoch_path.display(),
                    e
                );
                return Err(e);
            }
        }

        self.epoch.store(new_epoch, Ordering::SeqCst);

        // Immediately compact obsolete pre-epoch entries under canonical lock order.
        let mut revoked = self
            .revoked_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut exhausted = self
            .exhausted_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut counts = self.use_counts.write().unwrap_or_else(|e| e.into_inner());
        let mut epochs = self.entry_epochs.write().unwrap_or_else(|e| e.into_inner());
        Self::compact_for_epoch_locked(
            new_epoch,
            &mut revoked,
            &mut exhausted,
            &mut counts,
            &mut epochs,
        );
        drop(epochs);
        if let Some(path) = &self.storage_path {
            self.persist_revoked_tokens(&revoked, &exhausted)?;
            *self
                .persisted_revoked_tokens
                .write()
                .unwrap_or_else(|e| e.into_inner()) = revoked.clone();
            self.persist_use_counts(&counts, &exhausted)?;
            *self
                .persisted_use_counts
                .write()
                .unwrap_or_else(|e| e.into_inner()) = counts.clone();
            Self::write_u64_durable(path, "state_epoch", new_epoch)?;
            self.state_epoch_dirty.store(false, Ordering::SeqCst);
        }

        Ok((old_epoch, new_epoch))
    }

    /// Advance the epoch durably (mass revocation).
    ///
    /// Persists, fsyncs file and parent directory, and updates in-memory state
    /// only after durable persistence succeeds.
    pub fn try_advance_epoch(&self) -> std::io::Result<u64> {
        self.try_advance_epoch_pair()
            .map(|(_, new_epoch)| new_epoch)
    }

    /// Advance the epoch (mass revocation), returning the unchanged epoch on failure.
    #[cfg(test)]
    pub fn advance_epoch(&self) -> u64 {
        self.try_advance_epoch()
            .unwrap_or_else(|_| self.epoch.load(Ordering::SeqCst))
    }

    /// Set the epoch to a specific value (for initialization/loading)
    pub fn set_epoch(&self, epoch: u64) {
        self.epoch.store(epoch, Ordering::SeqCst);
    }

    /// Check if a token's epoch is valid
    pub fn is_epoch_valid(&self, token_epoch: u64) -> bool {
        token_epoch >= self.current_epoch()
    }

    /// Get the use count for a token
    pub async fn get_use_count(&self, token_id: &TokenId) -> u32 {
        let counts = self.use_counts.read().unwrap_or_else(|e| e.into_inner());
        counts.get(token_id).copied().unwrap_or(0)
    }

    /// Increment the use count for a token
    ///
    /// Returns the new use count.
    pub async fn increment_use_count(&self, token_id: &TokenId) -> u32 {
        let mut counts = self.use_counts.write().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(*token_id).or_insert(0);
        *count += 1;
        *count
    }

    /// Check if a token has exceeded its use limit
    pub async fn has_exceeded_uses(&self, token_id: &TokenId, max_uses: u32) -> bool {
        self.get_use_count(token_id).await >= max_uses
    }

    /// Atomically check-and-increment: if current count < max_uses, increment and
    /// return Ok(new_count). Otherwise return Err(current_count).
    ///
    /// This prevents the TOCTOU race in separate read-then-write use-count checks.
    pub async fn try_use_token(&self, token_id: &TokenId, max_uses: u32) -> Result<u32, u32> {
        match self.try_use_token_durable(token_id, max_uses).await {
            Ok(n) => Ok(n),
            Err(TryUseFailure::LimitExceeded(current)) => Err(current),
            Err(TryUseFailure::PersistenceFailed(_)) => Err(0),
        }
    }

    pub(crate) async fn try_use_token_durable(
        &self,
        token_id: &TokenId,
        max_uses: u32,
    ) -> Result<u32, TryUseFailure> {
        let _epoch_guard = self
            .epoch_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut revoked = self
            .revoked_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut exhausted = self
            .exhausted_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut counts = self.use_counts.write().unwrap_or_else(|e| e.into_inner());
        let mut epochs = self.entry_epochs.write().unwrap_or_else(|e| e.into_inner());
        let current_epoch = self.current_epoch();
        Self::compact_for_epoch_locked(
            current_epoch,
            &mut revoked,
            &mut exhausted,
            &mut counts,
            &mut epochs,
        );
        let current = counts.get(token_id).copied().unwrap_or(0);
        if current >= max_uses {
            return Err(TryUseFailure::LimitExceeded(current));
        }
        let new_count = current + 1;
        let had_epoch = epochs.contains_key(token_id);
        let was_exhausted = exhausted.contains(token_id);
        counts.insert(*token_id, new_count);
        epochs.entry(*token_id).or_insert(current_epoch);
        let became_exhausted = new_count >= max_uses;
        if became_exhausted {
            exhausted.insert(*token_id);
        }
        if let Some(path) = &self.storage_path {
            let dirty = self.state_epoch_dirty.load(Ordering::SeqCst);
            // Commit `revoked_tokens` BEFORE `use_counts` when exhaustion occurs so an Undo crash
            // between the two files always fails closed on older binaries (which only read `revoked_tokens`).
            if became_exhausted || dirty {
                if let Err(err) = self.persist_revoked_tokens(&revoked, &exhausted) {
                    if current == 0 {
                        counts.remove(token_id);
                    } else {
                        counts.insert(*token_id, current);
                    }
                    if became_exhausted && !was_exhausted {
                        exhausted.remove(token_id);
                    }
                    if !had_epoch && current == 0 && !revoked.contains(token_id) && !was_exhausted {
                        epochs.remove(token_id);
                    }
                    tracing::warn!(
                        error = %err,
                        "Failed to persist capability revoked/exhausted tokens; failing closed"
                    );
                    return Err(TryUseFailure::PersistenceFailed(err.to_string()));
                }
                *self
                    .persisted_revoked_tokens
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = revoked.clone();
            }
            if let Err(err) = self.persist_use_counts(&counts, &exhausted) {
                // If `revoked_tokens` already recorded exhaustion on disk, keep in-memory `exhausted`
                // and `counts` consistent with fail-closed behavior while still returning PersistenceFailed.
                if !became_exhausted {
                    if current == 0 {
                        counts.remove(token_id);
                    } else {
                        counts.insert(*token_id, current);
                    }
                    if !had_epoch && current == 0 && !revoked.contains(token_id) && !was_exhausted {
                        epochs.remove(token_id);
                    }
                }
                tracing::warn!(
                    error = %err,
                    "Failed to persist capability token use count; failing closed"
                );
                return Err(TryUseFailure::PersistenceFailed(err.to_string()));
            }
            *self
                .persisted_use_counts
                .write()
                .unwrap_or_else(|e| e.into_inner()) = counts.clone();
            if dirty {
                Self::write_u64_durable(path, "state_epoch", current_epoch)
                    .map_err(|err| TryUseFailure::PersistenceFailed(err.to_string()))?;
                self.state_epoch_dirty.store(false, Ordering::SeqCst);
            }
        }
        Ok(new_count)
    }

    /// Revoke a specific token
    pub async fn revoke_token(&self, token_id: TokenId) -> std::io::Result<()> {
        let _epoch_guard = self
            .epoch_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut revoked = self
            .revoked_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut exhausted = self
            .exhausted_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut counts = self.use_counts.write().unwrap_or_else(|e| e.into_inner());
        let mut epochs = self.entry_epochs.write().unwrap_or_else(|e| e.into_inner());
        let current_epoch = self.current_epoch();
        Self::compact_for_epoch_locked(
            current_epoch,
            &mut revoked,
            &mut exhausted,
            &mut counts,
            &mut epochs,
        );
        let was_present = !revoked.insert(token_id);
        let had_epoch = epochs.contains_key(&token_id);
        epochs.entry(token_id).or_insert(current_epoch);
        // Serialize the snapshot and its replacement under the same lock.
        // For bounded-capacity InvalidData errors before disk publish, keep state loadable;
        // for I/O errors, keep in-memory revocation while only updating `persisted_revoked_tokens` on success.
        if let Err(err) = self.persist_revoked_tokens(&revoked, &exhausted) {
            if err.kind() == std::io::ErrorKind::InvalidData && !was_present {
                revoked.remove(&token_id);
                if !had_epoch && !exhausted.contains(&token_id) && !counts.contains_key(&token_id) {
                    epochs.remove(&token_id);
                }
            }
            return Err(err);
        }
        if let Some(path) = &self.storage_path {
            *self
                .persisted_revoked_tokens
                .write()
                .unwrap_or_else(|e| e.into_inner()) = revoked.clone();
            if self.state_epoch_dirty.load(Ordering::SeqCst) {
                self.persist_use_counts(&counts, &exhausted)?;
                *self
                    .persisted_use_counts
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = counts.clone();
                Self::write_u64_durable(path, "state_epoch", current_epoch)?;
                self.state_epoch_dirty.store(false, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    /// Check if a specific token is revoked
    pub async fn is_token_revoked(&self, token_id: &TokenId) -> bool {
        let revoked = self
            .revoked_tokens
            .read()
            .unwrap_or_else(|e| e.into_inner());
        revoked.contains(token_id)
    }

    /// Returns a durable inactivity reason if the token is permanently invalid across restarts
    /// (time-expired, below persisted epoch, or durably persisted in `revoked_tokens`).
    pub(crate) async fn durable_inactivity(
        &self,
        token: &super::token::CapabilityToken,
    ) -> Option<DurableInactivity> {
        let now = crate::primitives::time::SecureTimestamp::now();
        if token
            .expiry()
            .is_some_and(|exp| exp.unix_secs <= now.unix_secs)
        {
            return Some(DurableInactivity::Expired);
        }
        let revoked_in_store = if self.storage_path.is_some() {
            self.persisted_revoked_tokens
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&token.id)
        } else {
            self.revoked_tokens
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&token.id)
        };
        if token.constraints.epoch < self.current_epoch() || revoked_in_store {
            return Some(DurableInactivity::Revoked);
        }
        if let Some(max_uses) = token.constraints.max_uses {
            let used_in_store = if self.storage_path.is_some() {
                self.persisted_use_counts
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&token.id)
                    .copied()
                    .unwrap_or(0)
            } else {
                self.use_counts
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&token.id)
                    .copied()
                    .unwrap_or(0)
            };
            if used_in_store >= max_uses {
                return Some(DurableInactivity::Exhausted);
            }
        }
        None
    }

    /// Returns true if a token is expired, invalidated by epoch/revocation, or has exhausted uses.
    pub async fn is_token_inactive(&self, token: &super::token::CapabilityToken) -> bool {
        if self.durable_inactivity(token).await.is_some() {
            return true;
        }
        if self.is_token_revoked(&token.id).await {
            return true;
        }
        if let Some(max_uses) = token.constraints.max_uses {
            return self.get_use_count(&token.id).await >= max_uses;
        }
        false
    }

    /// Persist state to disk
    pub async fn persist(&self) -> std::io::Result<()> {
        if let Some(path) = &self.storage_path {
            let _guard = self
                .epoch_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let current_epoch = self.current_epoch();
            Self::write_epoch_durable(path, current_epoch)?;

            let mut revoked = self
                .revoked_tokens
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let mut exhausted = self
                .exhausted_tokens
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let mut counts = self.use_counts.write().unwrap_or_else(|e| e.into_inner());
            let mut epochs = self.entry_epochs.write().unwrap_or_else(|e| e.into_inner());
            Self::compact_for_epoch_locked(
                current_epoch,
                &mut revoked,
                &mut exhausted,
                &mut counts,
                &mut epochs,
            );
            drop(epochs);
            self.persist_revoked_tokens(&revoked, &exhausted)?;
            *self
                .persisted_revoked_tokens
                .write()
                .unwrap_or_else(|e| e.into_inner()) = revoked.clone();
            self.persist_use_counts(&counts, &exhausted)?;
            *self
                .persisted_use_counts
                .write()
                .unwrap_or_else(|e| e.into_inner()) = counts.clone();
            Self::write_u64_durable(path, "state_epoch", current_epoch)?;
            self.state_epoch_dirty.store(false, Ordering::SeqCst);
        }
        Ok(())
    }

    fn read_bounded_state_file(path: &Path, max_bytes: u64) -> std::io::Result<Option<String>> {
        use std::io::Read as _;
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid capability state file {}", path.display()),
            ));
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(path)?;
        let fmeta = file.metadata()?;
        if !fmeta.is_file() || fmeta.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("oversized capability state file {}", path.display()),
            ));
        }
        let mut content = String::with_capacity(fmeta.len() as usize);
        (&mut file)
            .take(max_bytes + 1)
            .read_to_string(&mut content)?;
        if content.len() as u64 > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("oversized capability state file {}", path.display()),
            ));
        }
        Ok(Some(content))
    }

    /// Load state from disk (fail closed if an existing epoch or revocation file is unreadable/corrupt).
    async fn load_state(&self) -> std::io::Result<()> {
        const MAX_EPOCH_FILE_BYTES: u64 = 64;
        if let Some(path) = &self.storage_path {
            // Load epoch
            let epoch_path = path.join("epoch");
            if let Some(content) = Self::read_bounded_state_file(&epoch_path, MAX_EPOCH_FILE_BYTES)?
            {
                let epoch = content.trim().parse::<u64>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("invalid persisted epoch {}: {}", epoch_path.display(), e),
                    )
                })?;
                self.set_epoch(epoch);
            }
            let loaded_epoch = self.current_epoch();

            let state_epoch_path = path.join("state_epoch");
            let state_epoch = if let Some(content) =
                Self::read_bounded_state_file(&state_epoch_path, MAX_EPOCH_FILE_BYTES)?
            {
                Some(content.trim().parse::<u64>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "invalid persisted state_epoch {}: {}",
                            state_epoch_path.display(),
                            e
                        ),
                    )
                })?)
            } else {
                None
            };
            // An older binary can advance `epoch` and write new revocations without updating
            // `state_epoch` after Undo. Retain all entries and tag them with loaded_epoch below;
            // their original epoch cannot be established safely from these legacy files.
            self.state_epoch_dirty.store(
                state_epoch.is_some_and(|se| se < loaded_epoch),
                Ordering::SeqCst,
            );

            // Load persisted use counts first so exhausted tokens are separated from explicit
            // revocations (preserving UseLimitExceeded while `#706` Undo still sees `revoked_tokens`).
            let use_counts_path = path.join("use_counts");
            if let Some(content) =
                Self::read_bounded_state_file(&use_counts_path, self.max_state_file_bytes)?
            {
                let mut exhausted = self
                    .exhausted_tokens
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                let mut counts = self.use_counts.write().unwrap_or_else(|e| e.into_inner());
                let mut epochs = self.entry_epochs.write().unwrap_or_else(|e| e.into_inner());
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut parts = trimmed.split(':');
                    let id_hex = parts.next().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid use count entry in {}", use_counts_path.display()),
                        )
                    })?;
                    let count_str = parts.next().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid use count entry in {}", use_counts_path.display()),
                        )
                    })?;
                    let exhausted_flag = match parts.next() {
                        Some("1") => true,
                        Some("0") | None => false,
                        Some(_) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("invalid exhausted flag in {}", use_counts_path.display()),
                            ));
                        }
                    };
                    if parts.next().is_some() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid trailing field in {}", use_counts_path.display()),
                        ));
                    }
                    let bytes = hex::decode(id_hex.trim()).map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid token id in {}: {}", use_counts_path.display(), e),
                        )
                    })?;
                    if bytes.len() != 16 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid token id length in {}", use_counts_path.display()),
                        ));
                    }
                    let count = count_str.trim().parse::<u32>().map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid use count in {}: {}", use_counts_path.display(), e),
                        )
                    })?;
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&bytes);
                    let id = TokenId(arr);
                    counts.insert(id, count);
                    if exhausted_flag {
                        exhausted.insert(id);
                    }
                    epochs.entry(id).or_insert(loaded_epoch);
                }
                *self
                    .persisted_use_counts
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = counts.clone();
            }

            // Load revoked tokens
            let revoked_path = path.join("revoked_tokens");
            if let Some(content) =
                Self::read_bounded_state_file(&revoked_path, self.max_state_file_bytes)?
            {
                let mut revoked = self
                    .revoked_tokens
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                let exhausted = self
                    .exhausted_tokens
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                let mut epochs = self.entry_epochs.write().unwrap_or_else(|e| e.into_inner());
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let bytes = hex::decode(trimmed).map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "invalid revoked token entry in {}: {}",
                                revoked_path.display(),
                                e
                            ),
                        )
                    })?;
                    if bytes.len() != 16 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid revoked token length in {}", revoked_path.display()),
                        ));
                    }
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&bytes);
                    let id = TokenId(arr);
                    if !exhausted.contains(&id) {
                        revoked.insert(id);
                    }
                    epochs.entry(id).or_insert(loaded_epoch);
                }
                *self
                    .persisted_revoked_tokens
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = revoked.clone();
            }
        }
        Ok(())
    }

    fn write_bounded_state_bytes(&self, filename: &str, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        if bytes.len() as u64 > self.max_state_file_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "capability state file {} exceeds maximum size ({} > {})",
                    filename,
                    bytes.len(),
                    self.max_state_file_bytes
                ),
            ));
        }
        if let Some(path) = &self.storage_path {
            Self::write_state_file_atomic(path, filename, |file| file.write_all(bytes))?;
        }
        Ok(())
    }

    /// Persist revoked + exhausted tokens to disk (`revoked_tokens` stays pure hex lines for `#706` Undo).
    fn persist_revoked_tokens(
        &self,
        revoked: &HashSet<TokenId>,
        exhausted: &HashSet<TokenId>,
    ) -> std::io::Result<()> {
        use std::io::Write;
        let mut buf = Vec::new();
        for id in revoked.union(exhausted) {
            writeln!(buf, "{}", hex::encode(id.0))?;
        }
        self.write_bounded_state_bytes("revoked_tokens", &buf)
    }

    /// Persist token use counts to disk (atomic write via temp + rename, bounded to `max_state_file_bytes`)
    fn persist_use_counts(
        &self,
        counts: &HashMap<TokenId, u32>,
        exhausted: &HashSet<TokenId>,
    ) -> std::io::Result<()> {
        use std::io::Write;
        let mut buf = Vec::new();
        for (id, count) in counts {
            if *count > 0 {
                let flag = u8::from(exhausted.contains(id));
                writeln!(buf, "{}:{count}:{flag}", hex::encode(id.0))?;
            }
        }
        self.write_bounded_state_bytes("use_counts", &buf)
    }
}

impl Default for CapabilityStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn persistence_reports_a_failed_revocation_list_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = CapabilityStore::with_persistence(dir.path()).await.unwrap();
        std::fs::create_dir(dir.path().join("revoked_tokens")).unwrap();
        assert!(
            store.persist().await.is_err(),
            "a failed revoke-list write must reach the caller"
        );
    }

    #[test]
    fn test_epoch() {
        let store = CapabilityStore::new();

        assert_eq!(store.current_epoch(), 0);

        let new_epoch = store.advance_epoch();
        assert_eq!(new_epoch, 1);
        assert_eq!(store.current_epoch(), 1);

        assert!(store.is_epoch_valid(1));
        assert!(!store.is_epoch_valid(0));
    }

    #[tokio::test]
    async fn test_use_counts() {
        let store = CapabilityStore::new();
        let token_id = TokenId::new();

        assert_eq!(store.get_use_count(&token_id).await, 0);

        store.increment_use_count(&token_id).await;
        assert_eq!(store.get_use_count(&token_id).await, 1);

        store.increment_use_count(&token_id).await;
        assert_eq!(store.get_use_count(&token_id).await, 2);

        assert!(!store.has_exceeded_uses(&token_id, 3).await);
        assert!(store.has_exceeded_uses(&token_id, 2).await);
    }

    #[tokio::test]
    async fn test_token_revocation() {
        let store = CapabilityStore::new();
        let token_id = TokenId::new();

        assert!(!store.is_token_revoked(&token_id).await);

        store.revoke_token(token_id).await.unwrap();
        assert!(store.is_token_revoked(&token_id).await);
    }

    #[tokio::test]
    async fn test_persistence() {
        let temp_dir = tempfile::tempdir().unwrap();

        // Create store and add some state
        {
            let store = CapabilityStore::with_persistence(temp_dir.path())
                .await
                .unwrap();
            store.advance_epoch();
            store.advance_epoch();

            let token_id = TokenId::from_bytes([1u8; 16]);
            store.revoke_token(token_id).await.unwrap();
            store.persist().await.unwrap();
        }

        // Load in new store
        {
            let store = CapabilityStore::with_persistence(temp_dir.path())
                .await
                .unwrap();
            assert_eq!(store.current_epoch(), 2);

            let token_id = TokenId::from_bytes([1u8; 16]);
            assert!(store.is_token_revoked(&token_id).await);
        }
    }

    #[tokio::test]
    async fn test_try_advance_epoch_fails_when_epoch_target_is_directory() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        assert_eq!(store.current_epoch(), 0);
        // Replacing `epoch` with a non-empty directory makes rename fail reliably.
        let epoch_dir = temp_dir.path().join("epoch");
        fs::create_dir(&epoch_dir).unwrap();
        fs::write(epoch_dir.join("keep"), b"x").unwrap();

        let err = store.try_advance_epoch().unwrap_err();
        assert!(err.raw_os_error().is_some());
        assert_eq!(store.current_epoch(), 0);
    }

    #[tokio::test]
    async fn test_load_state_fails_closed_on_corrupted_epoch() {
        let temp_dir = tempfile::tempdir().unwrap();
        fs::write(temp_dir.path().join("epoch"), b"").unwrap();
        let err = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .err()
            .expect("empty/corrupted epoch file must fail closed instead of resetting to 0");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn test_use_counts_persist_across_reload() {
        let temp_dir = tempfile::tempdir().unwrap();
        let token_id = TokenId::from_bytes([7u8; 16]);
        {
            let store = CapabilityStore::with_persistence(temp_dir.path())
                .await
                .unwrap();
            assert_eq!(store.try_use_token(&token_id, 1).await, Ok(1));
            assert_eq!(store.try_use_token(&token_id, 1).await, Err(1));
        }

        let reloaded = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        assert_eq!(reloaded.get_use_count(&token_id).await, 1);
        assert_eq!(reloaded.try_use_token(&token_id, 1).await, Err(1));
    }

    #[tokio::test]
    async fn test_try_use_token_fails_closed_when_use_counts_target_is_directory() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        fs::create_dir(temp_dir.path().join("use_counts")).unwrap();
        let token_id = TokenId::from_bytes([9u8; 16]);
        assert!(matches!(
            store.try_use_token_durable(&token_id, 1).await,
            Err(TryUseFailure::PersistenceFailed(_))
        ));
        // Exhaustion already reached revoked_tokens for Undo, so memory also stays spent.
        assert_eq!(store.get_use_count(&token_id).await, 1);
        assert_eq!(
            store.try_use_token_durable(&token_id, 1).await,
            Err(TryUseFailure::LimitExceeded(1))
        );
    }

    #[tokio::test]
    async fn test_bounded_writer_and_epoch_compaction_keep_store_reloadable() {
        let temp_dir = tempfile::tempdir().unwrap();
        // Each revoked_tokens line is 33 bytes, so 100 bytes allows at most 3 entries.
        let store = CapabilityStore::with_persistence_and_limit(temp_dir.path(), 100)
            .await
            .unwrap();
        for i in 1u8..=3 {
            store
                .revoke_token(TokenId::from_bytes([i; 16]))
                .await
                .unwrap();
        }
        let err = store
            .revoke_token(TokenId::from_bytes([4u8; 16]))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // Existing persisted state remains safely loadable (never exceeds loader limit).
        let reloaded = CapabilityStore::with_persistence_and_limit(temp_dir.path(), 100)
            .await
            .unwrap();
        // Advancing epoch makes the 3 epoch-0 revocations redundant and compacts them away.
        assert_eq!(reloaded.try_advance_epoch_pair().unwrap(), (0, 1));
        reloaded
            .revoke_token(TokenId::from_bytes([4u8; 16]))
            .await
            .unwrap();
        assert!(
            reloaded
                .is_token_revoked(&TokenId::from_bytes([4u8; 16]))
                .await
        );
        assert!(
            !reloaded
                .is_token_revoked(&TokenId::from_bytes([1u8; 16]))
                .await
        );
        assert!(reloaded.entry_epochs.read().unwrap().len() <= 1);
    }

    #[tokio::test]
    async fn test_exhausted_once_token_writes_revoked_tokens_for_undo_and_retains_uncertain_epoch()
    {
        let temp_dir = tempfile::tempdir().unwrap();
        let once_id = TokenId::from_bytes([11u8; 16]);
        {
            let store = CapabilityStore::with_persistence(temp_dir.path())
                .await
                .unwrap();
            assert_eq!(store.try_use_token_durable(&once_id, 1).await, Ok(1));
            // Old binary on Undo reads `revoked_tokens` and MUST see `once_id`!
            let revoked_raw = fs::read_to_string(temp_dir.path().join("revoked_tokens")).unwrap();
            assert!(revoked_raw.contains(&hex::encode(once_id.0)));
        }

        // Current binary still sees UseLimitExceeded (NOT TokenRevoked) on reopen.
        let reopened = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        assert!(!reopened.is_token_revoked(&once_id).await);
        assert_eq!(
            reopened.try_use_token_durable(&once_id, 1).await,
            Err(TryUseFailure::LimitExceeded(1))
        );

        // Simulate crash after `epoch` advanced to 1 while `state_epoch` remained 0 and files
        // still contain entries whose epoch is uncertain: retain them conservatively.
        fs::write(temp_dir.path().join("state_epoch"), b"0").unwrap();
        fs::write(temp_dir.path().join("epoch"), b"1").unwrap();
        let crashed_reload = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        assert_eq!(crashed_reload.current_epoch(), 1);
        assert_eq!(crashed_reload.get_use_count(&once_id).await, 1);
        assert!(fs::read_to_string(temp_dir.path().join("revoked_tokens"))
            .unwrap()
            .contains(&hex::encode(once_id.0)));
        assert_eq!(
            fs::read_to_string(temp_dir.path().join("state_epoch")).unwrap(),
            "0"
        );
    }

    #[tokio::test]
    async fn test_exhausted_once_token_writes_revoked_tokens_before_use_counts_on_fault() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        let once_id = TokenId::from_bytes([21u8; 16]);
        fs::create_dir(temp_dir.path().join("use_counts")).unwrap();

        let res = store.try_use_token_durable(&once_id, 1).await;
        assert!(matches!(res, Err(TryUseFailure::PersistenceFailed(_))));

        // Even when `use_counts` failed, `revoked_tokens` already committed first so Undo fails closed.
        let revoked_raw = fs::read_to_string(temp_dir.path().join("revoked_tokens")).unwrap();
        assert!(revoked_raw.contains(&hex::encode(once_id.0)));

        // Reloading (after removing the obstructing directory) still sees the token disabled.
        fs::remove_dir(temp_dir.path().join("use_counts")).unwrap();
        let reloaded = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        assert!(reloaded.is_token_revoked(&once_id).await);
    }

    #[tokio::test]
    async fn test_try_advance_epoch_propagates_compaction_failure_and_serializes_mutations() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(
            CapabilityStore::with_persistence(temp_dir.path())
                .await
                .unwrap(),
        );
        // Obstruct `revoked_tokens` compaction target with a directory so post-epoch compaction fails.
        fs::create_dir(temp_dir.path().join("revoked_tokens")).unwrap();
        let err = store.try_advance_epoch_pair().unwrap_err();
        assert!(err.kind() == std::io::ErrorKind::IsADirectory || !err.to_string().is_empty());
        assert_eq!(store.current_epoch(), 1);
        fs::remove_dir(temp_dir.path().join("revoked_tokens")).unwrap();

        // Next mutation under epoch_write_lock heals dirty state_epoch and retains new-epoch state.
        let new_tok = TokenId::from_bytes([33u8; 16]);
        store.revoke_token(new_tok).await.unwrap();
        assert_eq!(
            fs::read_to_string(temp_dir.path().join("state_epoch")).unwrap(),
            "1"
        );
        let reloaded = CapabilityStore::with_persistence(temp_dir.path())
            .await
            .unwrap();
        assert!(reloaded.is_token_revoked(&new_tok).await);

        // Concurrent epoch advances and revocations serialize cleanly under epoch_write_lock.
        let s1 = std::sync::Arc::clone(&store);
        let s2 = std::sync::Arc::clone(&store);
        let t1 = tokio::spawn(async move {
            for _ in 0..8 {
                let _ = s1.try_advance_epoch_pair().unwrap();
            }
        });
        let t2 = tokio::spawn(async move {
            for i in 0..8u8 {
                s2.revoke_token(TokenId::from_bytes([100 + i; 16]))
                    .await
                    .unwrap();
            }
        });
        t1.await.unwrap();
        t2.await.unwrap();
        assert_eq!(
            fs::read_to_string(temp_dir.path().join("state_epoch")).unwrap(),
            store.current_epoch().to_string()
        );
    }
    #[tokio::test]
    async fn old_format_revocations_load_without_state_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let id = TokenId::from_bytes([41; 16]);
        fs::write(dir.path().join("epoch"), "3").unwrap();
        fs::write(
            dir.path().join("revoked_tokens"),
            format!("{}\n", hex::encode(id.0)),
        )
        .unwrap();
        let store = CapabilityStore::with_persistence(dir.path()).await.unwrap();
        assert_eq!(store.current_epoch(), 3);
        assert!(store.is_token_revoked(&id).await);
    }

    #[tokio::test]
    async fn undo_epoch_advance_preserves_old_binary_revocations_on_reupgrade() {
        let dir = tempfile::tempdir().unwrap();
        let id = TokenId::from_bytes([42; 16]);
        let counted = TokenId::from_bytes([43; 16]);
        let store = CapabilityStore::with_persistence(dir.path()).await.unwrap();
        store.try_advance_epoch().unwrap();
        drop(store);
        // An older binary advances only `epoch`, then writes new-epoch records.
        fs::write(dir.path().join("epoch"), "2").unwrap();
        fs::write(
            dir.path().join("revoked_tokens"),
            format!("{}\n", hex::encode(id.0)),
        )
        .unwrap();
        fs::write(
            dir.path().join("use_counts"),
            format!("{}:1:0\n", hex::encode(counted.0)),
        )
        .unwrap();
        let store = CapabilityStore::with_persistence(dir.path()).await.unwrap();
        assert_eq!(store.current_epoch(), 2);
        assert!(store.is_token_revoked(&id).await);
        assert_eq!(store.get_use_count(&counted).await, 1);
        assert_eq!(store.entry_epochs.read().unwrap().get(&id), Some(&2));
        store.persist().await.unwrap();
        drop(store);
        let store = CapabilityStore::with_persistence(dir.path()).await.unwrap();
        assert!(store.is_token_revoked(&id).await);
        assert_eq!(store.get_use_count(&counted).await, 1);
    }

    #[tokio::test]
    async fn oversized_use_counts_is_refused_at_load() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("use_counts"), " ".repeat(101)).unwrap();
        let err = CapabilityStore::with_persistence_and_limit(dir.path(), 100)
            .await
            .err()
            .expect("oversized counts must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
