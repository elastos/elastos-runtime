//! Prelisting orphan garbage collection and per-minter prelisting quotas (#649).
//!
//! Fresh mints replicate their encrypted folders to remote custody pool members
//! with `prelisting = true` before the listing is published on-chain / cataloged.
//! If a creator abandons a mint before listing, these helpers bound both how many
//! prelisting replicas one minter may accumulate in a pool and how long an
//! unpromoted replica remains pinned.
//!
//! Expiry deadlines are stored in the additive `custody-prelisting-expiries.json`
//! sidecar (NOT inside `MemberCopyV1`, which uses `#[serde(deny_unknown_fields)]`
//! in RC.2 `custody-member-copies.json`) so version Undo to RC.2 stays seamless.

use super::{
    ensure_owner_only_dir, member_copies_path, present, protected_content_root,
    read_owner_only_file, MemberCopiesFileV1, MemberCopyV1, OtherOwners, MAX_MEMBER_COPIES,
    MAX_MEMBER_COPIES_FILE_BYTES, MEMBER_COPIES_SCHEMA_V1,
};
use elastos_runtime::provider::ProviderRegistry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Maximum lifetime of an unpromoted `prelisting = true` member copy before
/// it is treated as an orphan and eligible for unpinning (7 days).
pub(crate) const PRELISTING_ORPHAN_TTL_SECS: u64 = 7 * 86_400;

/// Maximum active (unexpired) prelisting copies one minter may keep per pool.
pub(crate) const MAX_PRELISTING_COPIES_PER_MINTER: usize = 16;

/// Maximum cumulative bytes across active prelisting copies one minter may keep per pool (2 GiB).
pub(crate) const MAX_PRELISTING_BYTES_PER_MINTER: u64 = 2 * 1024 * 1024 * 1024;

const PRELISTING_EXPIRIES_FILE: &str = "custody-prelisting-expiries.json";
const PRELISTING_EXPIRIES_SCHEMA_V1: &str =
    "elastos.protected-content.custody-prelisting-expiries/v1";
const MAX_PRELISTING_EXPIRIES_FILE_BYTES: usize = 512 * 1024;

/// Single lock governing both `custody-member-copies.json` and
/// `custody-prelisting-expiries.json` so promoted copies can never retain
/// active GC expiries across interleaved record/sweep operations.
static MEMBER_COPY_STATE_LOCK: Mutex<()> = Mutex::new(());

/// Whether this node owns the IPFS pin for a copy or borrows an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberCopyOwnership {
    Owned,
    Borrowed,
}

impl MemberCopyOwnership {
    fn from_borrowed(borrowed: bool) -> Self {
        if borrowed {
            Self::Borrowed
        } else {
            Self::Owned
        }
    }

    fn is_borrowed(self) -> bool {
        matches!(self, Self::Borrowed)
    }

    fn merge(self, incoming_borrowed: bool) -> Self {
        if !incoming_borrowed || self == Self::Owned {
            Self::Owned
        } else {
            Self::Borrowed
        }
    }
}

/// Typed lifecycle of one `(pool_fingerprint, cid)` member copy decoded from
/// the RC.2 `custody-member-copies.json` + `custody-prelisting-expiries.json`
/// boundary. `Promoted` has no `expires_at`, making promoted+active-GC states
/// unrepresentable on save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberCopyLifecycle {
    Prelisting {
        ownership: MemberCopyOwnership,
        expires_at: Option<u64>,
    },
    Promoted {
        ownership: MemberCopyOwnership,
    },
    Removed,
}

impl MemberCopyLifecycle {
    pub(crate) fn from_persisted(copy: &MemberCopyV1, expiry: Option<u64>) -> Self {
        let ownership = MemberCopyOwnership::from_borrowed(copy.borrowed);
        if copy.prelisting {
            Self::Prelisting {
                ownership,
                expires_at: expiry,
            }
        } else {
            Self::Promoted { ownership }
        }
    }

    pub(crate) fn apply_record(
        self,
        incoming_borrowed: bool,
        incoming_prelisting: bool,
        now: u64,
    ) -> Self {
        match self {
            Self::Prelisting {
                ownership,
                expires_at,
            } => {
                let ownership = ownership.merge(incoming_borrowed);
                if incoming_prelisting {
                    let refreshed = effective_prelisting_expires_at(now, None);
                    Self::Prelisting {
                        ownership,
                        expires_at: Some(expires_at.unwrap_or(refreshed).max(refreshed)),
                    }
                } else {
                    Self::Promoted { ownership }
                }
            }
            Self::Promoted { ownership } => Self::Promoted {
                ownership: ownership.merge(incoming_borrowed),
            },
            Self::Removed => {
                let ownership = MemberCopyOwnership::from_borrowed(incoming_borrowed);
                if incoming_prelisting {
                    Self::Prelisting {
                        ownership,
                        expires_at: Some(effective_prelisting_expires_at(now, None)),
                    }
                } else {
                    Self::Promoted { ownership }
                }
            }
        }
    }

    pub(crate) fn prelisting_expiry(self) -> Option<u64> {
        match self {
            Self::Prelisting { expires_at, .. } => expires_at,
            Self::Promoted { .. } | Self::Removed => None,
        }
    }
}

/// Per-pool map of `cid -> expires_at` for unpromoted `prelisting` copies.
pub(crate) type PrelistingExpiries = BTreeMap<String, BTreeMap<String, u64>>;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PrelistingExpiriesFileV1 {
    schema: String,
    #[serde(default)]
    entries: PrelistingExpiries,
}

fn prelisting_expiries_path(data_dir: &Path) -> PathBuf {
    protected_content_root(data_dir).join(PRELISTING_EXPIRIES_FILE)
}

fn load_member_copies_unlocked(data_dir: &Path) -> anyhow::Result<Vec<MemberCopyV1>> {
    let path = member_copies_path(data_dir);
    if !present(&path)? {
        return Ok(Vec::new());
    }
    let bytes = read_owner_only_file(&path, MAX_MEMBER_COPIES_FILE_BYTES, "custody member copies")?;
    let file: MemberCopiesFileV1 = serde_json::from_slice(&bytes)?;
    if file.schema != MEMBER_COPIES_SCHEMA_V1 || file.copies.len() > MAX_MEMBER_COPIES {
        anyhow::bail!("custody member copies are not a known record");
    }
    Ok(file.copies)
}

fn load_prelisting_expiries_unlocked(data_dir: &Path) -> anyhow::Result<PrelistingExpiries> {
    let path = prelisting_expiries_path(data_dir);
    if !present(&path)? {
        return Ok(PrelistingExpiries::new());
    }
    let bytes = read_owner_only_file(
        &path,
        MAX_PRELISTING_EXPIRIES_FILE_BYTES,
        "custody prelisting expiries",
    )?;
    let file: PrelistingExpiriesFileV1 = serde_json::from_slice(&bytes)?;
    if file.schema != PRELISTING_EXPIRIES_SCHEMA_V1 {
        anyhow::bail!("custody prelisting expiries are not a known record");
    }
    Ok(file.entries)
}

pub(super) fn read_member_copies_snapshot(data_dir: &Path) -> anyhow::Result<Vec<MemberCopyV1>> {
    let _guard = MEMBER_COPY_STATE_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("member copy state lock is poisoned"))?;
    load_member_copies_unlocked(data_dir)
}

fn read_member_copy_state_snapshot(
    data_dir: &Path,
) -> anyhow::Result<(Vec<MemberCopyV1>, PrelistingExpiries)> {
    let _guard = MEMBER_COPY_STATE_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("member copy state lock is poisoned"))?;
    Ok((
        load_member_copies_unlocked(data_dir)?,
        load_prelisting_expiries_unlocked(data_dir)?,
    ))
}

fn normalize_expiries_for_copies(copies: &[MemberCopyV1], expiries: &mut PrelistingExpiries) {
    let prelisting_keys: BTreeSet<(&str, &str)> = copies
        .iter()
        .filter(|copy| copy.prelisting)
        .map(|copy| (copy.pool_fingerprint.as_str(), copy.cid.as_str()))
        .collect();
    expiries.retain(|pool, cids| {
        cids.retain(|cid, _| prelisting_keys.contains(&(pool.as_str(), cid.as_str())));
        !cids.is_empty()
    });
}

pub(crate) fn update_member_copy_state<T>(
    data_dir: &Path,
    change: impl FnOnce(&mut Vec<MemberCopyV1>, &mut PrelistingExpiries) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let _guard = MEMBER_COPY_STATE_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("member copy state lock is poisoned"))?;
    let loaded_copies = load_member_copies_unlocked(data_dir)?;
    let loaded_expiries = load_prelisting_expiries_unlocked(data_dir)?;
    let mut copies = loaded_copies.clone();
    let mut expiries = loaded_expiries.clone();
    let result = change(&mut copies, &mut expiries)?;
    // Promoted or removed rows can never retain active GC expiries.
    normalize_expiries_for_copies(&copies, &mut expiries);
    // Validate and serialize both files before performing any disk mutation so a
    // sidecar failure never commits an unpinned or untracked member copy.
    let pending_copies = if copies != loaded_copies {
        if copies.len() > MAX_MEMBER_COPIES {
            anyhow::bail!("custody member copies exceed their limit");
        }
        let bytes = serde_json::to_vec(&MemberCopiesFileV1 {
            schema: MEMBER_COPIES_SCHEMA_V1.to_string(),
            copies,
        })?;
        if bytes.len() > MAX_MEMBER_COPIES_FILE_BYTES {
            anyhow::bail!("custody member copies exceed their byte limit");
        }
        Some(bytes)
    } else {
        None
    };
    let pending_expiries = if expiries != loaded_expiries {
        let bytes = serde_json::to_vec(&PrelistingExpiriesFileV1 {
            schema: PRELISTING_EXPIRIES_SCHEMA_V1.to_string(),
            entries: expiries,
        })?;
        if bytes.len() > MAX_PRELISTING_EXPIRIES_FILE_BYTES {
            anyhow::bail!("custody prelisting expiries exceed their byte limit");
        }
        Some(bytes)
    } else {
        None
    };

    if pending_copies.is_some() || pending_expiries.is_some() {
        ensure_owner_only_dir(&protected_content_root(data_dir), "protected-content root")?;
    }
    let expiries_path = prelisting_expiries_path(data_dir);
    let prior_expiries_bytes = if pending_expiries.is_some() && pending_copies.is_some() {
        std::fs::read(&expiries_path).ok()
    } else {
        None
    };
    if let Some(expiries_bytes) = pending_expiries.as_ref() {
        crate::auth::atomic_write(&expiries_path, expiries_bytes)?;
    }
    if let Some(copies_bytes) = pending_copies {
        if let Err(error) = crate::auth::atomic_write(&member_copies_path(data_dir), &copies_bytes)
        {
            if pending_expiries.is_some() {
                if let Some(prior) = prior_expiries_bytes {
                    let _ = crate::auth::atomic_write(&expiries_path, &prior);
                } else {
                    let _ = std::fs::remove_file(&expiries_path);
                }
            }
            return Err(error);
        }
    }
    Ok(result)
}

fn expiry_for(expiries: &PrelistingExpiries, pool: &str, cid: &str) -> Option<u64> {
    expiries
        .get(pool)
        .and_then(|pool_map| pool_map.get(cid))
        .copied()
}

fn remove_expiry_entry(expiries: &mut PrelistingExpiries, pool: &str, cid: &str) {
    if let Some(pool_map) = expiries.get_mut(pool) {
        pool_map.remove(cid);
        if pool_map.is_empty() {
            expiries.remove(pool);
        }
    }
}

/// Resolves the expiry timestamp stored for a prelisting copy record.
pub(crate) fn effective_prelisting_expires_at(now: u64, expires_at: Option<u64>) -> u64 {
    expires_at.unwrap_or_else(|| now.saturating_add(PRELISTING_ORPHAN_TTL_SECS))
}

/// Records or promotes one member copy and updates its GC expiry atomically
/// under `MEMBER_COPY_STATE_LOCK`.
pub(super) fn record_member_copy_atomic(
    data_dir: &Path,
    copy: MemberCopyV1,
    now: u64,
) -> anyhow::Result<bool> {
    update_member_copy_state(data_dir, |copies, expiries| {
        let current_expiry = expiry_for(expiries, &copy.pool_fingerprint, &copy.cid);
        if let Some(kept) = copies
            .iter_mut()
            .find(|kept| kept.cid == copy.cid && kept.pool_fingerprint == copy.pool_fingerprint)
        {
            let next = MemberCopyLifecycle::from_persisted(kept, current_expiry).apply_record(
                copy.borrowed,
                copy.prelisting,
                now,
            );
            match next {
                MemberCopyLifecycle::Prelisting {
                    ownership,
                    expires_at,
                } => {
                    kept.borrowed = ownership.is_borrowed();
                    kept.prelisting = true;
                    if let Some(deadline) = expires_at {
                        expiries
                            .entry(kept.pool_fingerprint.clone())
                            .or_default()
                            .insert(kept.cid.clone(), deadline);
                    }
                }
                MemberCopyLifecycle::Promoted { ownership } => {
                    kept.borrowed = ownership.is_borrowed();
                    kept.prelisting = false;
                    remove_expiry_entry(expiries, &kept.pool_fingerprint, &kept.cid);
                }
                MemberCopyLifecycle::Removed => {}
            }
            kept.bytes = copy.bytes;
            return Ok(false);
        }
        let next = MemberCopyLifecycle::Removed.apply_record(copy.borrowed, copy.prelisting, now);
        let mut inserted = copy;
        if let Some(deadline) = next.prelisting_expiry() {
            expiries
                .entry(inserted.pool_fingerprint.clone())
                .or_default()
                .insert(inserted.cid.clone(), deadline);
        }
        inserted.prelisting = matches!(next, MemberCopyLifecycle::Prelisting { .. });
        copies.push(inserted);
        Ok(true)
    })
}

/// Removes one member copy and its GC expiry atomically under `MEMBER_COPY_STATE_LOCK`.
pub(super) fn forget_member_copy_atomic(
    data_dir: &Path,
    cid: &str,
    pool: &str,
) -> anyhow::Result<()> {
    update_member_copy_state(data_dir, |copies, expiries| {
        copies.retain(|copy| !(copy.cid == cid && copy.pool_fingerprint == pool));
        remove_expiry_entry(expiries, pool, cid);
        Ok(())
    })
}

/// Drops all member-copy rows for `cid` (used when pin reconciliation proves a
/// pin absent) and clears their GC expiries under `MEMBER_COPY_STATE_LOCK`.
pub(super) fn drop_member_copies_for_cid(data_dir: &Path, cid: &str) -> anyhow::Result<usize> {
    update_member_copy_state(data_dir, |copies, expiries| {
        let before = copies.len();
        copies.retain(|copy| copy.cid != cid);
        for pool_map in expiries.values_mut() {
            pool_map.remove(cid);
        }
        Ok(before - copies.len())
    })
}

/// A confirmed listing can promote an existing local charge. After prelisting
/// GC, a fresh admission needs current WCI membership and the exact local pin.
pub(crate) async fn local_mint_copy_awaits_listing(
    registry: &ProviderRegistry,
    data_dir: &Path,
    share: &elastos_protected_content_contracts::SignedPoolMintShareAnyV1,
    content_cid: &str,
    listing_cid: &str,
) -> anyhow::Result<bool> {
    let Some(owner) = crate::collaboration_profile_authority::load_existing_device_did(data_dir)?
    else {
        return Ok(false);
    };
    let Some(pool) =
        super::minter_copy_pool(data_dir, &owner, share.key_envelope().custody_pool(), share)
    else {
        return Ok(false);
    };
    let rows = read_member_copies_snapshot(data_dir)?;
    let bound = |row: &&MemberCopyV1| {
        row.owner_did == owner && row.pool_fingerprint == pool && row.bytes > 0
    };
    if let Some(content) = rows.iter().filter(bound).find(|row| row.cid == content_cid) {
        return Ok(content.prelisting
            || !rows
                .iter()
                .filter(bound)
                .any(|row| row.cid == listing_cid && !row.prelisting));
    }
    let default = crate::protected_content_config::configured_or_default_custody_pool_address()
        .and_then(|address| crate::custody_pool_descriptor::parse_pool_address(&address).ok());
    if share.origin().is_none()
        || default.as_ref().map(|address| address.pool()) != Some(share.pool())
    {
        return Ok(false);
    }
    let now = crate::auth::now_ts();
    let trusted = crate::custody_pool_descriptor::trusted_pool_root(data_dir, share.pool())?
        .ok_or_else(|| anyhow::anyhow!("local listing has no trusted custody root"))?;
    let signed = trusted
        .kept
        .ok_or_else(|| anyhow::anyhow!("local listing has no current custody descriptor"))?;
    let descriptor = signed.verify(now)?;
    descriptor.admits_new_release()?;
    let epoch = descriptor.epoch_for_provisioning(share.key_envelope(), now)?;
    let root = crate::protected_content_runtime::custody_root_dir(data_dir, &trusted.root_path);
    let node = custody_provider::load_node_public_key(&root)
        .map_err(|_| anyhow::anyhow!("local custody node is unavailable"))?;
    anyhow::ensure!(
        crate::host_trust::host_trusted(data_dir)
            && epoch
                .signed_epoch()
                .statement()
                .nodes()
                .iter()
                .any(|member| member.node_public_key() == node)
            && descriptor
                .member(node)
                .is_some_and(|member| member.roles().hold && member.route().peer_did() == owner),
        "current pool does not authorize the local listing copy"
    );
    anyhow::ensure!(
        crate::carrier::local_cid_pinned(registry, content_cid).await == Some(true),
        "local custody content pin is unavailable"
    );
    Ok(true)
}

/// Returns `true` when `copy` is an unpromoted prelisting copy whose sidecar TTL elapsed by `now`.
pub(crate) fn is_expired_prelisting_copy(
    copy: &MemberCopyV1,
    expiries: &PrelistingExpiries,
    now: u64,
) -> bool {
    copy.prelisting
        && expiry_for(expiries, &copy.pool_fingerprint, &copy.cid)
            .is_some_and(|expires_at| expires_at <= now)
}

/// Checks whether admitting `(cid, bytes)` as a prelisting replica for `(owner_did, pool)`
/// would exceed the per-minter count or byte quota at `now`.
///
/// Expired prelisting entries do not count against active quota, and re-committing
/// an already-recorded `cid` evaluates the new size against the remaining entries.
pub(crate) fn prelisting_minter_quota_exceeded(
    copies: &[MemberCopyV1],
    expiries: &PrelistingExpiries,
    owner_did: &str,
    pool_fingerprint: &str,
    cid: &str,
    new_bytes: u64,
    now: u64,
) -> bool {
    let mut active_count = 0usize;
    let mut active_bytes = 0u64;
    for copy in copies {
        if !copy.prelisting
            || copy.owner_did != owner_did
            || copy.pool_fingerprint != pool_fingerprint
            || copy.cid == cid
            || is_expired_prelisting_copy(copy, expiries, now)
        {
            continue;
        }
        active_count = active_count.saturating_add(1);
        active_bytes = active_bytes.saturating_add(copy.bytes);
    }
    active_count >= MAX_PRELISTING_COPIES_PER_MINTER
        || active_bytes.saturating_add(new_bytes) > MAX_PRELISTING_BYTES_PER_MINTER
}

/// Convenience wrapper for callers holding the host share write lock without
/// exposing `member_copies` or sidecar internals outside `custody_consent`.
pub(crate) fn prelisting_minter_quota_exceeded_for_dir(
    data_dir: &Path,
    owner_did: &str,
    pool_fingerprint: &str,
    cid: &str,
    new_bytes: u64,
    now: u64,
) -> bool {
    let (copies, expiries) = match read_member_copy_state_snapshot(data_dir) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            tracing::warn!(%error, "prelisting copy quota could not be verified");
            return true;
        }
    };
    prelisting_minter_quota_exceeded(
        &copies,
        &expiries,
        owner_did,
        pool_fingerprint,
        cid,
        new_bytes,
        now,
    )
}

/// A legacy prelisting row with no deadline needs its first grace period.
fn has_due_or_missing_deadline(
    copies: &[MemberCopyV1],
    expiries: &PrelistingExpiries,
    now: u64,
) -> bool {
    copies.iter().any(|copy| {
        copy.prelisting
            && expiry_for(expiries, &copy.pool_fingerprint, &copy.cid)
                .is_none_or(|expires_at| expires_at <= now)
    })
}

/// Synchronously reclaims expired prelisting copies before admitting or committing
/// new copies, so a full idle Home frees storage without restarting or waiting on
/// a prior copy to succeed.
pub(crate) async fn reclaim_expired_prelisting_copies_if_needed(
    data_dir: &Path,
    registry: &ProviderRegistry,
    now: u64,
) -> usize {
    let Ok((copies, expiries)) = read_member_copy_state_snapshot(data_dir) else {
        return 0;
    };
    if !has_due_or_missing_deadline(&copies, &expiries, now) {
        return 0;
    }
    sweep_expired_prelisting_copies(data_dir, registry, now).await
}

/// Partitions `copies` at `now` into `(retained, expired)` according to `expiries`.
pub(crate) fn partition_expired_prelisting_copies(
    copies: Vec<MemberCopyV1>,
    expiries: &PrelistingExpiries,
    now: u64,
) -> (Vec<MemberCopyV1>, Vec<MemberCopyV1>) {
    let mut retained = Vec::with_capacity(copies.len());
    let mut expired = Vec::new();
    for copy in copies {
        if is_expired_prelisting_copy(&copy, expiries, now) {
            expired.push(copy);
        } else {
            retained.push(copy);
        }
    }
    (retained, expired)
}

/// Drops expired unpromoted `prelisting` copy records under the host share write
/// lock, unpinning any no-longer-retained owned CID **before** removing its
/// copy record so a failed unpin leaves the record intact for the next sweep.
pub(crate) async fn sweep_expired_prelisting_copies(
    data_dir: &Path,
    registry: &ProviderRegistry,
    now: u64,
) -> usize {
    let _commits = crate::protected_content_runtime::lock_host_share_writes().await;
    let Ok((snapshot, expiries)) = read_member_copy_state_snapshot(data_dir) else {
        return 0;
    };
    let has_stale_expiry = expiries.iter().any(|(pool, cids)| {
        cids.keys().any(|cid| {
            !snapshot
                .iter()
                .any(|copy| copy.prelisting && copy.pool_fingerprint == *pool && copy.cid == *cid)
        })
    });
    if !has_due_or_missing_deadline(&snapshot, &expiries, now) && !has_stale_expiry {
        return 0;
    }

    // Track which CIDs still have non-expired copies and whether expired copies own pins.
    let mut non_expired_cids = BTreeSet::new();
    let mut expired_owned_cids = BTreeSet::new();
    for copy in &snapshot {
        if is_expired_prelisting_copy(copy, &expiries, now) {
            if !copy.borrowed {
                expired_owned_cids.insert(copy.cid.clone());
            }
        } else {
            non_expired_cids.insert(copy.cid.clone());
        }
    }

    // Unpin CIDs that have no non-expired holder, at least one owned expired copy,
    // and no other owner BEFORE mutating `custody-member-copies.json`.
    let other_owners = OtherOwners::read(data_dir);
    let mut unpin_outcome: BTreeMap<String, bool> = BTreeMap::new();
    for cid in expired_owned_cids {
        if non_expired_cids.contains(&cid) || other_owners.hold(&cid) {
            continue;
        }
        if crate::carrier::local_cid_pinned(registry, &cid).await == Some(false) {
            unpin_outcome.insert(cid, true);
            continue;
        }
        let response = registry
            .send_raw("ipfs", &serde_json::json!({ "op": "unpin", "cid": cid }))
            .await;
        let confirmed_absent =
            crate::carrier::local_cid_pinned(registry, &cid).await == Some(false);
        if !confirmed_absent {
            tracing::warn!(
                cid = %cid,
                outcome = %response.map_or_else(|e| format!("{e:#}"), |v| v.to_string()),
                "expired prelisting copy unpin did not confirm removal; keeping record for retry"
            );
        }
        unpin_outcome.insert(cid, confirmed_absent);
    }

    let outcome = update_member_copy_state(data_dir, |copies, current_expiries| {
        let taken = std::mem::take(copies);
        let (mut kept, expired) = partition_expired_prelisting_copies(taken, current_expiries, now);
        // Retain expired rows whose unpin failed so the next sweep retries unpinning.
        let mut dropped_count = 0usize;
        let mut owned_dropped_cids = BTreeSet::new();
        for row in expired {
            if unpin_outcome.get(&row.cid) == Some(&false) {
                kept.push(row);
            } else {
                dropped_count = dropped_count.saturating_add(1);
                if !row.borrowed {
                    owned_dropped_cids.insert(row.cid.clone());
                }
            }
        }
        // Transfer pin ownership if a surviving row shares a dropped owned CID.
        for cid in &owned_dropped_cids {
            for other in kept.iter_mut().filter(|other| &other.cid == cid) {
                other.borrowed = false;
            }
        }
        // If an unpinned CID was promoted or refreshed concurrently while unpin
        // was in flight, re-pin it so a live/promoted copy never loses its pin.
        let mut repin_cids = Vec::new();
        for (cid, unpinned) in &unpin_outcome {
            if *unpinned && kept.iter().any(|row| &row.cid == cid) {
                repin_cids.push(cid.clone());
            }
        }
        let default_deadline = effective_prelisting_expires_at(now, None);
        let mut next_expiries = PrelistingExpiries::new();
        for copy in &kept {
            if copy.prelisting {
                let deadline = expiry_for(current_expiries, &copy.pool_fingerprint, &copy.cid)
                    .unwrap_or(default_deadline);
                next_expiries
                    .entry(copy.pool_fingerprint.clone())
                    .or_default()
                    .insert(copy.cid.clone(), deadline);
            }
        }
        *copies = kept;
        *current_expiries = next_expiries;
        Ok((dropped_count, repin_cids))
    });

    let (dropped, repin_cids) = match outcome {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "expired prelisting copies could not be swept"
            );
            return 0;
        }
    };

    for cid in repin_cids {
        if let Err(error) = registry
            .send_raw("ipfs", &serde_json::json!({ "op": "pin", "cid": cid }))
            .await
        {
            tracing::warn!(
                cid = %cid,
                error = %format!("{error:#}"),
                "concurrently promoted custody copy could not be re-pinned after sweep"
            );
        }
    }

    if dropped > 0 {
        tracing::info!(
            copies = dropped,
            "expired unpromoted prelisting custody copies were swept"
        );
    }
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody_consent::{member_copy, record_member_copy};
    use elastos_runtime::provider::{Provider, ProviderError, ResourceRequest, ResourceResponse};
    use serde_json::Value;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tempfile::tempdir;

    fn copy(cid: &str, owner_did: &str, pool: &str, bytes: u64, prelisting: bool) -> MemberCopyV1 {
        MemberCopyV1 {
            cid: cid.to_string(),
            owner_did: owner_did.to_string(),
            pool_fingerprint: pool.to_string(),
            bytes,
            borrowed: false,
            prelisting,
        }
    }

    fn set_expiry_for_test(data_dir: &Path, pool: &str, cid: &str, expires_at: u64) {
        update_member_copy_state(data_dir, |_, entries| {
            entries
                .entry(pool.to_string())
                .or_default()
                .insert(cid.to_string(), expires_at);
            Ok(())
        })
        .unwrap();
    }

    #[derive(Default)]
    struct MockIpfsProvider {
        pinned: Mutex<BTreeSet<String>>,
        unpin_calls: Mutex<Vec<String>>,
        fail_unpin: AtomicBool,
    }

    impl MockIpfsProvider {
        fn with_pins(cids: &[&str]) -> Self {
            Self {
                pinned: Mutex::new(cids.iter().map(|cid| (*cid).to_string()).collect()),
                unpin_calls: Mutex::new(Vec::new()),
                fail_unpin: AtomicBool::new(false),
            }
        }
    }

    #[async_trait::async_trait]
    impl Provider for MockIpfsProvider {
        async fn handle(&self, _: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider("raw only".into()))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec![]
        }

        fn name(&self) -> &'static str {
            "mock-prelisting-ipfs"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            let op = request.get("op").and_then(Value::as_str).unwrap_or("");
            let cid = request.get("cid").and_then(Value::as_str).unwrap_or("");
            match op {
                "pin_status" => {
                    let is_pinned = self.pinned.lock().unwrap().contains(cid);
                    Ok(serde_json::json!({ "status": "ok", "data": { "pinned": is_pinned } }))
                }
                "pin" => {
                    self.pinned.lock().unwrap().insert(cid.to_string());
                    Ok(serde_json::json!({ "status": "ok", "data": {} }))
                }
                "unpin" => {
                    self.unpin_calls.lock().unwrap().push(cid.to_string());
                    if self.fail_unpin.load(Ordering::SeqCst) {
                        return Err(ProviderError::Provider("simulated unpin failure".into()));
                    }
                    self.pinned.lock().unwrap().remove(cid);
                    Ok(serde_json::json!({ "status": "ok", "data": {} }))
                }
                other => Err(ProviderError::Provider(format!(
                    "unexpected ipfs op: {other}"
                ))),
            }
        }
    }

    fn load_prelisting_expiries(data_dir: &Path) -> anyhow::Result<PrelistingExpiries> {
        let (_copies, expiries) = read_member_copy_state_snapshot(data_dir)?;
        Ok(expiries)
    }

    #[test]
    fn quota_enforces_count_and_bytes_and_ignores_expired_entries() {
        let now = 1_700_000_000u64;
        let owner = "did:elastos:minter-a";
        let pool = "sha256:pool-1";
        let mut copies = Vec::new();
        let mut expiries = PrelistingExpiries::new();
        for i in 0..MAX_PRELISTING_COPIES_PER_MINTER {
            let cid = format!("bafycount{i}");
            copies.push(copy(&cid, owner, pool, 1024, true));
            expiries
                .entry(pool.to_string())
                .or_default()
                .insert(cid, now + 600);
        }
        assert!(prelisting_minter_quota_exceeded(
            &copies, &expiries, owner, pool, "bafynew", 1024, now
        ));
        // Re-committing an existing CID within limits is still permitted.
        assert!(!prelisting_minter_quota_exceeded(
            &copies,
            &expiries,
            owner,
            pool,
            "bafycount0",
            1024,
            now
        ));
        // Expiring one slot in the sidecar frees count quota.
        expiries
            .get_mut(pool)
            .unwrap()
            .insert("bafycount0".to_string(), now);
        assert!(!prelisting_minter_quota_exceeded(
            &copies, &expiries, owner, pool, "bafynew", 1024, now
        ));

        // Cumulative byte quota check (within count limit).
        let big = vec![copy(
            "bafybig1",
            owner,
            pool,
            MAX_PRELISTING_BYTES_PER_MINTER - 100,
            true,
        )];
        let mut big_expiries = PrelistingExpiries::new();
        big_expiries
            .entry(pool.to_string())
            .or_default()
            .insert("bafybig1".to_string(), now + 600);
        assert!(prelisting_minter_quota_exceeded(
            &big,
            &big_expiries,
            owner,
            pool,
            "bafybig2",
            101,
            now
        ));
        assert!(!prelisting_minter_quota_exceeded(
            &big,
            &big_expiries,
            owner,
            pool,
            "bafybig2",
            100,
            now
        ));
    }

    #[test]
    fn quota_admits_first_use_and_refuses_unreadable_accounting() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        let owner = "did:elastos:m1";
        let pool = "sha256:p1";
        let check = || prelisting_minter_quota_exceeded_for_dir(home, owner, pool, "bafynew", 1, 1);
        assert!(!check());
        record_member_copy(home, copy("bafyold", owner, pool, 1, true)).unwrap();
        for path in [member_copies_path(home), prelisting_expiries_path(home)] {
            let original = std::fs::read(&path).unwrap();
            std::fs::write(&path, b"{").unwrap();
            assert!(check());
            std::fs::write(&path, original).unwrap();
            assert!(!check());
        }
    }

    #[tokio::test]
    async fn copy_admission_backfills_missing_deadlines_once_and_retains_listed_copies() {
        let now = 1_700_000_000;
        let pool = "sha256:p1";
        for partial_sidecar in [false, true] {
            let dir = tempdir().unwrap();
            let home = dir.path();
            for (cid, prelisting) in [("bafyold", true), ("bafylisted", false)] {
                record_member_copy(home, copy(cid, "did:elastos:m1", pool, 100, prelisting))
                    .unwrap();
            }
            let grace_end = now + PRELISTING_ORPHAN_TTL_SECS;
            if partial_sidecar {
                record_member_copy(home, copy("bafylive", "did:elastos:m1", pool, 100, true))
                    .unwrap();
                update_member_copy_state(home, |_, expiries| {
                    remove_expiry_entry(expiries, pool, "bafyold");
                    expiries
                        .get_mut(pool)
                        .unwrap()
                        .insert("bafylive".to_string(), grace_end + 1);
                    Ok(())
                })
                .unwrap();
            } else {
                std::fs::remove_file(prelisting_expiries_path(home)).unwrap();
            }
            let ipfs = Arc::new(MockIpfsProvider::with_pins(&[
                "bafyold",
                "bafylisted",
                "bafylive",
            ]));
            let registry = ProviderRegistry::new();
            registry
                .register_sub_provider("ipfs", ipfs.clone())
                .await
                .unwrap();
            for at in [now, grace_end - 1] {
                assert_eq!(
                    reclaim_expired_prelisting_copies_if_needed(home, &registry, at).await,
                    0
                );
                let deadlines = load_prelisting_expiries(home).unwrap();
                assert_eq!(expiry_for(&deadlines, pool, "bafyold"), Some(grace_end));
                assert_eq!(expiry_for(&deadlines, pool, "bafylisted"), None);
                if partial_sidecar {
                    assert_eq!(
                        expiry_for(&deadlines, pool, "bafylive"),
                        Some(grace_end + 1)
                    );
                }
                assert!(ipfs.unpin_calls.lock().unwrap().is_empty());
            }
            assert_eq!(
                reclaim_expired_prelisting_copies_if_needed(home, &registry, grace_end).await,
                1
            );
            assert_eq!(
                ipfs.unpin_calls.lock().unwrap().as_slice(),
                &["bafyold".to_owned()]
            );
            assert!(member_copy(home, "bafyold").unwrap().is_none());
            assert!(member_copy(home, "bafylisted").unwrap().is_some());
        }
    }

    #[test]
    fn listing_promotion_clears_prelisting_and_expiry() {
        let dir = tempdir().unwrap();
        record_member_copy(
            dir.path(),
            copy("bafypromoted", "did:elastos:m1", "sha256:p1", 4096, true),
        )
        .unwrap();
        let before = load_prelisting_expiries(dir.path()).unwrap();
        assert!(expiry_for(&before, "sha256:p1", "bafypromoted").is_some());

        // Promotion commit records `prelisting = false`.
        record_member_copy(
            dir.path(),
            copy("bafypromoted", "did:elastos:m1", "sha256:p1", 4096, false),
        )
        .unwrap();
        let stored = member_copy(dir.path(), "bafypromoted").unwrap().unwrap();
        assert!(!stored.prelisting);
        let after = load_prelisting_expiries(dir.path()).unwrap();
        assert_eq!(expiry_for(&after, "sha256:p1", "bafypromoted"), None);
    }

    #[tokio::test]
    async fn sweep_unpins_expired_orphan_and_retains_live_and_listed_copies() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        record_member_copy(
            dir.path(),
            copy("bafyexpired", "did:elastos:m1", "sha256:p1", 1000, true),
        )
        .unwrap();
        set_expiry_for_test(dir.path(), "sha256:p1", "bafyexpired", now - 10);
        record_member_copy(
            dir.path(),
            copy("bafylive", "did:elastos:m1", "sha256:p1", 1000, true),
        )
        .unwrap();
        set_expiry_for_test(dir.path(), "sha256:p1", "bafylive", now + 10_000);
        record_member_copy(
            dir.path(),
            copy("bafylisted", "did:elastos:m1", "sha256:p1", 1000, false),
        )
        .unwrap();

        let mock_ipfs = Arc::new(MockIpfsProvider::with_pins(&[
            "bafyexpired",
            "bafylive",
            "bafylisted",
        ]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("ipfs", mock_ipfs.clone())
            .await
            .unwrap();

        let swept = sweep_expired_prelisting_copies(dir.path(), &registry, now).await;
        assert_eq!(swept, 1);
        assert_eq!(
            mock_ipfs.unpin_calls.lock().unwrap().as_slice(),
            &["bafyexpired".to_string()]
        );
        assert!(member_copy(dir.path(), "bafyexpired").unwrap().is_none());
        assert!(member_copy(dir.path(), "bafylive").unwrap().is_some());
        assert!(member_copy(dir.path(), "bafylisted").unwrap().is_some());
        let sidecar = load_prelisting_expiries(dir.path()).unwrap();
        assert_eq!(expiry_for(&sidecar, "sha256:p1", "bafyexpired"), None);
        assert!(expiry_for(&sidecar, "sha256:p1", "bafylive").is_some());
    }

    #[tokio::test]
    async fn sweep_retains_expired_row_when_unpin_fails_and_drops_once_unpinned() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        record_member_copy(
            dir.path(),
            copy("bafyretry", "did:elastos:m1", "sha256:p1", 1000, true),
        )
        .unwrap();
        set_expiry_for_test(dir.path(), "sha256:p1", "bafyretry", now - 1);

        let mock_ipfs = Arc::new(MockIpfsProvider::with_pins(&["bafyretry"]));
        mock_ipfs.fail_unpin.store(true, Ordering::SeqCst);
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("ipfs", mock_ipfs.clone())
            .await
            .unwrap();

        assert_eq!(
            sweep_expired_prelisting_copies(dir.path(), &registry, now).await,
            0
        );
        assert!(
            member_copy(dir.path(), "bafyretry").unwrap().is_some(),
            "failed unpin must retain expired record so next sweep retries"
        );

        mock_ipfs.fail_unpin.store(false, Ordering::SeqCst);
        assert_eq!(
            sweep_expired_prelisting_copies(dir.path(), &registry, now).await,
            1
        );
        assert!(member_copy(dir.path(), "bafyretry").unwrap().is_none());
        let sidecar = load_prelisting_expiries(dir.path()).unwrap();
        assert_eq!(expiry_for(&sidecar, "sha256:p1", "bafyretry"), None);
    }

    #[tokio::test]
    async fn full_idle_home_reclaims_expired_prelisting_copies_before_next_copy() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        crate::host_trust::write_host_trust(
            dir.path(),
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(1_000),
        )
        .unwrap();
        record_member_copy(
            dir.path(),
            copy("bafyexpired", "did:elastos:m1", "sha256:p1", 1_000, true),
        )
        .unwrap();
        set_expiry_for_test(dir.path(), "sha256:p1", "bafyexpired", now - 5);

        assert!(
            crate::protected_content_runtime::host_storage_refusal(dir.path(), 500).is_some(),
            "precondition: full idle Home initially rejects next copy"
        );
        assert!(
            crate::custody_consent::MemberCopyStaging::reserve(dir.path(), 500, || false)
                .await
                .is_err(),
            "precondition: staging reservation refuses while expired copy holds host quota"
        );

        let mock_ipfs = Arc::new(MockIpfsProvider::with_pins(&["bafyexpired"]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("ipfs", mock_ipfs.clone())
            .await
            .unwrap();

        let reclaimed =
            reclaim_expired_prelisting_copies_if_needed(dir.path(), &registry, now).await;
        assert_eq!(reclaimed, 1);
        assert_eq!(
            mock_ipfs.unpin_calls.lock().unwrap().as_slice(),
            &["bafyexpired".to_string()]
        );
        assert!(member_copy(dir.path(), "bafyexpired").unwrap().is_none());
        assert!(
            crate::protected_content_runtime::host_storage_refusal(dir.path(), 500).is_none(),
            "reclaiming expired copy frees capacity for the next incoming copy"
        );
        assert!(
            crate::custody_consent::MemberCopyStaging::reserve(dir.path(), 500, || false)
                .await
                .is_ok(),
            "staging reservation succeeds immediately after synchronous reclaim"
        );
    }

    #[tokio::test]
    async fn acknowledged_retry_refreshes_expired_deadline_and_survives_sweep() {
        let dir = tempdir().unwrap();
        let now = crate::auth::now_ts();
        record_member_copy(
            dir.path(),
            copy("bafyretried", "did:elastos:m1", "sha256:p1", 1_000, true),
        )
        .unwrap();
        set_expiry_for_test(
            dir.path(),
            "sha256:p1",
            "bafyretried",
            now.saturating_sub(10),
        );
        let (copies, expiries) = read_member_copy_state_snapshot(dir.path()).unwrap();
        assert!(has_due_or_missing_deadline(&copies, &expiries, now));

        // Re-acknowledging the same prelisting copy refreshes its sidecar TTL.
        assert!(!record_member_copy(
            dir.path(),
            copy("bafyretried", "did:elastos:m1", "sha256:p1", 1_000, true),
        )
        .unwrap());
        let refreshed = load_prelisting_expiries(dir.path()).unwrap();
        let deadline = expiry_for(&refreshed, "sha256:p1", "bafyretried").unwrap();
        assert!(
            deadline >= now.saturating_add(PRELISTING_ORPHAN_TTL_SECS),
            "retry must refresh expired deadline rather than keeping elapsed TTL: {deadline} vs {now}"
        );
        assert!(!has_due_or_missing_deadline(&copies, &refreshed, now));

        let mock_ipfs = Arc::new(MockIpfsProvider::with_pins(&["bafyretried"]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("ipfs", mock_ipfs.clone())
            .await
            .unwrap();

        assert_eq!(
            sweep_expired_prelisting_copies(dir.path(), &registry, now).await,
            0
        );
        assert!(mock_ipfs.unpin_calls.lock().unwrap().is_empty());
        assert!(member_copy(dir.path(), "bafyretried").unwrap().is_some());
    }

    #[test]
    fn prelisting_member_copies_file_matches_rc2_deny_unknown_fields() {
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        #[serde(deny_unknown_fields)]
        struct Rc2MemberCopyV1 {
            cid: String,
            owner_did: String,
            pool_fingerprint: String,
            bytes: u64,
            #[serde(default)]
            borrowed: bool,
            #[serde(default)]
            prelisting: bool,
        }

        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Rc2MemberCopiesFileV1 {
            schema: String,
            copies: Vec<Rc2MemberCopyV1>,
        }

        let dir = tempdir().unwrap();
        record_member_copy(
            dir.path(),
            copy("bafyundo", "did:elastos:m1", "sha256:p1", 2_048, true),
        )
        .unwrap();

        let raw = std::fs::read(crate::custody_consent::member_copies_path(dir.path())).unwrap();
        let decoded: Rc2MemberCopiesFileV1 = serde_json::from_slice(&raw)
            .expect("custody-member-copies.json must stay readable by RC.2 deny_unknown_fields");
        assert_eq!(
            decoded.schema,
            crate::custody_consent::MEMBER_COPIES_SCHEMA_V1
        );
        assert_eq!(
            decoded.copies,
            vec![Rc2MemberCopyV1 {
                cid: "bafyundo".to_string(),
                owner_did: "did:elastos:m1".to_string(),
                pool_fingerprint: "sha256:p1".to_string(),
                bytes: 2_048,
                borrowed: false,
                prelisting: true,
            }]
        );
        assert!(prelisting_expiries_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn concurrent_promotion_and_sweep_never_retains_active_expiry() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        let mock_ipfs = Arc::new(MockIpfsProvider::default());
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("ipfs", mock_ipfs.clone())
            .await
            .unwrap();

        // Deterministic subcase: promoting an already-expired prelisting copy
        // clears its expiry under the unified lock so a subsequent sweep never unpins it.
        mock_ipfs
            .pinned
            .lock()
            .unwrap()
            .insert("bafydet".to_string());
        record_member_copy(
            dir.path(),
            copy("bafydet", "did:elastos:m1", "sha256:p1", 1024, true),
        )
        .unwrap();
        set_expiry_for_test(dir.path(), "sha256:p1", "bafydet", now - 1);
        record_member_copy(
            dir.path(),
            copy("bafydet", "did:elastos:m1", "sha256:p1", 1024, false),
        )
        .unwrap();
        assert_eq!(
            sweep_expired_prelisting_copies(dir.path(), &registry, now).await,
            0
        );
        assert!(mock_ipfs.pinned.lock().unwrap().contains("bafydet"));
        assert_eq!(
            expiry_for(
                &load_prelisting_expiries(dir.path()).unwrap(),
                "sha256:p1",
                "bafydet"
            ),
            None
        );

        for i in 0..24u32 {
            let cid = format!("bafyconc{i}");
            mock_ipfs.pinned.lock().unwrap().insert(cid.clone());
            record_member_copy(
                dir.path(),
                copy(&cid, "did:elastos:m1", "sha256:p1", 1024, true),
            )
            .unwrap();
            set_expiry_for_test(dir.path(), "sha256:p1", &cid, now - 1);

            let promote_dir = dir.path().to_path_buf();
            let promote_cid = cid.clone();
            let pin_cid = cid.clone();
            let promote_reg = registry.clone();
            let promote = tokio::spawn(async move {
                let inserted_fresh = tokio::task::spawn_blocking(move || {
                    record_member_copy(
                        &promote_dir,
                        copy(&promote_cid, "did:elastos:m1", "sha256:p1", 1024, false),
                    )
                })
                .await
                .unwrap()?;
                // Only re-pin if sweep already completed and removed the row
                // before promotion ran (matching carrier.rs fresh-copy pin);
                // when promotion updates the live row in place (Ok(false)),
                // sweep's own concurrent repin path must keep it pinned.
                if inserted_fresh {
                    promote_reg
                        .send_raw("ipfs", &serde_json::json!({ "op": "pin", "cid": pin_cid }))
                        .await?;
                }
                Ok::<_, anyhow::Error>(())
            });
            let sweep_dir = dir.path().to_path_buf();
            let sweep_reg = registry.clone();
            let sweep = tokio::spawn(async move {
                sweep_expired_prelisting_copies(&sweep_dir, &sweep_reg, now).await
            });
            let (promoted, _) = tokio::join!(promote, sweep);
            promoted.unwrap().unwrap();

            let expiries = load_prelisting_expiries(dir.path()).unwrap();
            assert_eq!(
                expiry_for(&expiries, "sha256:p1", &cid),
                None,
                "copy {cid} must never keep an active GC expiry"
            );
            let pinned = mock_ipfs.pinned.lock().unwrap().contains(&cid);
            match member_copy(dir.path(), &cid).unwrap() {
                Some(stored) => {
                    assert!(!stored.prelisting);
                    assert!(pinned, "promoted copy {cid} must remain pinned");
                }
                None => {
                    assert!(!pinned, "swept copy {cid} must be unpinned when removed");
                }
            }
        }
    }
}
