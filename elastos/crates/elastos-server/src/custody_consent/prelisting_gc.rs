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
    ensure_owner_only_dir, member_copies, present, protected_content_root, read_owner_only_file,
    update_member_copies, MemberCopyV1, OtherOwners,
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

static PRELISTING_EXPIRIES_LOCK: Mutex<()> = Mutex::new(());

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

fn load_prelisting_expiries(data_dir: &Path) -> anyhow::Result<PrelistingExpiries> {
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

fn update_prelisting_expiries<T>(
    data_dir: &Path,
    change: impl FnOnce(&mut PrelistingExpiries) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let _guard = PRELISTING_EXPIRIES_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("prelisting expiries lock is poisoned"))?;
    let loaded = load_prelisting_expiries(data_dir)?;
    let mut entries = loaded.clone();
    let result = change(&mut entries)?;
    entries.retain(|_, cids| !cids.is_empty());
    if entries != loaded {
        let bytes = serde_json::to_vec(&PrelistingExpiriesFileV1 {
            schema: PRELISTING_EXPIRIES_SCHEMA_V1.to_string(),
            entries,
        })?;
        if bytes.len() > MAX_PRELISTING_EXPIRIES_FILE_BYTES {
            anyhow::bail!("custody prelisting expiries exceed their byte limit");
        }
        ensure_owner_only_dir(&protected_content_root(data_dir), "protected-content root")?;
        crate::auth::atomic_write(&prelisting_expiries_path(data_dir), &bytes)?;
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

/// Updates the sidecar deadline after `record_member_copy` commits:
/// - `prelisting == true`: refreshes the deadline to at least `now + PRELISTING_ORPHAN_TTL_SECS`
///   so an acknowledged retry never keeps an elapsed deadline and gets reaped right after ack.
/// - `prelisting == false`: clears any prelisting deadline (copy was promoted).
pub(crate) fn sync_prelisting_expiry_on_record(
    data_dir: &Path,
    pool_fingerprint: &str,
    cid: &str,
    now: u64,
    prelisting: bool,
) -> anyhow::Result<()> {
    update_prelisting_expiries(data_dir, |entries| {
        if prelisting {
            let refreshed = effective_prelisting_expires_at(now, None);
            let slot = entries
                .entry(pool_fingerprint.to_string())
                .or_default()
                .entry(cid.to_string())
                .or_insert(refreshed);
            *slot = (*slot).max(refreshed);
        } else {
            remove_expiry_entry(entries, pool_fingerprint, cid);
        }
        Ok(())
    })
}

/// Removes a failed reservation's sidecar deadline when `forget_member_copy` runs.
pub(crate) fn forget_prelisting_expiry(
    data_dir: &Path,
    pool_fingerprint: &str,
    cid: &str,
) -> anyhow::Result<()> {
    update_prelisting_expiries(data_dir, |entries| {
        remove_expiry_entry(entries, pool_fingerprint, cid);
        Ok(())
    })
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
    let Ok(copies) = member_copies(data_dir) else {
        return false;
    };
    let expiries = load_prelisting_expiries(data_dir).unwrap_or_default();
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

/// Returns `true` if `data_dir` currently holds at least one expired `prelisting` entry.
pub(crate) fn has_expired_prelisting_copies(data_dir: &Path, now: u64) -> bool {
    let Ok(copies) = member_copies(data_dir) else {
        return false;
    };
    let Ok(expiries) = load_prelisting_expiries(data_dir) else {
        return false;
    };
    copies
        .iter()
        .any(|copy| is_expired_prelisting_copy(copy, &expiries, now))
}

/// Synchronously reclaims expired prelisting copies before admitting or committing
/// new copies, so a full idle Home frees storage without restarting or waiting on
/// a prior copy to succeed.
pub(crate) async fn reclaim_expired_prelisting_copies_if_needed(
    data_dir: &Path,
    registry: &ProviderRegistry,
    now: u64,
) -> usize {
    if !has_expired_prelisting_copies(data_dir, now) {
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
    let Ok(snapshot) = member_copies(data_dir) else {
        return 0;
    };
    let Ok(expiries) = load_prelisting_expiries(data_dir) else {
        return 0;
    };
    let needs_backfill = snapshot.iter().any(|copy| {
        copy.prelisting && expiry_for(&expiries, &copy.pool_fingerprint, &copy.cid).is_none()
    });
    let has_expired = snapshot
        .iter()
        .any(|copy| is_expired_prelisting_copy(copy, &expiries, now));
    let has_stale_expiry = expiries.iter().any(|(pool, cids)| {
        cids.keys().any(|cid| {
            !snapshot
                .iter()
                .any(|copy| copy.prelisting && copy.pool_fingerprint == *pool && copy.cid == *cid)
        })
    });
    if !needs_backfill && !has_expired && !has_stale_expiry {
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

    let outcome = update_member_copies(data_dir, |copies| {
        let taken = std::mem::take(copies);
        let (mut kept, expired) = partition_expired_prelisting_copies(taken, &expiries, now);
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
        let surviving_prelisting: Vec<(String, String)> = kept
            .iter()
            .filter(|copy| copy.prelisting)
            .map(|copy| (copy.pool_fingerprint.clone(), copy.cid.clone()))
            .collect();
        *copies = kept;
        Ok((dropped_count, surviving_prelisting))
    });

    let (dropped, surviving_prelisting) = match outcome {
        Ok(res) => res,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "expired prelisting copies could not be swept"
            );
            return 0;
        }
    };

    if let Err(error) = update_prelisting_expiries(data_dir, |entries| {
        let mut next = PrelistingExpiries::new();
        let default_deadline = effective_prelisting_expires_at(now, None);
        for (pool, cid) in surviving_prelisting {
            let deadline = expiry_for(entries, &pool, &cid).unwrap_or(default_deadline);
            next.entry(pool).or_default().insert(cid, deadline);
        }
        *entries = next;
        Ok(())
    }) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "prelisting expiries sidecar could not be pruned"
        );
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
        update_prelisting_expiries(data_dir, |entries| {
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
        assert!(has_expired_prelisting_copies(dir.path(), now));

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
        assert!(!has_expired_prelisting_copies(dir.path(), now));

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
}
