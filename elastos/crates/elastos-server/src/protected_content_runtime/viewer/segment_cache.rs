//! Verified local encrypted DASH segment cache & corruption repair (#776).
//!
//! Stores verified ciphertext segments under owner-only runtime storage so
//! warm replays transfer 0 remote / Carrier / custody media bytes. Any cached
//! file that fails the Merkle leaf digest check is deleted immediately,
//! repaired from authorized holders, and re-verified before decryption.

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};

use elastos_protected_content_contracts::Digest32;
use elastos_protected_content_provider_contracts::{
    cenc_dash_merkle_audit_path, cenc_dash_segment_leaf_hash, CencDashMediaIdentityV2,
    CencDashRenditionKindV2,
};
use elastos_runtime::provider::ProviderRegistry;
use sha2::{Digest as _, Sha256};

use super::{
    runtime_viewer_leaves_path, runtime_viewer_path, stage_runtime_custody_media_dash_leaves,
    verify_protected_content_dash_manifest, MAX_CENC_DASH_PROTECTED_SEGMENT_BYTES_V2,
    RUNTIME_CUSTODY_AVAILABILITY_UNAVAILABLE_MESSAGE, RUNTIME_VIEWER_LEAVES_MAGIC,
};
use crate::protected_content_runtime::{write_owner_only_bytes, RuntimeCustodyPoolReadUnavailable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SegmentCacheOutcome {
    Hit,
    Miss,
    Repaired,
}

fn segment_cache_path(
    data_dir: &Path,
    principal_id: &str,
    mint_id: Digest32,
    rendition_index: u8,
    segment: u32,
) -> PathBuf {
    runtime_viewer_path(data_dir, principal_id, mint_id)
        .with_extension("segcache")
        .join(format!("r{rendition_index}_s{segment}.epc"))
}

fn read_staged_leaves(
    data_dir: &Path,
    principal_id: &str,
    mint_id: Digest32,
    head: &CencDashMediaIdentityV2,
) -> Option<Vec<Vec<Digest32>>> {
    let bytes = fs::read(runtime_viewer_leaves_path(data_dir, principal_id, mint_id)).ok()?;
    let rest = bytes.strip_prefix(RUNTIME_VIEWER_LEAVES_MAGIC)?;
    let (root, mut rest) = rest.split_at_checked(32)?;
    if root != head.media_manifest_root().as_bytes() {
        return None;
    }
    let mut all = Vec::with_capacity(head.renditions().len());
    for rendition in head.renditions() {
        let (count, tail) = rest.split_at_checked(4)?;
        let count = u32::from_be_bytes(count.try_into().ok()?);
        if count != rendition.segment_count() {
            return None;
        }
        let (body, tail) = tail.split_at_checked(usize::try_from(count).ok()?.checked_mul(32)?)?;
        all.push(
            body.chunks_exact(32)
                .map(|leaf| Digest32::new(leaf.try_into().expect("32-byte chunk")))
                .collect(),
        );
        rest = tail;
    }
    rest.is_empty().then_some(all)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn load_or_fetch_media_dash_part_verification(
    data_dir: &Path,
    principal_id: &str,
    mint_id: Digest32,
    head: &CencDashMediaIdentityV2,
    rendition_index: u8,
    segment: u32,
    registry: &ProviderRegistry,
    cid: &str,
) -> anyhow::Result<(Digest32, Vec<Digest32>)> {
    let leaves = match read_staged_leaves(data_dir, principal_id, mint_id, head) {
        Some(leaves) => leaves,
        None => {
            let manifest = crate::content::fetch_content_object_manifest(registry, cid)
                .await
                .map_err(|_| RuntimeCustodyPoolReadUnavailable::error())?;
            let leaves = verify_protected_content_dash_manifest(&manifest, head)
                .map_err(|_| anyhow::anyhow!(RUNTIME_CUSTODY_AVAILABILITY_UNAVAILABLE_MESSAGE))?;
            let _ = stage_runtime_custody_media_dash_leaves(
                data_dir,
                principal_id,
                mint_id,
                head,
                &leaves,
            );
            leaves
        }
    };
    let rendition_leaves = leaves
        .get(usize::from(rendition_index))
        .ok_or_else(|| anyhow::anyhow!("Runtime custody viewer media part is invalid"))?;
    let segment_idx = usize::try_from(segment)
        .map_err(|_| anyhow::anyhow!("Runtime custody viewer media part is invalid"))?;
    let expected_leaf = *rendition_leaves
        .get(segment_idx)
        .ok_or_else(|| anyhow::anyhow!("Runtime custody viewer media part is invalid"))?;
    let proof = cenc_dash_merkle_audit_path(rendition_leaves, segment_idx)
        .map_err(|_| anyhow::anyhow!("Runtime custody viewer media part is invalid"))?;
    Ok((expected_leaf, proof))
}

fn verify_ciphertext_segment_against_leaf(
    bytes: &[u8],
    rendition_kind: CencDashRenditionKindV2,
    segment: u32,
    expected_leaf: Digest32,
) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_CENC_DASH_PROTECTED_SEGMENT_BYTES_V2 {
        return false;
    }
    let sha = Digest32::new(Sha256::digest(bytes).into());
    cenc_dash_segment_leaf_hash(rendition_kind, segment, sha, bytes.len() as u64) == expected_leaf
}

fn verify_and_cache_fetched_segment(
    cache_path: &Path,
    fetched: Vec<u8>,
    rendition_index: u8,
    rendition_kind: CencDashRenditionKindV2,
    segment: u32,
    expected_leaf: Digest32,
    repaired: bool,
) -> anyhow::Result<(Vec<u8>, SegmentCacheOutcome)> {
    check_segment_size_cap(&fetched, rendition_index, segment)?;
    if !verify_ciphertext_segment_against_leaf(&fetched, rendition_kind, segment, expected_leaf) {
        anyhow::bail!(RUNTIME_CUSTODY_AVAILABILITY_UNAVAILABLE_MESSAGE);
    }
    if let Err(error) = write_owner_only_bytes(cache_path, &fetched) {
        tracing::debug!(
            ?error,
            rendition_index,
            segment,
            "runtime custody cache: verified segment could not be cached on disk"
        );
    }
    Ok((
        fetched,
        if repaired {
            SegmentCacheOutcome::Repaired
        } else {
            SegmentCacheOutcome::Miss
        },
    ))
}

fn check_segment_size_cap(fetched: &[u8], rendition_index: u8, segment: u32) -> anyhow::Result<()> {
    if fetched.len() > MAX_CENC_DASH_PROTECTED_SEGMENT_BYTES_V2 {
        tracing::warn!(
            rendition_index,
            segment,
            "runtime custody read: published segment exceeds the protected segment cap"
        );
        anyhow::bail!("Runtime custody viewer media part is invalid");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn read_or_fetch_verified_dash_segment<F, Fut>(
    data_dir: &Path,
    principal_id: &str,
    mint_id: Digest32,
    rendition_index: u8,
    rendition_kind: CencDashRenditionKindV2,
    segment: u32,
    expected_leaf: Digest32,
    fetch_segment: F,
) -> anyhow::Result<(Vec<u8>, SegmentCacheOutcome)>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<Vec<u8>>>,
{
    let cache_path = segment_cache_path(data_dir, principal_id, mint_id, rendition_index, segment);
    let mut repaired = false;
    match fs::read(&cache_path) {
        Ok(cached)
            if verify_ciphertext_segment_against_leaf(
                &cached,
                rendition_kind,
                segment,
                expected_leaf,
            ) =>
        {
            super::super::playback_telemetry::record_segcache_hit(cached.len() as u64);
            return Ok((cached, SegmentCacheOutcome::Hit));
        }
        Ok(_) => {
            tracing::warn!(
                rendition_index,
                segment,
                "runtime custody cache: local encrypted DASH segment failed integrity verification; removing corrupt cache entry and repairing"
            );
            let _ = fs::remove_file(&cache_path);
            repaired = true;
        }
        Err(_) => {}
    }

    let fetched = fetch_segment().await?;
    let fetched_len = fetched.len() as u64;
    let verified = verify_and_cache_fetched_segment(
        &cache_path,
        fetched,
        rendition_index,
        rendition_kind,
        segment,
        expected_leaf,
        repaired,
    )?;
    super::super::playback_telemetry::record_segcache_remote_fetch(
        fetched_len,
        verified.1 == SegmentCacheOutcome::Repaired,
    );
    Ok(verified)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn read_or_fetch_verified_dash_segment_with_proof<F, Fut>(
    data_dir: &Path,
    principal_id: &str,
    mint_id: Digest32,
    head: &CencDashMediaIdentityV2,
    rendition_index: u8,
    rendition_kind: CencDashRenditionKindV2,
    segment: u32,
    registry: &ProviderRegistry,
    cid: &str,
    fetch_segment: F,
) -> anyhow::Result<(Vec<u8>, Vec<Digest32>, SegmentCacheOutcome)>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<Vec<u8>>>,
{
    let cache_path = segment_cache_path(data_dir, principal_id, mint_id, rendition_index, segment);
    if cache_path.is_file() {
        let (expected_leaf, proof) = load_or_fetch_media_dash_part_verification(
            data_dir,
            principal_id,
            mint_id,
            head,
            rendition_index,
            segment,
            registry,
            cid,
        )
        .await?;
        let (encrypted, outcome) = read_or_fetch_verified_dash_segment(
            data_dir,
            principal_id,
            mint_id,
            rendition_index,
            rendition_kind,
            segment,
            expected_leaf,
            fetch_segment,
        )
        .await?;
        return Ok((encrypted, proof, outcome));
    }

    // Cold miss: fetch the segment before falling back to the remote manifest so
    // uncached fallback order stays `[segment, manifest]` when leaves aren't staged.
    let fetched = fetch_segment().await?;
    let fetched_len = fetched.len() as u64;
    check_segment_size_cap(&fetched, rendition_index, segment)?;
    let (expected_leaf, proof) = load_or_fetch_media_dash_part_verification(
        data_dir,
        principal_id,
        mint_id,
        head,
        rendition_index,
        segment,
        registry,
        cid,
    )
    .await?;
    let (encrypted, outcome) = verify_and_cache_fetched_segment(
        &cache_path,
        fetched,
        rendition_index,
        rendition_kind,
        segment,
        expected_leaf,
        false,
    )?;
    super::super::playback_telemetry::record_segcache_remote_fetch(fetched_len, false);
    Ok((encrypted, proof, outcome))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn temp_root() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        temp
    }

    fn test_leaf(kind: CencDashRenditionKindV2, segment: u32, payload: &[u8]) -> Digest32 {
        let sha = Digest32::new(Sha256::digest(payload).into());
        cenc_dash_segment_leaf_hash(kind, segment, sha, payload.len() as u64)
    }

    #[tokio::test]
    async fn warm_replay_transfers_zero_remote_bytes_and_corrupt_segment_repairs() {
        let temp = temp_root();
        let data_dir = temp.path();
        let principal = "default";
        let mint_id = Digest32::new([0xab; 32]);
        let payload = b"encrypted-dash-segment-0001".to_vec();
        let leaf = test_leaf(CencDashRenditionKindV2::Video, 1, &payload);
        let fetches = AtomicUsize::new(0);

        // Cold miss: fetches once and writes verified cache file.
        let (first, outcome) = read_or_fetch_verified_dash_segment(
            data_dir,
            principal,
            mint_id,
            0,
            CencDashRenditionKindV2::Video,
            1,
            leaf,
            || {
                fetches.fetch_add(1, Ordering::SeqCst);
                let bytes = payload.clone();
                async move { Ok(bytes) }
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome, SegmentCacheOutcome::Miss);
        assert_eq!(first, payload);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // Warm replay: 0 remote fetches.
        let (second, outcome) = read_or_fetch_verified_dash_segment(
            data_dir,
            principal,
            mint_id,
            0,
            CencDashRenditionKindV2::Video,
            1,
            leaf,
            || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { anyhow::bail!("must not fetch on warm cache hit") }
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome, SegmentCacheOutcome::Hit);
        assert_eq!(second, payload);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // Corrupt cached segment on disk -> deleted, repaired from holder, then cached again.
        let cache_path = segment_cache_path(data_dir, principal, mint_id, 0, 1);
        write_owner_only_bytes(&cache_path, b"corrupted-ciphertext").unwrap();
        let (repaired, outcome) = read_or_fetch_verified_dash_segment(
            data_dir,
            principal,
            mint_id,
            0,
            CencDashRenditionKindV2::Video,
            1,
            leaf,
            || {
                fetches.fetch_add(1, Ordering::SeqCst);
                let bytes = payload.clone();
                async move { Ok(bytes) }
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome, SegmentCacheOutcome::Repaired);
        assert_eq!(repaired, payload);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(fs::read(&cache_path).unwrap(), payload);

        // Post-repair replay hits cache with 0 remote fetches.
        let (_, outcome) = read_or_fetch_verified_dash_segment(
            data_dir,
            principal,
            mint_id,
            0,
            CencDashRenditionKindV2::Video,
            1,
            leaf,
            || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { anyhow::bail!("must not fetch after repair") }
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome, SegmentCacheOutcome::Hit);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn corrupt_holder_segment_fails_closed_without_writing_cache() {
        let temp = temp_root();
        let data_dir = temp.path();
        let mint_id = Digest32::new([0xcd; 32]);
        let expected_leaf = Digest32::new([0x99; 32]);
        let err = read_or_fetch_verified_dash_segment(
            data_dir,
            "default",
            mint_id,
            0,
            CencDashRenditionKindV2::Video,
            2,
            expected_leaf,
            || async { Ok(b"wrong-segment".to_vec()) },
        )
        .await
        .unwrap_err();
        assert!(err
            .to_string()
            .contains(RUNTIME_CUSTODY_AVAILABILITY_UNAVAILABLE_MESSAGE));
        assert!(
            !RuntimeCustodyPoolReadUnavailable::is(&err),
            "integrity failures must not be retried as transient transport errors"
        );
        assert!(!segment_cache_path(data_dir, "default", mint_id, 0, 2).exists());
    }

    #[tokio::test]
    async fn cold_dash_segment_transient_transport_failure_retries_before_renewal() {
        let temp = temp_root();
        let data_dir = temp.path();
        let mint_id = Digest32::new([0xef; 32]);
        let payload = b"encrypted-dash-segment-retry".to_vec();
        let leaf = test_leaf(CencDashRenditionKindV2::Video, 3, &payload);
        let attempts = AtomicUsize::new(0);

        let first_err = read_or_fetch_verified_dash_segment(
            data_dir,
            "default",
            mint_id,
            0,
            CencDashRenditionKindV2::Video,
            3,
            leaf,
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                async {
                    super::super::map_dash_segment_fetch_error::<Vec<u8>>(Err(anyhow::anyhow!(
                        "timeout"
                    )))
                }
            },
        )
        .await
        .unwrap_err();
        assert!(
            RuntimeCustodyPoolReadUnavailable::is(&first_err),
            "transient provider transport failure must map to pool_read_unavailable"
        );
        assert!(!segment_cache_path(data_dir, "default", mint_id, 0, 3).exists());

        let (bytes, outcome) = read_or_fetch_verified_dash_segment(
            data_dir,
            "default",
            mint_id,
            0,
            CencDashRenditionKindV2::Video,
            3,
            leaf,
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                let bytes = payload.clone();
                async move { Ok(bytes) }
            },
        )
        .await
        .unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(outcome, SegmentCacheOutcome::Miss);
        assert_eq!(bytes, payload);
    }
}
