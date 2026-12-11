//! Client viewer lifecycle classification, cleanup settlement, and boot
//! reconciliation for protected-content sessions.

use super::*;
use crate::protected_content_pool_open::{
    close_pool_viewer_collecting_unresolved, PoolCloseResult, PoolDeliveryKeys,
};
use elastos_protected_content_contracts::{
    NodePublicKey, PoolMemberRouteV2, SignedPoolDescriptorAnyV1,
};
use elastos_protected_content_runtime::{PoolSessionClient, PoolSessionIdV1, PoolTransportError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::Duration;

/// Bounded wait for remote `session.close` calls during boot/cleanup settlement.
const POOL_BOOT_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DEFERRED_BOOT_POOL_CLOSES: usize = 4096;
const DEFERRED_BOOT_POOL_CLOSES_FILE: &str = "deferred-pool-closes.json";
const DEFERRED_BOOT_POOL_CLOSES_SCHEMA_V1: &str =
    "elastos.protected-content.deferred-pool-closes/v1";
const MAX_DEFERRED_BOOT_POOL_CLOSES_FILE_BYTES: usize = 512 * 1024;

/// Decoded client viewer lifecycle state, separating local-decrypt viewers from
/// pool viewers while preserving the RC.2 persisted JSON schema on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ViewerMode {
    Local(LocalViewerState),
    Pool(PoolViewerState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalViewerState {
    OpenPending {
        has_partial_cleanup: bool,
        has_pending_release: bool,
    },
    Active,
    CleanupPending,
    Terminal(RuntimeCustodyViewerLifecycleStatus),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PoolViewerState {
    OpenPending {
        has_partial_cleanup: bool,
        has_pending_release: bool,
    },
    Active,
    CleanupPending,
    Terminal(RuntimeCustodyViewerLifecycleStatus),
}

impl ViewerMode {
    pub(super) fn from_record(record: &RuntimeCustodyViewerRecord) -> Self {
        let has_partial_cleanup = record.has_partial_cleanup();
        let has_pending_release = record.pending_release.is_some();
        if record.is_pool() {
            Self::Pool(match record.lifecycle_status {
                RuntimeCustodyViewerLifecycleStatus::OpenPending => PoolViewerState::OpenPending {
                    has_partial_cleanup,
                    has_pending_release,
                },
                RuntimeCustodyViewerLifecycleStatus::Active => PoolViewerState::Active,
                RuntimeCustodyViewerLifecycleStatus::CleanupPending => {
                    PoolViewerState::CleanupPending
                }
                status @ (RuntimeCustodyViewerLifecycleStatus::Closed
                | RuntimeCustodyViewerLifecycleStatus::AlreadyAbsent) => {
                    PoolViewerState::Terminal(status)
                }
            })
        } else {
            Self::Local(match record.lifecycle_status {
                RuntimeCustodyViewerLifecycleStatus::OpenPending => LocalViewerState::OpenPending {
                    has_partial_cleanup,
                    has_pending_release,
                },
                RuntimeCustodyViewerLifecycleStatus::Active => LocalViewerState::Active,
                RuntimeCustodyViewerLifecycleStatus::CleanupPending => {
                    LocalViewerState::CleanupPending
                }
                status @ (RuntimeCustodyViewerLifecycleStatus::Closed
                | RuntimeCustodyViewerLifecycleStatus::AlreadyAbsent) => {
                    LocalViewerState::Terminal(status)
                }
            })
        }
    }

    pub(super) fn is_pool(self) -> bool {
        matches!(self, Self::Pool(_))
    }

    pub(super) fn can_resume_pending_release(self) -> bool {
        matches!(
            self,
            Self::Local(LocalViewerState::OpenPending {
                has_partial_cleanup: false,
                has_pending_release: true,
            }) | Self::Pool(PoolViewerState::OpenPending {
                has_partial_cleanup: false,
                has_pending_release: true,
            })
        )
    }

    pub(super) fn needs_cleanup(self) -> bool {
        !matches!(
            self,
            Self::Local(LocalViewerState::Terminal(_)) | Self::Pool(PoolViewerState::Terminal(_))
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DeferredPoolCloseEntry {
    peer_did: String,
    session_id_hex: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DeferredPoolCloseFile {
    schema: String,
    entries: Vec<DeferredPoolCloseEntry>,
}

fn deferred_pool_close_lock() -> &'static StdMutex<()> {
    static LOCK: OnceLock<StdMutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| StdMutex::new(()))
}

fn deferred_pool_close_dirs() -> &'static StdMutex<BTreeSet<PathBuf>> {
    static DIRS: OnceLock<StdMutex<BTreeSet<PathBuf>>> = OnceLock::new();
    DIRS.get_or_init(StdMutex::default)
}

fn record_deferred_pool_close_dir(data_dir: &Path) {
    let mut dirs = deferred_pool_close_dirs()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if dirs.len() < MAX_DEFERRED_BOOT_POOL_CLOSES {
        dirs.insert(data_dir.to_path_buf());
    }
}

pub(super) fn deferred_pool_closes_path(data_dir: &Path) -> PathBuf {
    protected_content_root(data_dir).join(DEFERRED_BOOT_POOL_CLOSES_FILE)
}

fn load_deferred_pool_closes_locked(
    data_dir: &Path,
) -> anyhow::Result<Vec<(PoolMemberRouteV2, PoolSessionIdV1)>> {
    let path = deferred_pool_closes_path(data_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    }
    let bytes = crate::collaboration_config::read_owner_only_file(
        &path,
        MAX_DEFERRED_BOOT_POOL_CLOSES_FILE_BYTES,
        "deferred pool closes",
    )?;
    let parsed: DeferredPoolCloseFile = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        parsed.schema == DEFERRED_BOOT_POOL_CLOSES_SCHEMA_V1,
        "unexpected deferred pool close schema"
    );
    anyhow::ensure!(
        parsed.entries.len() <= MAX_DEFERRED_BOOT_POOL_CLOSES,
        "deferred pool closes exceed entry limit"
    );
    let mut out = Vec::with_capacity(parsed.entries.len());
    for entry in parsed.entries {
        let raw = hex::decode(&entry.session_id_hex)?;
        let session_id: PoolSessionIdV1 = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid deferred pool session id"))?;
        let route = PoolMemberRouteV2::new(entry.peer_did)?;
        out.push((route, session_id));
    }
    Ok(out)
}

fn store_deferred_pool_closes_locked(
    data_dir: &Path,
    items: &[(PoolMemberRouteV2, PoolSessionIdV1)],
) -> anyhow::Result<()> {
    let path = deferred_pool_closes_path(data_dir);
    if items.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        return Ok(());
    }
    anyhow::ensure!(
        items.len() <= MAX_DEFERRED_BOOT_POOL_CLOSES,
        "deferred pool closes exceed entry limit"
    );
    let entries = items
        .iter()
        .map(|(route, session_id)| DeferredPoolCloseEntry {
            peer_did: route.peer_did().to_string(),
            session_id_hex: hex::encode(session_id),
        })
        .collect();
    let bytes = serde_json::to_vec(&DeferredPoolCloseFile {
        schema: DEFERRED_BOOT_POOL_CLOSES_SCHEMA_V1.to_string(),
        entries,
    })?;
    anyhow::ensure!(
        bytes.len() <= MAX_DEFERRED_BOOT_POOL_CLOSES_FILE_BYTES,
        "deferred pool closes exceed byte limit"
    );
    write_owner_only_bytes(&path, &bytes)
}

fn queue_deferred_boot_pool_closes(
    data_dir: &Path,
    unresolved: &[(PoolMemberRouteV2, PoolSessionIdV1)],
) -> anyhow::Result<()> {
    if unresolved.is_empty() {
        return Ok(());
    }
    record_deferred_pool_close_dir(data_dir);
    let _guard = deferred_pool_close_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut entries = load_deferred_pool_closes_locked(data_dir)?;
    let mut seen: BTreeSet<(String, PoolSessionIdV1)> = entries
        .iter()
        .map(|(route, sid)| (route.peer_did().to_string(), *sid))
        .collect();
    for (route, session_id) in unresolved {
        let key = (route.peer_did().to_string(), *session_id);
        if seen.insert(key) {
            anyhow::ensure!(
                entries.len() < MAX_DEFERRED_BOOT_POOL_CLOSES,
                "deferred boot pool close queue is full"
            );
            entries.push((route.clone(), *session_id));
        }
    }
    store_deferred_pool_closes_locked(data_dir, &entries)
}

async fn flush_deferred_boot_pool_closes_for_dir(
    data_dir: &Path,
    registry: &Arc<ProviderRegistry>,
    deadline: tokio::time::Instant,
) {
    let pending = {
        let _guard = deferred_pool_close_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match load_deferred_pool_closes_locked(data_dir) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "deferred boot pool closes file is unreadable; skipping flush"
                );
                return;
            }
        }
    };
    if pending.is_empty() {
        return;
    }
    let client = PoolSessionClient::new(
        crate::custody_pool_resolver::RegistryPoolSessionTransport::new(data_dir, registry.clone()),
    );
    let mut confirmed_closed = BTreeSet::<(String, PoolSessionIdV1)>::new();
    for (route, session_id) in pending {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, client.close_route(&route, session_id)).await {
            Ok(Ok(())) => {
                confirmed_closed.insert((route.peer_did().to_string(), session_id));
            }
            Ok(Err(PoolTransportError::Refused(ref code))) if code == "unknown_session" => {
                confirmed_closed.insert((route.peer_did().to_string(), session_id));
            }
            Ok(Err(_)) | Err(_) => {}
        }
    }
    if confirmed_closed.is_empty() {
        return;
    }
    let _guard = deferred_pool_close_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut remaining = match load_deferred_pool_closes_locked(data_dir) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "deferred boot pool closes file became unreadable after flush"
            );
            return;
        }
    };
    remaining
        .retain(|(route, sid)| !confirmed_closed.contains(&(route.peer_did().to_string(), *sid)));
    if let Err(error) = store_deferred_pool_closes_locked(data_dir, &remaining) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "failed to update deferred boot pool closes after flush"
        );
    }
}

/// Flushes any persisted pool `session.close` targets that were discovered at
/// boot before Carrier came online or timed out during initial reconciliation,
/// bounded by one shared pass deadline.
pub async fn flush_deferred_boot_pool_closes(registry: &Arc<ProviderRegistry>) {
    let dirs: Vec<PathBuf> = {
        let guard = deferred_pool_close_dirs()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().cloned().collect()
    };
    let deadline = tokio::time::Instant::now() + POOL_BOOT_CLOSE_TIMEOUT;
    for data_dir in dirs {
        flush_deferred_boot_pool_closes_for_dir(&data_dir, registry, deadline).await;
    }
}

fn cached_pool_descriptors(data_dir: &Path, now: u64) -> Vec<SignedPoolDescriptorAnyV1> {
    let mut descriptors = crate::custody_pool_resolver::known_pool_descriptors(data_dir);
    if let Ok(Some(owned)) = crate::custody_pool_descriptor::owner_descriptor(data_dir, now) {
        descriptors.push(owned.into());
    }
    if let Ok(served) =
        crate::custody_pool_descriptor::served_descriptors_for_release_continuity(data_dir, now)
    {
        descriptors.extend(served);
    }
    descriptors
}

/// Resolves all distinct candidate `(route)`s for each persisted `(node_key, session_id)`
/// across known and host descriptors so multi-pool or route-changed nodes never
/// treat `unknown_session` on one candidate route as closing a session on another.
fn resolve_persisted_pool_targets(
    data_dir: &Path,
    record: &RuntimeCustodyViewerRecord,
    now: u64,
) -> anyhow::Result<Vec<(PoolSessionIdV1, Vec<PoolMemberRouteV2>)>> {
    let mut pairs = BTreeSet::<([u8; 32], PoolSessionIdV1)>::new();
    if let Some(pool) = record.pool.as_ref() {
        for (key, session_id) in pool.persisted_sessions()? {
            pairs.insert((*key.as_bytes(), session_id));
        }
    }
    if let Some(pending_pool) = record
        .pending_release
        .as_ref()
        .and_then(|pending| pending.pool_sessions())
    {
        for (key, session_id) in pending_pool.persisted_sessions()? {
            pairs.insert((*key.as_bytes(), session_id));
        }
    }
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let descriptors = cached_pool_descriptors(data_dir, now);
    let mut targets = Vec::with_capacity(pairs.len());
    for (key_bytes, session_id) in pairs {
        let node_key = NodePublicKey::new(key_bytes)?;
        let mut seen = BTreeSet::new();
        let mut routes = Vec::new();
        for descriptor in &descriptors {
            if let Some(peer_did) = descriptor.member_peer_did(node_key) {
                if seen.insert(peer_did.to_string()) {
                    if let Ok(route) = PoolMemberRouteV2::new(peer_did.to_string()) {
                        routes.push(route);
                    }
                }
            }
        }
        anyhow::ensure!(
            !routes.is_empty(),
            "no pool descriptor route found for persisted custody session"
        );
        targets.push((session_id, routes));
    }
    Ok(targets)
}

tokio::task_local! {
    static BOOT_POOL_CLOSE_DEADLINE: tokio::time::Instant;
}

/// Closes a pool viewer's server sessions and drops its delivery secret.
/// When RAM `PoolDeliveryKeys` is empty (e.g. after a restart), issues
/// best-effort bounded-timeout remote `session.close` from persisted
/// `record.pool` / `pending_release.pool`. Fails closed if any persisted
/// session cannot resolve its descriptor route or if any unresolved remote
/// close cannot be durably persisted for retry.
pub(super) async fn runtime_custody_close_pool_viewer(
    data_dir: &Path,
    registry: &Arc<ProviderRegistry>,
    handle: &[u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
    record: Option<&RuntimeCustodyViewerRecord>,
) -> anyhow::Result<RuntimeViewerSessionCloseResult> {
    let deadline = BOOT_POOL_CLOSE_DEADLINE
        .try_with(|deadline| *deadline)
        .unwrap_or_else(|_| tokio::time::Instant::now() + POOL_BOOT_CLOSE_TIMEOUT);
    let sessions = PoolSessionClient::new(
        crate::custody_pool_resolver::RegistryPoolSessionTransport::new(data_dir, registry.clone()),
    );
    let (close_result, unresolved_from_keys) =
        close_pool_viewer_collecting_unresolved(handle, &sessions, PoolDeliveryKeys::global())
            .await;
    if matches!(close_result, PoolCloseResult::Closed) {
        queue_deferred_boot_pool_closes(data_dir, &unresolved_from_keys)?;
        return Ok(RuntimeViewerSessionCloseResult::Closed);
    }
    let Some(record) = record else {
        return Ok(RuntimeViewerSessionCloseResult::AlreadyAbsent);
    };
    let targets = resolve_persisted_pool_targets(data_dir, record, crate::auth::now_ts())?;
    if targets.is_empty() {
        return Ok(RuntimeViewerSessionCloseResult::AlreadyAbsent);
    }
    let mut closed_any = false;
    let mut settled_target = vec![false; targets.len()];
    let mut confirmed_absent: Vec<Vec<bool>> = targets
        .iter()
        .map(|(_, routes)| vec![false; routes.len()])
        .collect();
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if !remaining.is_zero() {
        let close_all = async {
            for (idx, (session_id, routes)) in targets.iter().enumerate() {
                for (route_idx, route) in routes.iter().enumerate() {
                    match sessions.close_route(route, *session_id).await {
                        Ok(()) => {
                            closed_any = true;
                            settled_target[idx] = true;
                            break;
                        }
                        Err(PoolTransportError::Refused(code)) if code == "unknown_session" => {
                            confirmed_absent[idx][route_idx] = true;
                        }
                        Err(PoolTransportError::Unreachable) => {}
                        Err(error) => {
                            tracing::debug!(
                                ?error,
                                "runtime custody pool close: remote close did not confirm"
                            );
                        }
                    }
                }
                if !settled_target[idx] && confirmed_absent[idx].iter().all(|&absent| absent) {
                    settled_target[idx] = true;
                }
            }
        };
        if tokio::time::timeout(remaining, close_all).await.is_err() {
            tracing::debug!("runtime custody pool close: bounded remote close timed out");
        }
    }
    let mut unresolved = Vec::new();
    for (idx, (session_id, routes)) in targets.into_iter().enumerate() {
        if settled_target[idx] {
            continue;
        }
        for (route_idx, route) in routes.into_iter().enumerate() {
            if !confirmed_absent[idx][route_idx] {
                unresolved.push((route, session_id));
            }
        }
    }
    queue_deferred_boot_pool_closes(data_dir, &unresolved)?;
    if closed_any {
        Ok(RuntimeViewerSessionCloseResult::Closed)
    } else {
        Ok(RuntimeViewerSessionCloseResult::AlreadyAbsent)
    }
}

pub(super) async fn settle_runtime_custody_viewer_cleanup(
    data_dir: &Path,
    registry: Arc<ProviderRegistry>,
    listing: &RuntimeCustodyListingRecord,
    principal_id: &str,
    mint_id: Digest32,
    mut record: RuntimeCustodyViewerRecord,
) -> anyhow::Result<RuntimeCustodyViewerRecord> {
    let purchase = load_runtime_custody_purchase(data_dir, principal_id, mint_id)?
        .ok_or_else(|| anyhow::anyhow!("Runtime custody viewer session is unavailable"))?;
    let asset = validate_runtime_custody_viewer_asset(
        listing,
        principal_id,
        record.profile_did(),
        mint_id,
        &purchase,
    )?;
    // Plan B T4.4/T4.5: a pool viewer holds nothing in this Home's decrypt
    // provider. It settles by `session.close` at its servers and drops its
    // delivery secret; after restart, remote `session.close` runs best-effort
    // with a bounded timeout from persisted `record.pool`.
    if ViewerMode::from_record(&record).is_pool() {
        let result = match record.viewer_session_handle_bytes() {
            Ok(handle) => {
                runtime_custody_close_pool_viewer(data_dir, &registry, &handle, Some(&record))
                    .await?
            }
            Err(_) => RuntimeViewerSessionCloseResult::AlreadyAbsent,
        };
        record.mark_terminal(result, crate::auth::now_ts());
        persist_runtime_custody_viewer_record(data_dir, principal_id, mint_id, &record)?;
        return Ok(record);
    }
    // Plan B T4.5: a Home with no ready decrypt target holds no local
    // session or recipient, so an old local record settles here as absent
    // and no longer blocks the next open, which goes through the pool.
    if !registry
        .has_ready_runtime_provider_target(PROTECTED_CONTENT_DECRYPT_PROVIDER_ID)
        .await
    {
        tracing::debug!(
            "runtime custody viewer: no decrypt target; a local record settles as absent"
        );
        record.mark_terminal(
            RuntimeViewerSessionCloseResult::AlreadyAbsent,
            crate::auth::now_ts(),
        );
        RuntimeCustodyViewerRecord::release_staged_object(data_dir, principal_id, mint_id);
        persist_runtime_custody_viewer_record(data_dir, principal_id, mint_id, &record)?;
        return Ok(record);
    }
    let decrypt = RuntimeDecryptRegistryAdapter::new(registry);
    match record.lifecycle_status {
        RuntimeCustodyViewerLifecycleStatus::OpenPending => {
            let session =
                record.to_runtime_viewer_session(asset.content_identity.encrypted_content())?;
            let close_result = match record.open_pending_close_result() {
                Some(RuntimeCustodyOpenPendingCloseResult::Closed) => {
                    RuntimeViewerSessionCloseResult::Closed
                }
                Some(RuntimeCustodyOpenPendingCloseResult::AlreadyAbsent) => {
                    RuntimeViewerSessionCloseResult::AlreadyAbsent
                }
                None => {
                    let result = close_viewer_session_with_result(&decrypt, &session)
                        .await
                        .map_err(|_| {
                            anyhow::anyhow!(RUNTIME_CUSTODY_DECRYPT_UNAVAILABLE_MESSAGE)
                        })?;
                    record.mark_open_pending_close_result(result, crate::auth::now_ts());
                    persist_runtime_custody_viewer_record(
                        data_dir,
                        principal_id,
                        mint_id,
                        &record,
                    )?;
                    result
                }
            };
            let cancel_result = match record.open_pending_cancel_result() {
                Some(RuntimeCustodyOpenPendingCancelResult::Cancelled) => {
                    RuntimePreparedRecipientCancelResult::Cancelled
                }
                Some(RuntimeCustodyOpenPendingCancelResult::AlreadyAbsent) => {
                    RuntimePreparedRecipientCancelResult::AlreadyAbsent
                }
                None => {
                    let result = cancel_prepared_recipient_with_result_by_handle(
                        &decrypt,
                        record.audit_request_id()?,
                        record.viewer_session_handle_bytes()?,
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!(RUNTIME_CUSTODY_DECRYPT_UNAVAILABLE_MESSAGE))?;
                    record.mark_open_pending_cancel_result(result, crate::auth::now_ts());
                    persist_runtime_custody_viewer_record(
                        data_dir,
                        principal_id,
                        mint_id,
                        &record,
                    )?;
                    result
                }
            };
            let _ = cancel_result;
            record.mark_terminal(close_result, crate::auth::now_ts());
            RuntimeCustodyViewerRecord::release_staged_object(data_dir, principal_id, mint_id);
            persist_runtime_custody_viewer_record(data_dir, principal_id, mint_id, &record)?;
            Ok(record)
        }
        RuntimeCustodyViewerLifecycleStatus::Active
        | RuntimeCustodyViewerLifecycleStatus::CleanupPending => {
            let session =
                record.to_runtime_viewer_session(asset.content_identity.encrypted_content())?;
            match close_viewer_session_with_result(&decrypt, &session).await {
                Ok(result) => {
                    record.mark_terminal(result, crate::auth::now_ts());
                    RuntimeCustodyViewerRecord::release_staged_object(
                        data_dir,
                        principal_id,
                        mint_id,
                    );
                    persist_runtime_custody_viewer_record(
                        data_dir,
                        principal_id,
                        mint_id,
                        &record,
                    )?;
                    Ok(record)
                }
                Err(_) => {
                    record.mark_cleanup_pending(crate::auth::now_ts());
                    persist_runtime_custody_viewer_record(
                        data_dir,
                        principal_id,
                        mint_id,
                        &record,
                    )?;
                    anyhow::bail!(RUNTIME_CUSTODY_DECRYPT_UNAVAILABLE_MESSAGE);
                }
            }
        }
        RuntimeCustodyViewerLifecycleStatus::Closed
        | RuntimeCustodyViewerLifecycleStatus::AlreadyAbsent => Ok(record),
    }
}

/// Reconciles durable protected-content viewer records after canonical decrypt
/// provider registration so restart cleanup can settle exact viewer sessions.
pub async fn reconcile_runtime_custody_viewers_after_decrypt_registration(
    data_dir: &Path,
    registry: Arc<ProviderRegistry>,
) -> anyhow::Result<()> {
    reconcile_runtime_custody_viewer_records(data_dir, registry, false).await
}

/// Plan B T4.5: at boot, whether or not a decrypt target registers, pool
/// viewer records settle. Remote `session.close` runs best-effort with a
/// bounded timeout from persisted `record.pool` before marking terminal.
pub async fn reconcile_runtime_custody_pool_viewers_at_boot(
    data_dir: &Path,
    registry: Arc<ProviderRegistry>,
) {
    record_deferred_pool_close_dir(data_dir);
    let pass_deadline = tokio::time::Instant::now() + POOL_BOOT_CLOSE_TIMEOUT;
    flush_deferred_boot_pool_closes_for_dir(data_dir, &registry, pass_deadline).await;
    if let Err(error) = reconcile_runtime_custody_viewer_records(data_dir, registry, true).await {
        tracing::warn!(
            error = %error,
            "Runtime custody pool viewer reconciliation at boot failed closed"
        );
    }
}

/// Settles every unresolved viewer record, or only the pool ones, sharing one
/// bounded pass deadline across remote pool `session.close` RPCs.
async fn reconcile_runtime_custody_viewer_records(
    data_dir: &Path,
    registry: Arc<ProviderRegistry>,
    only_pool: bool,
) -> anyhow::Result<()> {
    let root = data_dir.join(RUNTIME_OPEN_MATERIAL_ROOT);
    if !root.is_dir() {
        return Ok(());
    }
    let pool_close_deadline = tokio::time::Instant::now() + POOL_BOOT_CLOSE_TIMEOUT;
    BOOT_POOL_CLOSE_DEADLINE
        .scope(pool_close_deadline, async {
            let mut unresolved_mint_dirs = 0usize;
            let mut unresolved_viewer_records = 0usize;
            for mint_entry in fs::read_dir(&root)? {
                let mint_entry = mint_entry?;
                if !mint_entry.file_type()?.is_dir() {
                    continue;
                }
                let viewers_dir = mint_entry.path().join("viewers");
                if !viewers_dir.is_dir() {
                    continue;
                }
                let mut counted_mint_dir = false;
                for viewer_entry in fs::read_dir(&viewers_dir)? {
                    let viewer_entry = viewer_entry?;
                    if !viewer_entry.file_type()?.is_file() {
                        continue;
                    }
                    let path = viewer_entry.path();
                    let _viewer_lifecycle_guard =
                        acquire_runtime_custody_viewer_lifecycle_guard_for_path(&path).await;
                    let Some(record) = load_runtime_custody_viewer_record_from_path(&path)? else {
                        continue;
                    };
                    let lifecycle_status = record.lifecycle_status;
                    let mode = ViewerMode::from_record(&record);
                    if only_pool && !mode.is_pool() {
                        continue;
                    }
                    if !mode.needs_cleanup() {
                        if validate_runtime_custody_viewer_record_identity(
                            data_dir, &path, &record,
                        )
                        .is_err()
                        {
                            continue;
                        }
                        continue;
                    }
                    if !counted_mint_dir {
                        unresolved_mint_dirs += 1;
                        counted_mint_dir = true;
                        if unresolved_mint_dirs > MAX_RUNTIME_VIEWER_RECONCILE_MINT_DIRS {
                            anyhow::bail!(
                                "Runtime custody viewer reconciliation exceeds unresolved mint directory limit"
                            );
                        }
                    }
                    unresolved_viewer_records += 1;
                    if unresolved_viewer_records > MAX_RUNTIME_VIEWER_RECONCILE_RECORDS {
                        anyhow::bail!(
                            "Runtime custody viewer reconciliation exceeds unresolved record limit"
                        );
                    }
                    let (mint_id, listing) = validate_runtime_custody_viewer_record_identity(
                        data_dir, &path, &record,
                    )
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "Runtime custody viewer reconciliation found invalid {:?} record at {}: {}",
                            lifecycle_status,
                            path.display(),
                            error
                        )
                    })?;
                    let principal_id = record.principal_id.clone();
                    if let Err(error) = settle_runtime_custody_viewer_cleanup(
                        data_dir,
                        registry.clone(),
                        &listing,
                        &principal_id,
                        mint_id,
                        record,
                    )
                    .await
                    {
                        tracing::warn!(
                            "Runtime custody viewer cleanup reconciliation remains pending at {}: {}",
                            path.display(),
                            error
                        );
                    }
                }
            }
            Ok(())
        })
        .await
}

/// Boot-path hook after successful Runtime-only decrypt registration.
/// Viewer records created before decrypt came up are the state this reconcile
/// exists for. Boot keeps serving when reconciliation fails closed.
pub async fn reconcile_runtime_custody_viewers_after_decrypt_boot(
    data_dir: &Path,
    registry: Arc<ProviderRegistry>,
) {
    if let Err(error) =
        reconcile_runtime_custody_viewers_after_decrypt_registration(data_dir, registry).await
    {
        tracing::warn!(
            error = %error,
            "Runtime custody viewer reconciliation after decrypt registration failed closed"
        );
    }
}
