//! Pool viewer session close helpers preserving unresolved remote routes
//! for durable retry settlement.

use super::{PoolDeliveryEntry, PoolDeliveryKeys, PoolSessionCalls, PoolViewerHandle};
use elastos_protected_content_contracts::PoolMemberRouteV2;
use elastos_protected_content_runtime::{PoolSessionIdV1, PoolTransportError};

/// How a pool viewer closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolCloseResult {
    Closed,
    /// No delivery entry here: the server sessions end at the session's end.
    AlreadyAbsent,
}

/// Ends every server session in `entry` and returns any `(route, session_id)`
/// whose remote close did not confirm (`Ok` or `unknown_session`).
pub(super) async fn close_entry_sessions_with_unresolved<S: PoolSessionCalls + ?Sized>(
    entry: &PoolDeliveryEntry,
    sessions: &S,
) -> Vec<(PoolMemberRouteV2, PoolSessionIdV1)> {
    let mut unresolved = Vec::new();
    for (server, session_id) in entry.servers.iter().zip(&entry.session_ids) {
        match sessions.close(server, *session_id).await {
            Ok(()) => {}
            Err(PoolTransportError::Refused(ref code)) if code == "unknown_session" => {}
            Err(error) => {
                tracing::debug!(
                    ?error,
                    "pool close: a server session ends at the session's end instead"
                );
                unresolved.push((server.route().clone(), *session_id));
            }
        }
    }
    unresolved
}

pub(super) async fn close_entry_sessions<S: PoolSessionCalls + ?Sized>(
    entry: &PoolDeliveryEntry,
    sessions: &S,
) {
    let _ = close_entry_sessions_with_unresolved(entry, sessions).await;
}

/// Ends every server session of the viewer, drops its delivery secret, and
/// returns any `(route, session_id)` whose remote close did not confirm cleanly.
pub(crate) async fn close_pool_viewer_collecting_unresolved<S: PoolSessionCalls + ?Sized>(
    handle: &PoolViewerHandle,
    sessions: &S,
    keys: &PoolDeliveryKeys,
) -> (PoolCloseResult, Vec<(PoolMemberRouteV2, PoolSessionIdV1)>) {
    let Some(entry) = keys.take(handle) else {
        return (PoolCloseResult::AlreadyAbsent, Vec::new());
    };
    let unresolved = close_entry_sessions_with_unresolved(&entry, sessions).await;
    (PoolCloseResult::Closed, unresolved)
}

/// Ends every server session of the viewer and drops its delivery secret.
pub(crate) async fn close_pool_viewer<S: PoolSessionCalls + ?Sized>(
    handle: &PoolViewerHandle,
    sessions: &S,
    keys: &PoolDeliveryKeys,
) -> PoolCloseResult {
    close_pool_viewer_collecting_unresolved(handle, sessions, keys)
        .await
        .0
}
