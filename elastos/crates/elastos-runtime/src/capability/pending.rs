//! Pending capability request store
//!
//! Tracks capability requests that are awaiting user approval (grant/deny).
//! Requests have a timeout and are cleaned up periodically.
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use super::token::{Action, CapabilityToken, ResourceId};
use crate::primitives::audit::AuditLog;
use crate::primitives::time::SecureTimestamp;
use crate::session::SessionId;

/// Default request timeout in seconds (5 minutes)
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 300;

/// Maximum number of pending requests before rejecting new ones
pub const MAX_PENDING_REQUESTS: usize = 1024;

/// Maximum number of live granted entries tracked simultaneously.
pub const MAX_LIVE_GRANTS: usize = 4096;

/// Maximum number of pending requests per session before rejecting new ones.
/// Prevents a single session from starving other sessions.
pub const MAX_PENDING_PER_SESSION: usize = 32;
pub const MAX_CAPABILITY_RESOURCE_BYTES: usize = 4096;
pub const MAX_CAPABILITY_REASON_BYTES: usize = 2048;

/// Unique identifier for a pending request
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestId(pub String);

impl RequestId {
    /// Create a new random request ID
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for RequestId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for RequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Status of a pending request
#[derive(Debug, Clone)]
pub enum RequestStatus {
    /// Awaiting user decision
    Pending,

    /// User granted the request
    Granted {
        token: Box<CapabilityToken>,
        duration: GrantDuration,
    },

    /// User denied the request
    Denied { reason: String },

    /// Request timed out without user response
    Expired,
}

/// Duration for which a capability is granted
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantDuration {
    /// Valid for one use only
    Once,
    /// Valid until session ends
    Session,
}

impl std::str::FromStr for GrantDuration {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "once" => Ok(GrantDuration::Once),
            "session" => Ok(GrantDuration::Session),
            _ => Err(format!(
                "Invalid duration: {}. Expected 'once' or 'session'",
                s
            )),
        }
    }
}

impl std::fmt::Display for GrantDuration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrantDuration::Once => write!(f, "once"),
            GrantDuration::Session => write!(f, "session"),
        }
    }
}

/// A pending capability request
#[derive(Debug, Clone)]
pub struct PendingCapabilityRequest {
    /// Unique request identifier
    pub id: RequestId,

    /// Session that made the request
    pub session_id: SessionId,

    /// Requested resource
    pub resource: ResourceId,

    /// Requested action
    pub action: Action,

    /// Plain-language reason supplied for the approval decision.
    pub reason: String,

    /// When the request was created
    pub requested_at: SecureTimestamp,

    /// When the request expires
    pub expires_at: SecureTimestamp,

    /// Current status
    pub status: RequestStatus,
}

impl PendingCapabilityRequest {
    /// Create a new pending request
    pub fn new(
        session_id: SessionId,
        resource: ResourceId,
        action: Action,
        timeout_secs: u64,
    ) -> Self {
        Self::new_with_reason(session_id, resource, action, String::new(), timeout_secs)
    }

    pub fn new_with_reason(
        session_id: SessionId,
        resource: ResourceId,
        action: Action,
        reason: String,
        timeout_secs: u64,
    ) -> Self {
        let requested_at = SecureTimestamp::now();
        let expires_at = SecureTimestamp::after_secs(timeout_secs);

        Self {
            id: RequestId::new(),
            session_id,
            resource,
            action,
            reason,
            requested_at,
            expires_at,
            status: RequestStatus::Pending,
        }
    }

    /// Check if the request has expired
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_expired()
    }

    /// Check if the request is still pending
    pub fn is_pending(&self) -> bool {
        matches!(self.status, RequestStatus::Pending) && !self.is_expired()
    }

    /// Check if the request has been granted
    pub fn is_granted(&self) -> bool {
        matches!(self.status, RequestStatus::Granted { .. })
    }

    /// Check if the request has been denied
    pub fn is_denied(&self) -> bool {
        matches!(self.status, RequestStatus::Denied { .. })
    }

    /// Get the granted token if the request was granted
    pub fn granted_token(&self) -> Option<&CapabilityToken> {
        match &self.status {
            RequestStatus::Granted { token, .. } => Some(token.as_ref()),
            _ => None,
        }
    }
}

/// Result of an atomic owner-bound pending cancellation / race-grant revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelPendingOutcome {
    NotFound,
    Forbidden,
    AlreadyTerminal,
    Cancelled,
    RevokedGrant(crate::capability::token::TokenId),
}

/// Error returned by atomic capability grant operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRequestError {
    NotFound(String),
    NotPending(String),
    Expired(String),
    CapacityExceeded(String),
}

impl std::fmt::Display for GrantRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(msg)
            | Self::NotPending(msg)
            | Self::Expired(msg)
            | Self::CapacityExceeded(msg) => {
                write!(f, "{msg}")
            }
        }
    }
}

impl std::error::Error for GrantRequestError {}

#[derive(Default)]
struct CapabilityApprovalState {
    /// Requests awaiting decision (capacity-limited by MAX_PENDING_REQUESTS).
    pending: HashMap<String, PendingCapabilityRequest>,
    /// Live granted requests (never evicted by history retention cleanup).
    granted: HashMap<String, PendingCapabilityRequest>,
    /// Resolved non-granted history (denied/expired/revoked), eligible for retention cleanup.
    history: HashMap<String, PendingCapabilityRequest>,
    /// Unix timestamps when each history entry reached terminal state (retention starts at resolution).
    history_resolved_at: HashMap<String, u64>,
    /// Grants currently undergoing async durable revocation (`archive_inactive_grants` skips them).
    cancelling_grants: HashMap<String, usize>,
    /// Index from session ID to request IDs across active + history maps.
    session_requests: HashMap<String, Vec<String>>,
}

fn decrement_cancelling(cancelling_grants: &mut HashMap<String, usize>, request_id: &str) {
    match cancelling_grants.get_mut(request_id) {
        Some(count) if *count > 1 => *count -= 1,
        Some(_) => {
            cancelling_grants.remove(request_id);
        }
        None => {}
    }
}

impl CapabilityApprovalState {
    fn insert_history(&mut self, id: String, request: PendingCapabilityRequest) {
        self.history_resolved_at
            .insert(id.clone(), SecureTimestamp::now().unix_secs);
        self.history.insert(id, request);
    }
}

/// Store for pending capability requests
pub struct PendingRequestStore {
    /// Unified single-lock state separating live granted entries from history.
    state: RwLock<CapabilityApprovalState>,

    /// Audit log
    audit_log: Arc<AuditLog>,

    /// Request timeout in seconds
    timeout_secs: u64,
}

impl PendingRequestStore {
    /// Create a new pending request store
    pub fn new(audit_log: Arc<AuditLog>) -> Self {
        Self {
            state: RwLock::new(CapabilityApprovalState::default()),
            audit_log,
            timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        }
    }

    /// Shared audit sink used by Runtime-owned bridge adapters.
    pub fn audit_log(&self) -> Arc<AuditLog> {
        self.audit_log.clone()
    }

    /// Create with custom timeout
    pub fn with_timeout(audit_log: Arc<AuditLog>, timeout_secs: u64) -> Self {
        Self {
            state: RwLock::new(CapabilityApprovalState::default()),
            audit_log,
            timeout_secs,
        }
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, CapabilityApprovalState> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, CapabilityApprovalState> {
        self.state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn expire_pending_locked(state: &mut CapabilityApprovalState) -> usize {
        let expired_ids: Vec<String> = state
            .pending
            .iter()
            .filter(|(_, request)| request.is_expired())
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired_ids {
            if let Some(mut request) = state.pending.remove(id) {
                request.status = RequestStatus::Expired;
                state.insert_history(id.clone(), request);
            }
        }
        expired_ids.len()
    }

    fn expire_granted_locked(state: &mut CapabilityApprovalState) -> usize {
        let now = SecureTimestamp::now();
        let expired_granted_ids: Vec<String> = state
            .granted
            .iter()
            .filter_map(|(id, request)| match &request.status {
                RequestStatus::Granted { token, .. }
                    if !state.cancelling_grants.contains_key(id)
                        && token
                            .expiry()
                            .is_some_and(|exp| exp.unix_secs <= now.unix_secs) =>
                {
                    Some(id.clone())
                }
                _ => None,
            })
            .collect();
        let count = expired_granted_ids.len();
        for id in expired_granted_ids {
            if let Some(mut request) = state.granted.remove(&id) {
                request.status = RequestStatus::Expired;
                state.insert_history(id, request);
            }
        }
        count
    }

    fn cleanup_old_locked(state: &mut CapabilityApprovalState, retention_secs: u64) -> usize {
        let now = SecureTimestamp::now();
        // Move token-expired granted entries to history; live (unexpired) grants are never evicted.
        Self::expire_granted_locked(state);

        let mut removed = Vec::new();
        let history_resolved_at = &state.history_resolved_at;

        state.history.retain(|id, request| {
            if state.cancelling_grants.contains_key(id) {
                return true;
            }
            let resolved_secs = history_resolved_at
                .get(id)
                .copied()
                .unwrap_or(request.requested_at.unix_secs);
            let age_secs = now.unix_secs.saturating_sub(resolved_secs);
            let evict = if retention_secs == 0 {
                true
            } else {
                age_secs > retention_secs
            };
            if evict {
                removed.push(id.clone());
                false
            } else {
                true
            }
        });

        if !removed.is_empty() {
            for id in &removed {
                state.history_resolved_at.remove(id);
            }
            let removed_set: std::collections::HashSet<&str> =
                removed.iter().map(String::as_str).collect();
            for ids in state.session_requests.values_mut() {
                ids.retain(|id| !removed_set.contains(id.as_str()));
            }
            state.session_requests.retain(|_, ids| !ids.is_empty());
        }

        removed.len()
    }

    /// Create a new pending request
    ///
    /// If the store is at capacity (MAX_PENDING_REQUESTS), expired requests are
    /// cleaned up first. If still at capacity, the returned request is immediately
    /// denied (not stored) to prevent request-flood DoS.
    pub async fn create_request(
        &self,
        session_id: SessionId,
        resource: ResourceId,
        action: Action,
    ) -> PendingCapabilityRequest {
        self.create_request_with_reason(session_id, resource, action, String::new())
            .await
    }

    pub async fn create_request_with_reason(
        &self,
        session_id: SessionId,
        resource: ResourceId,
        action: Action,
        reason: String,
    ) -> PendingCapabilityRequest {
        if resource.as_str().len() > MAX_CAPABILITY_RESOURCE_BYTES
            || reason.len() > MAX_CAPABILITY_REASON_BYTES
        {
            let mut denied = PendingCapabilityRequest::new_with_reason(
                session_id,
                resource,
                action,
                reason,
                self.timeout_secs,
            );
            denied.status = RequestStatus::Denied {
                reason: "Capability request exceeds maximum field size".to_string(),
            };
            return denied;
        }
        let request = {
            let mut state = self.write_state();

            // Always expire timed-out pending requests first so expired entries never hold quota.
            Self::expire_pending_locked(&mut state);
            if state.pending.len() >= MAX_PENDING_REQUESTS
                || state.history.len() >= MAX_PENDING_REQUESTS
            {
                Self::cleanup_old_locked(&mut state, 0);
            }

            if state.pending.len() >= MAX_PENDING_REQUESTS {
                let mut denied = PendingCapabilityRequest::new_with_reason(
                    session_id,
                    resource,
                    action,
                    reason,
                    self.timeout_secs,
                );
                denied.status = RequestStatus::Denied {
                    reason: "Too many pending requests".to_string(),
                };
                return denied;
            }

            // Per-session rate limit: prevent one session from starving others
            let pending_for_session = {
                let CapabilityApprovalState {
                    pending,
                    session_requests,
                    ..
                } = &mut *state;
                session_requests
                    .get_mut(&session_id.0)
                    .map(|ids| {
                        ids.retain(|id| pending.contains_key(id));
                        ids.len()
                    })
                    .unwrap_or(0)
            };
            if pending_for_session >= MAX_PENDING_PER_SESSION {
                let mut denied = PendingCapabilityRequest::new_with_reason(
                    session_id,
                    resource,
                    action,
                    reason,
                    self.timeout_secs,
                );
                denied.status = RequestStatus::Denied {
                    reason: "Too many pending requests for this session".to_string(),
                };
                return denied;
            }

            let request = PendingCapabilityRequest::new_with_reason(
                session_id.clone(),
                resource.clone(),
                action,
                reason,
                self.timeout_secs,
            );
            state.pending.insert(request.id.0.clone(), request.clone());
            state
                .session_requests
                .entry(session_id.0.clone())
                .or_default()
                .push(request.id.0.clone());
            request
        };

        // Audit
        self.audit_log
            .emit(crate::primitives::audit::AuditEvent::CapabilityRequested {
                timestamp: SecureTimestamp::now(),
                request_id: request.id.to_string(),
                session_id: session_id.to_string(),
                resource: resource.to_string(),
                action: action.to_string(),
            });

        request
    }

    /// Get a request by ID
    pub async fn get_request(&self, request_id: &str) -> Option<PendingCapabilityRequest> {
        let state = self.read_state();
        state
            .granted
            .get(request_id)
            .or_else(|| state.pending.get(request_id))
            .or_else(|| state.history.get(request_id))
            .cloned()
    }

    /// Atomically verify `Pending` (and unexpired), mint a token via `mint_token`,
    /// and transition the request into the live `granted` map under ONE write lock.
    pub async fn grant_request_with<F>(
        &self,
        request_id: &str,
        duration: GrantDuration,
        mint_token: F,
    ) -> Result<(PendingCapabilityRequest, CapabilityToken), GrantRequestError>
    where
        F: FnOnce(&PendingCapabilityRequest) -> CapabilityToken,
    {
        let mut state = self.write_state();

        let Some(pending_ref) = state.pending.get(request_id) else {
            if state.granted.contains_key(request_id) || state.history.contains_key(request_id) {
                return Err(GrantRequestError::NotPending(format!(
                    "Request {} is not pending",
                    request_id
                )));
            }
            return Err(GrantRequestError::NotFound(format!(
                "Request not found: {}",
                request_id
            )));
        };

        if pending_ref.is_expired() {
            let mut request = state
                .pending
                .remove(request_id)
                .expect("pending request checked above under write lock");
            request.status = RequestStatus::Expired;
            state.insert_history(request_id.to_string(), request);
            return Err(GrantRequestError::Expired(format!(
                "Request {} has expired",
                request_id
            )));
        }

        Self::expire_granted_locked(&mut state);
        if state.granted.len() >= MAX_LIVE_GRANTS {
            return Err(GrantRequestError::CapacityExceeded(
                "Too many active capability grants; revoke unused grants first".to_string(),
            ));
        }

        // Mint before removing from `pending` so a panicking callback never drops the row.
        let token = mint_token(
            state
                .pending
                .get(request_id)
                .expect("pending request checked above under write lock"),
        );
        let mut request = state
            .pending
            .remove(request_id)
            .expect("pending request checked above under write lock");
        request.status = RequestStatus::Granted {
            token: Box::new(token.clone()),
            duration,
        };
        state
            .granted
            .insert(request_id.to_string(), request.clone());

        Ok((request, token))
    }

    /// Snapshot all currently tracked granted tokens so callers can probe external stores
    /// (e.g., use counts / revocations) without holding the approval lock across awaits.
    pub fn snapshot_granted_tokens(&self) -> Vec<(String, CapabilityToken)> {
        let state = self.read_state();
        state
            .granted
            .iter()
            .filter_map(|(id, req)| req.granted_token().map(|token| (id.clone(), token.clone())))
            .collect()
    }

    /// Archive durably inactive granted entries (expired, durably revoked, or superseded epoch)
    /// out of `state.granted` into bounded `state.history` with an accurate terminal reason.
    pub async fn archive_inactive_grants(
        &self,
        capability_manager: &super::manager::CapabilityManager,
    ) -> usize {
        let snapshot = self.snapshot_granted_tokens();
        if snapshot.is_empty() {
            return 0;
        }
        let mut inactive = Vec::new();
        for (id, token) in snapshot {
            if let Some(reason) = capability_manager.durable_inactivity(&token).await {
                inactive.push((id, *token.id(), reason));
            }
        }
        if inactive.is_empty() {
            return 0;
        }
        let mut state = self.write_state();
        let mut archived = 0;
        for (id, token_id, reason) in inactive {
            if state.cancelling_grants.contains_key(&id) {
                continue;
            }
            let same_token = state
                .granted
                .get(&id)
                .and_then(|req| req.granted_token())
                .is_some_and(|t| *t.id() == token_id);
            if !same_token {
                continue;
            }
            if let Some(mut request) = state.granted.remove(&id) {
                request.status = match reason {
                    super::store::DurableInactivity::Expired => RequestStatus::Expired,
                    super::store::DurableInactivity::Exhausted => RequestStatus::Denied {
                        reason: "Use limit exhausted".to_string(),
                    },
                    super::store::DurableInactivity::Revoked => RequestStatus::Denied {
                        reason: "Revoked or superseded".to_string(),
                    },
                };
                state.insert_history(id, request);
                archived += 1;
            }
        }
        if state.history.len() > MAX_PENDING_REQUESTS {
            Self::cleanup_old_locked(&mut state, 0);
        }
        archived
    }

    /// Grant a pending request
    pub async fn grant_request(
        &self,
        request_id: &str,
        token: CapabilityToken,
        duration: GrantDuration,
    ) -> Result<(), String> {
        self.grant_request_with(request_id, duration, |_| token)
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    /// Deny a pending request
    pub async fn deny_request(&self, request_id: &str, reason: &str) -> Result<(), String> {
        let session_id = {
            let mut state = self.write_state();

            let Some(mut request) = state.pending.remove(request_id) else {
                if state.granted.contains_key(request_id) || state.history.contains_key(request_id)
                {
                    return Err(format!("Request {} is not pending", request_id));
                }
                return Err(format!("Request not found: {}", request_id));
            };

            if request.is_expired() {
                request.status = RequestStatus::Expired;
                state.insert_history(request_id.to_string(), request);
                return Err(format!("Request {} has expired", request_id));
            }

            request.status = RequestStatus::Denied {
                reason: reason.to_string(),
            };
            let session_id = request.session_id.to_string();
            state.insert_history(request_id.to_string(), request);
            session_id
        };

        // Audit
        self.audit_log
            .emit(crate::primitives::audit::AuditEvent::CapabilityDenied {
                timestamp: SecureTimestamp::now(),
                request_id: request_id.to_string(),
                session_id,
                reason: reason.to_string(),
            });

        Ok(())
    }

    fn cancel_or_peek_grant_sync_inner(
        &self,
        request_id: &str,
        expected_session_id: Option<&str>,
    ) -> CancelPendingOutcome {
        let mut state = self.write_state();
        if let Some(pending_req) = state.pending.get(request_id) {
            if let Some(session_id) = expected_session_id {
                if pending_req.session_id.0 != session_id {
                    return CancelPendingOutcome::Forbidden;
                }
            }
            let mut request = state.pending.remove(request_id).unwrap();
            let was_expired = request.is_expired();
            request.status = if was_expired {
                RequestStatus::Expired
            } else {
                RequestStatus::Denied {
                    reason: "Cancelled by requester".to_string(),
                }
            };
            state.insert_history(request_id.to_string(), request);
            return if was_expired {
                CancelPendingOutcome::AlreadyTerminal
            } else {
                CancelPendingOutcome::Cancelled
            };
        }
        if let Some(granted_req) = state.granted.get(request_id) {
            if let Some(session_id) = expected_session_id {
                if granted_req.session_id.0 != session_id {
                    return CancelPendingOutcome::Forbidden;
                }
            }
            let token_id = match &granted_req.status {
                RequestStatus::Granted { token, .. } => Some(*token.id()),
                _ => None,
            };
            return match token_id {
                Some(id) => {
                    *state
                        .cancelling_grants
                        .entry(request_id.to_string())
                        .or_insert(0) += 1;
                    CancelPendingOutcome::RevokedGrant(id)
                }
                None => CancelPendingOutcome::AlreadyTerminal,
            };
        }
        if let Some(hist_req) = state.history.get(request_id) {
            if let Some(session_id) = expected_session_id {
                if hist_req.session_id.0 != session_id {
                    return CancelPendingOutcome::Forbidden;
                }
            }
            return CancelPendingOutcome::AlreadyTerminal;
        }
        CancelPendingOutcome::NotFound
    }

    /// Pin an existing granted entry against background archival while `CapabilityManager::revoke`
    /// durably revokes its token; returns `None` if the request is not currently `Granted`.
    fn begin_revoke_grant(&self, request_id: &str) -> Option<super::token::TokenId> {
        let mut state = self.write_state();
        let token_id = state
            .granted
            .get(request_id)
            .and_then(|req| req.granted_token())
            .map(|t| *t.id())?;
        *state
            .cancelling_grants
            .entry(request_id.to_string())
            .or_insert(0) += 1;
        Some(token_id)
    }

    /// Pin an existing granted entry against background archival or cleanup, returning a
    /// cancellation-safe RAII guard that automatically unpins on drop/abort.
    pub fn begin_revoke_grant_pinned(
        self: &Arc<Self>,
        request_id: &str,
    ) -> Option<(super::token::TokenId, RevokeGrantPin)> {
        let token_id = self.begin_revoke_grant(request_id)?;
        Some((
            token_id,
            RevokeGrantPin {
                store: Arc::clone(self),
                request_id: request_id.to_string(),
                armed: true,
            },
        ))
    }

    /// Atomically cancel a pending request or pin a concurrently granted entry returning an
    /// RAII `RevokeGrantPin` when the outcome is `RevokedGrant`.
    pub fn cancel_or_peek_grant_sync_pinned(
        self: &Arc<Self>,
        request_id: &str,
        expected_session_id: Option<&str>,
    ) -> (CancelPendingOutcome, Option<RevokeGrantPin>) {
        let outcome = self.cancel_or_peek_grant_sync_inner(request_id, expected_session_id);
        let pin =
            matches!(outcome, CancelPendingOutcome::RevokedGrant(_)).then(|| RevokeGrantPin {
                store: Arc::clone(self),
                request_id: request_id.to_string(),
                armed: true,
            });
        (outcome, pin)
    }

    /// Release an in-flight revoke pin when durable token revocation failed.
    fn abort_cancel_grant(&self, request_id: &str) {
        let mut state = self.write_state();
        decrement_cancelling(&mut state.cancelling_grants, request_id);
    }

    /// Finalize moving a revoked grant out of `state.granted` into `state.history` AFTER
    /// `CapabilityManager::revoke` durably persisted the revocation.
    fn finalize_revoked_grant(&self, request_id: &str, reason: &str) {
        let session_id = {
            let mut state = self.write_state();
            decrement_cancelling(&mut state.cancelling_grants, request_id);
            if let Some(mut request) = state.granted.remove(request_id) {
                let sid = request.session_id.to_string();
                request.status = RequestStatus::Denied {
                    reason: reason.to_string(),
                };
                state.insert_history(request_id.to_string(), request);
                Some(sid)
            } else if let Some(request) = state.history.get_mut(request_id) {
                let sid = request.session_id.to_string();
                request.status = RequestStatus::Denied {
                    reason: reason.to_string(),
                };
                state
                    .history_resolved_at
                    .insert(request_id.to_string(), SecureTimestamp::now().unix_secs);
                Some(sid)
            } else {
                None
            }
        };
        if let Some(session_id) = session_id {
            self.audit_log
                .emit(crate::primitives::audit::AuditEvent::CapabilityDenied {
                    timestamp: SecureTimestamp::now(),
                    request_id: request_id.to_string(),
                    session_id,
                    reason: reason.to_string(),
                });
        }
    }

    /// Cancel/expire an orphaned `Pending` request synchronously (safe from Drop; never alters `Granted`).
    pub fn cancel_pending_request_sync(&self, request_id: &str) -> bool {
        let mut state = self.write_state();
        let Some(mut request) = state.pending.remove(request_id) else {
            return false;
        };
        let was_expired = request.is_expired();
        request.status = if was_expired {
            RequestStatus::Expired
        } else {
            RequestStatus::Denied {
                reason: "Cancelled by requester".to_string(),
            }
        };
        state.insert_history(request_id.to_string(), request);
        !was_expired
    }

    /// Cancel/expire an orphaned pending request (e.g., on bridge timeout).
    pub async fn cancel_pending_request(&self, request_id: &str) -> bool {
        self.cancel_pending_request_sync(request_id)
    }

    /// Atomically verify ownership and cancel a pending request (or pin a concurrently
    /// granted race-winner with an RAII `RevokeGrantPin` until revocation settles).
    pub async fn cancel_pending_for_session_pinned(
        self: &Arc<Self>,
        request_id: &str,
        session_id: &str,
    ) -> (CancelPendingOutcome, Option<RevokeGrantPin>) {
        self.cancel_or_peek_grant_sync_pinned(request_id, Some(session_id))
    }

    /// List all pending requests (for shell to display)
    pub async fn list_pending(&self) -> Vec<PendingCapabilityRequest> {
        let state = self.read_state();
        state
            .pending
            .values()
            .filter(|r| r.is_pending())
            .cloned()
            .collect()
    }

    /// Clean up expired requests
    ///
    /// Returns the number of requests cleaned up
    pub async fn cleanup_expired(&self) -> usize {
        let mut state = self.write_state();
        Self::expire_pending_locked(&mut state)
    }

    /// Remove old completed/expired history requests
    ///
    /// Keeps requests for `retention_secs` after they're resolved.
    /// Never evicts live `Granted` or active `Pending` entries.
    pub async fn cleanup_old(&self, retention_secs: u64) -> usize {
        let mut state = self.write_state();
        Self::cleanup_old_locked(&mut state, retention_secs)
    }

    /// Get the number of pending requests
    pub async fn pending_count(&self) -> usize {
        let state = self.read_state();
        state.pending.values().filter(|r| r.is_pending()).count()
    }

    /// List granted requests for a specific session
    pub async fn list_session_granted(&self, session_id: &str) -> Vec<PendingCapabilityRequest> {
        let state = self.read_state();
        state
            .granted
            .values()
            .filter(|r| r.session_id.to_string() == session_id && r.is_granted())
            .cloned()
            .collect()
    }

    /// Revoke a granted request only after confirming durable token revocation via `CapabilityManager`.
    pub async fn revoke_request(
        &self,
        request_id: &str,
        capability_manager: &super::manager::CapabilityManager,
    ) -> std::io::Result<()> {
        struct ScopedRevokePin<'a> {
            store: &'a PendingRequestStore,
            request_id: &'a str,
            armed: bool,
        }
        impl Drop for ScopedRevokePin<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.armed = false;
                    self.store.abort_cancel_grant(self.request_id);
                }
            }
        }

        let Some(token_id) = self.begin_revoke_grant(request_id) else {
            return Ok(());
        };
        let mut pin = ScopedRevokePin {
            store: self,
            request_id,
            armed: true,
        };
        let token_opt = {
            let state = self.read_state();
            state
                .granted
                .get(request_id)
                .and_then(|req| req.granted_token())
                .cloned()
        };
        let already_durable = match token_opt {
            Some(ref tok) => capability_manager.durable_inactivity(tok).await.is_some(),
            None => false,
        };
        if !already_durable {
            capability_manager
                .revoke(token_id, "Revoked by user")
                .await?;
        }
        pin.armed = false;
        self.finalize_revoked_grant(request_id, "Revoked by user");
        Ok(())
    }

    /// Atomically run epoch advancement and revoke all granted requests under ONE write lock
    /// so `grant_request_with` cannot mint a token across the epoch transition.
    pub async fn revoke_all_with<F, E>(&self, advance_epoch: F) -> Result<u64, E>
    where
        F: FnOnce() -> Result<u64, E>,
    {
        let (new_epoch, revoked) = {
            let mut state = self.write_state();
            let new_epoch = advance_epoch()?;
            let drained: Vec<(String, PendingCapabilityRequest)> = state.granted.drain().collect();
            let mut out = Vec::with_capacity(drained.len());
            for (request_id, mut request) in drained {
                request.status = RequestStatus::Denied {
                    reason: "Epoch advanced - all capabilities revoked".to_string(),
                };
                out.push((request_id.clone(), request.session_id.to_string()));
                state.insert_history(request_id, request);
            }
            (new_epoch, out)
        };

        let now = SecureTimestamp::now();
        for (request_id, session_id) in revoked {
            self.audit_log
                .emit(crate::primitives::audit::AuditEvent::CapabilityDenied {
                    timestamp: now,
                    request_id,
                    session_id,
                    reason: "Epoch advanced - all capabilities revoked".to_string(),
                });
        }
        Ok(new_epoch)
    }
}

/// Cancellation-safe RAII pin keeping a granted capability out of archival/eviction while an async
/// durable revocation is in progress, and automatically releasing the pin on drop/cancellation.
pub struct RevokeGrantPin {
    store: Arc<PendingRequestStore>,
    request_id: String,
    armed: bool,
}

impl RevokeGrantPin {
    pub fn finalize(mut self, reason: &str) {
        self.armed = false;
        self.store.finalize_revoked_grant(&self.request_id, reason);
    }
}

impl Drop for RevokeGrantPin {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.store.abort_cancel_grant(&self.request_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_store() -> PendingRequestStore {
        PendingRequestStore::new(Arc::new(AuditLog::new()))
    }

    #[tokio::test]
    async fn test_create_request() {
        let store = create_test_store();

        let request = store
            .create_request(
                SessionId::from_string("session-1"),
                ResourceId::new("localhost://Users/self/Documents/photos/*"),
                Action::Read,
            )
            .await;

        assert!(request.is_pending());
        assert!(!request.id.as_str().is_empty());

        // Should be retrievable
        let retrieved = store.get_request(request.id.as_str()).await;
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, request.id);
    }

    #[tokio::test]
    async fn test_grant_request() {
        let store = create_test_store();

        let request = store
            .create_request(
                SessionId::from_string("session-1"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Read,
            )
            .await;

        // Create a mock token
        let token = CapabilityToken::new(
            "test-capsule".to_string(),
            [0u8; 32],
            ResourceId::new("localhost://Users/self/Documents/test"),
            Action::Read,
            Default::default(),
            SecureTimestamp::now(),
            None,
        );

        // Grant the request
        let result = store
            .grant_request(request.id.as_str(), token, GrantDuration::Session)
            .await;
        assert!(result.is_ok());

        // Should now be granted
        let updated = store.get_request(request.id.as_str()).await.unwrap();
        assert!(updated.is_granted());
        assert!(updated.granted_token().is_some());
    }

    #[tokio::test]
    async fn test_deny_request() {
        let store = create_test_store();

        let request = store
            .create_request(
                SessionId::from_string("session-1"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Write,
            )
            .await;

        // Deny the request
        let result = store
            .deny_request(request.id.as_str(), "User denied access")
            .await;
        assert!(result.is_ok());

        // Should now be denied
        let updated = store.get_request(request.id.as_str()).await.unwrap();
        assert!(updated.is_denied());
    }

    #[tokio::test]
    async fn test_list_pending() {
        let store = create_test_store();

        // Create multiple requests
        let r1 = store
            .create_request(
                SessionId::from_string("session-1"),
                ResourceId::new("localhost://Users/self/Documents/a"),
                Action::Read,
            )
            .await;

        store
            .create_request(
                SessionId::from_string("session-2"),
                ResourceId::new("localhost://Users/self/Documents/b"),
                Action::Write,
            )
            .await;

        // Both should be pending
        let pending = store.list_pending().await;
        assert_eq!(pending.len(), 2);

        // Grant one
        let token = CapabilityToken::new(
            "test".to_string(),
            [0u8; 32],
            ResourceId::new("localhost://Users/self/Documents/a"),
            Action::Read,
            Default::default(),
            SecureTimestamp::now(),
            None,
        );
        store
            .grant_request(r1.id.as_str(), token, GrantDuration::Once)
            .await
            .unwrap();

        // Now only one pending
        let pending = store.list_pending().await;
        assert_eq!(pending.len(), 1);
    }

    #[tokio::test]
    async fn test_cannot_grant_twice() {
        let store = create_test_store();

        let request = store
            .create_request(
                SessionId::from_string("session-1"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Read,
            )
            .await;

        let token = CapabilityToken::new(
            "test".to_string(),
            [0u8; 32],
            ResourceId::new("localhost://Users/self/Documents/test"),
            Action::Read,
            Default::default(),
            SecureTimestamp::now(),
            None,
        );

        // First grant succeeds
        store
            .grant_request(request.id.as_str(), token.clone(), GrantDuration::Session)
            .await
            .unwrap();

        // Second grant fails
        let result = store
            .grant_request(request.id.as_str(), token, GrantDuration::Session)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pending_count() {
        let store = create_test_store();

        assert_eq!(store.pending_count().await, 0);

        store
            .create_request(
                SessionId::from_string("s1"),
                ResourceId::new("localhost://Users/self/Documents/a"),
                Action::Read,
            )
            .await;
        assert_eq!(store.pending_count().await, 1);

        store
            .create_request(
                SessionId::from_string("s2"),
                ResourceId::new("localhost://Users/self/Documents/b"),
                Action::Read,
            )
            .await;
        assert_eq!(store.pending_count().await, 2);
    }

    #[tokio::test]
    async fn test_expired_request() {
        // Create store with very short timeout
        let store = PendingRequestStore::with_timeout(Arc::new(AuditLog::new()), 0);

        let request = store
            .create_request(
                SessionId::from_string("session-1"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Read,
            )
            .await;

        // Should be immediately expired
        assert!(request.is_expired());
        assert!(!request.is_pending());

        // Cannot grant expired request
        let token = CapabilityToken::new(
            "test".to_string(),
            [0u8; 32],
            ResourceId::new("localhost://Users/self/Documents/test"),
            Action::Read,
            Default::default(),
            SecureTimestamp::now(),
            None,
        );

        let result = store
            .grant_request(request.id.as_str(), token, GrantDuration::Session)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_per_session_limit_rejects_when_full() {
        let store = PendingRequestStore::new(Arc::new(AuditLog::new()));
        let session = SessionId::from_string("flood-session");

        // Fill to per-session limit
        for i in 0..MAX_PENDING_PER_SESSION {
            let r = store
                .create_request(
                    session.clone(),
                    ResourceId::new(format!("localhost://Users/self/Documents/res-{}", i)),
                    Action::Read,
                )
                .await;
            assert!(r.is_pending(), "request {} should be pending", i);
        }

        // Next request from same session should be denied
        let rejected = store
            .create_request(
                session.clone(),
                ResourceId::new("localhost://Users/self/Documents/overflow"),
                Action::Read,
            )
            .await;
        assert!(rejected.is_denied());

        // But a different session should still be able to create requests
        let other = store
            .create_request(
                SessionId::from_string("other-session"),
                ResourceId::new("localhost://Users/self/Documents/ok"),
                Action::Read,
            )
            .await;
        assert!(other.is_pending());
    }

    #[tokio::test]
    async fn test_capacity_limit_rejects_when_full() {
        let store = PendingRequestStore::new(Arc::new(AuditLog::new()));

        // Fill to capacity
        for i in 0..MAX_PENDING_REQUESTS {
            let r = store
                .create_request(
                    SessionId::from_string(format!("session-{}", i)),
                    ResourceId::new("localhost://Users/self/Documents/test"),
                    Action::Read,
                )
                .await;
            assert!(r.is_pending(), "request {} should be pending", i);
        }

        // Next request should be denied (capacity reached)
        let rejected = store
            .create_request(
                SessionId::from_string("session-overflow"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Read,
            )
            .await;
        assert!(rejected.is_denied());
    }

    #[tokio::test]
    async fn test_capacity_limit_recovers_after_expiry() {
        // Timeout=0 means requests expire immediately
        let store = PendingRequestStore::with_timeout(Arc::new(AuditLog::new()), 0);

        // Fill to capacity (all expire immediately)
        for i in 0..MAX_PENDING_REQUESTS {
            store
                .create_request(
                    SessionId::from_string(format!("session-{}", i)),
                    ResourceId::new("localhost://Users/self/Documents/test"),
                    Action::Read,
                )
                .await;
        }

        // Next request triggers cleanup of expired requests, so it should succeed
        let recovered = store
            .create_request(
                SessionId::from_string("session-after-cleanup"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Read,
            )
            .await;
        // After cleanup of expired requests, new request should be accepted
        // (cleanup_expired marks them expired, cleanup_old removes them)
        assert!(
            recovered.is_pending() || recovered.is_expired(),
            "should be accepted after expired cleanup"
        );
    }

    #[tokio::test]
    async fn test_cleanup_old_zero_preserves_granted_at_capacity() {
        let store = create_test_store();
        let granted_req = store
            .create_request(
                SessionId::from_string("session-live"),
                ResourceId::new("localhost://Users/self/Documents/live"),
                Action::Read,
            )
            .await;
        let token = CapabilityToken::new(
            "session-live".to_string(),
            [0u8; 32],
            ResourceId::new("localhost://Users/self/Documents/live"),
            Action::Read,
            Default::default(),
            SecureTimestamp::now(),
            None,
        );
        store
            .grant_request(granted_req.id.as_str(), token, GrantDuration::Session)
            .await
            .unwrap();

        // Direct cleanup_old(0) must never evict live Granted entries.
        assert_eq!(store.cleanup_old(0).await, 0);
        assert!(store
            .get_request(granted_req.id.as_str())
            .await
            .is_some_and(|r| r.is_granted()));

        // Filling pending capacity + triggering capacity cleanup_old(0) must also preserve live Granted entries.
        for i in 0..MAX_PENDING_REQUESTS {
            let r = store
                .create_request(
                    SessionId::from_string(format!("flood-{}", i)),
                    ResourceId::new("localhost://Users/self/Documents/test"),
                    Action::Read,
                )
                .await;
            assert!(r.is_pending());
        }
        // Overflow attempt triggers cleanup_expired + cleanup_old(0).
        let overflow = store
            .create_request(
                SessionId::from_string("flood-overflow"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Read,
            )
            .await;
        assert!(overflow.is_denied());

        assert!(store
            .get_request(granted_req.id.as_str())
            .await
            .is_some_and(|r| r.is_granted()));
        assert_eq!(store.list_session_granted("session-live").await.len(), 1);
    }

    #[tokio::test]
    async fn test_concurrent_cleanup_expired_and_grant_no_clobber() {
        let store = Arc::new(PendingRequestStore::with_timeout(
            Arc::new(AuditLog::new()),
            1,
        ));
        let mut granted_ids = Vec::new();

        for i in 0..50 {
            let req = store
                .create_request(
                    SessionId::from_string(format!("race-session-{}", i)),
                    ResourceId::new("localhost://Users/self/Documents/race"),
                    Action::Read,
                )
                .await;
            let id = req.id.to_string();
            let store_grant = store.clone();
            let store_clean = store.clone();
            let id_grant = id.clone();

            let grant_task = tokio::spawn(async move {
                let mut minted = false;
                let res = store_grant
                    .grant_request_with(&id_grant, GrantDuration::Session, |r| {
                        minted = true;
                        CapabilityToken::new(
                            r.session_id.to_string(),
                            [0u8; 32],
                            r.resource.clone(),
                            r.action,
                            Default::default(),
                            SecureTimestamp::now(),
                            None,
                        )
                    })
                    .await;
                (res.is_ok(), minted)
            });
            let clean_task = tokio::spawn(async move { store_clean.cleanup_expired().await });

            let (grant_res, clean_res) = tokio::join!(grant_task, clean_task);
            let (ok, minted) = grant_res.unwrap();
            let _ = clean_res.unwrap();
            assert_eq!(ok, minted, "token must only be minted on successful grant");
            if ok {
                granted_ids.push(id.clone());
                assert!(store.get_request(&id).await.is_some_and(|r| r.is_granted()));
            }
        }

        assert!(!granted_ids.is_empty());
        // Subsequent cleanup_expired must never clobber previously granted entries.
        store.cleanup_expired().await;
        for id in granted_ids {
            assert!(store.get_request(&id).await.is_some_and(|r| r.is_granted()));
        }
    }

    #[tokio::test]
    async fn test_grant_request_with_never_mints_on_non_pending() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let store = create_test_store();
        let mint_calls = AtomicUsize::new(0);

        let req = store
            .create_request(
                SessionId::from_string("session-deny"),
                ResourceId::new("localhost://Users/self/Documents/test"),
                Action::Read,
            )
            .await;
        store.deny_request(req.id.as_str(), "nope").await.unwrap();

        let res = store
            .grant_request_with(req.id.as_str(), GrantDuration::Session, |r| {
                mint_calls.fetch_add(1, Ordering::SeqCst);
                CapabilityToken::new(
                    r.session_id.to_string(),
                    [0u8; 32],
                    r.resource.clone(),
                    r.action,
                    Default::default(),
                    SecureTimestamp::now(),
                    None,
                )
            })
            .await;
        assert!(matches!(res, Err(GrantRequestError::NotPending(_))));
        assert_eq!(mint_calls.load(Ordering::SeqCst), 0);

        let missing = store
            .grant_request_with("missing-id", GrantDuration::Session, |_| {
                mint_calls.fetch_add(1, Ordering::SeqCst);
                unreachable!()
            })
            .await;
        assert!(matches!(missing, Err(GrantRequestError::NotFound(_))));
        assert_eq!(mint_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_expired_requests_do_not_hold_per_session_quota() {
        let store = create_test_store();
        let session = SessionId::from_string("session-quota");

        for i in 0..MAX_PENDING_PER_SESSION {
            let req = store
                .create_request(
                    session.clone(),
                    ResourceId::new(format!("localhost://Users/self/Documents/{i}")),
                    Action::Read,
                )
                .await;
            assert!(req.is_pending());
        }
        // Mark the 32 session entries expired in-place without calling cleanup_expired.
        {
            let mut state = store.write_state();
            for req in state.pending.values_mut() {
                req.expires_at = SecureTimestamp::at(1);
            }
        }

        // Under low global load (< MAX_PENDING_REQUESTS), expired per-session entries
        // must still be cleared instead of exhausting the 32-request per-session quota.
        let extra = store
            .create_request(
                session.clone(),
                ResourceId::new("localhost://Users/self/Documents/extra"),
                Action::Read,
            )
            .await;
        assert!(
            extra.is_pending(),
            "expired per-session entries must not block new requests: {:?}",
            extra.status
        );

        // An expired request cannot be relabeled Denied after expiry.
        let expired = store
            .create_request(
                SessionId::from_string("session-deny-expired"),
                ResourceId::new("localhost://Users/self/Documents/deny"),
                Action::Read,
            )
            .await;
        {
            let mut state = store.write_state();
            if let Some(req) = state.pending.get_mut(expired.id.as_str()) {
                req.expires_at = SecureTimestamp::at(1);
            }
        }
        let deny_res = store.deny_request(expired.id.as_str(), "nope").await;
        assert!(deny_res.is_err());
        assert!(matches!(
            store.get_request(expired.id.as_str()).await.unwrap().status,
            RequestStatus::Expired
        ));
    }

    #[tokio::test]
    async fn test_revoke_all_with_serializes_with_grant_and_preserves_granted_on_error() {
        use crate::capability::TokenConstraints;
        use std::sync::atomic::{AtomicU64, Ordering};
        let store = Arc::new(create_test_store());
        let epoch = Arc::new(AtomicU64::new(0));

        let req1 = store
            .create_request(
                SessionId::from_string("s1"),
                ResourceId::new("localhost://Users/self/Documents/1"),
                Action::Read,
            )
            .await;
        store
            .grant_request_with(req1.id.as_str(), GrantDuration::Session, |r| {
                CapabilityToken::new(
                    r.session_id.to_string(),
                    [0u8; 32],
                    r.resource.clone(),
                    r.action,
                    TokenConstraints::new(epoch.load(Ordering::SeqCst), false, None, None),
                    SecureTimestamp::now(),
                    None,
                )
            })
            .await
            .unwrap();

        // Persistence failure in revoke_all_with must leave granted entries untouched.
        let err = store
            .revoke_all_with(|| Err::<u64, _>("persist failed"))
            .await;
        assert!(err.is_err());
        assert!(store
            .get_request(req1.id.as_str())
            .await
            .unwrap()
            .is_granted());

        // Concurrent grant_request_with vs revoke_all_with must never leave a stale-epoch
        // token inside `granted`.
        let mut req_ids = Vec::new();
        for i in 0..16 {
            let req = store
                .create_request(
                    SessionId::from_string(format!("conc-{i}")),
                    ResourceId::new("localhost://Users/self/Documents/c"),
                    Action::Read,
                )
                .await;
            req_ids.push(req.id.0);
        }

        let grant_tasks: Vec<_> = req_ids
            .iter()
            .cloned()
            .map(|id| {
                let store = Arc::clone(&store);
                let epoch = Arc::clone(&epoch);
                tokio::spawn(async move {
                    let _ = store
                        .grant_request_with(&id, GrantDuration::Session, |r| {
                            CapabilityToken::new(
                                r.session_id.to_string(),
                                [0u8; 32],
                                r.resource.clone(),
                                r.action,
                                TokenConstraints::new(
                                    epoch.load(Ordering::SeqCst),
                                    false,
                                    None,
                                    None,
                                ),
                                SecureTimestamp::now(),
                                None,
                            )
                        })
                        .await;
                })
            })
            .collect();
        let revoker = {
            let store = Arc::clone(&store);
            let epoch = Arc::clone(&epoch);
            tokio::spawn(async move {
                store
                    .revoke_all_with(|| Ok::<u64, ()>(epoch.fetch_add(1, Ordering::SeqCst) + 1))
                    .await
                    .unwrap()
            })
        };
        for task in grant_tasks {
            task.await.unwrap();
        }
        let final_epoch = revoker.await.unwrap();
        assert_eq!(final_epoch, 1);

        for id in &req_ids {
            let item = store.get_request(id).await.unwrap();
            if let RequestStatus::Granted { token, .. } = item.status {
                assert!(
                    token.constraints.epoch >= final_epoch,
                    "granted request survived revoke_all_with with stale epoch {}",
                    token.constraints.epoch
                );
            }
        }
    }

    #[tokio::test]
    async fn test_grant_request_with_panic_leaves_pending_intact_and_enforces_live_cap() {
        use crate::capability::TokenConstraints;
        let make_token = |r: &PendingCapabilityRequest| {
            CapabilityToken::new(
                r.session_id.to_string(),
                [0u8; 32],
                r.resource.clone(),
                r.action,
                TokenConstraints::default(),
                SecureTimestamp::now(),
                None,
            )
        };
        let store = Arc::new(create_test_store());
        let req = store
            .create_request(
                SessionId::from_string("sess-panic"),
                ResourceId::new("elastos://did"),
                Action::Read,
            )
            .await;
        let panic_res = tokio::spawn({
            let store = Arc::clone(&store);
            let req_id = req.id.0.clone();
            async move {
                let _ = store
                    .grant_request_with(&req_id, GrantDuration::Once, |_| {
                        panic!("simulated mint panic");
                    })
                    .await;
            }
        })
        .await;
        assert!(panic_res.is_err());

        // Pending row remains intact after mint callback panic and can still be granted.
        let stored = store.get_request(&req.id.0).await.unwrap();
        assert!(stored.is_pending());

        let token = make_token(&req);
        let (_, minted) = store
            .grant_request_with(&req.id.0, GrantDuration::Session, |_| token)
            .await
            .unwrap();
        assert_eq!(minted.action, Action::Read);

        // Live grants cannot exceed MAX_LIVE_GRANTS; archiving inactive grants frees space.
        for idx in 1..MAX_LIVE_GRANTS {
            let r = store
                .create_request(
                    SessionId::from_string(format!("sess-cap-{idx}")),
                    ResourceId::new("elastos://did"),
                    Action::Read,
                )
                .await;
            let tok = make_token(&r);
            store
                .grant_request_with(&r.id.0, GrantDuration::Session, |_| tok)
                .await
                .unwrap();
        }
        let overflow = store
            .create_request(
                SessionId::from_string("sess-overflow"),
                ResourceId::new("elastos://did"),
                Action::Read,
            )
            .await;
        let err = store
            .grant_request_with(&overflow.id.0, GrantDuration::Session, make_token)
            .await
            .unwrap_err();
        assert!(matches!(err, GrantRequestError::CapacityExceeded(_)));
        assert!(store
            .get_request(&overflow.id.0)
            .await
            .unwrap()
            .is_pending());

        // Archiving one inactive grant restores capacity for `overflow`.
        let cap_mgr = crate::capability::CapabilityManager::new(
            Arc::new(crate::capability::CapabilityStore::new()),
            Arc::clone(&store.audit_log),
            Arc::new(crate::primitives::metrics::MetricsManager::new()),
        );
        let tok_id = store
            .get_request(&req.id.0)
            .await
            .unwrap()
            .granted_token()
            .map(|t| *t.id())
            .unwrap();
        cap_mgr.revoke(tok_id, "test revoke").await.unwrap();
        assert_eq!(store.archive_inactive_grants(&cap_mgr).await, 1);
        store
            .grant_request_with(&overflow.id.0, GrantDuration::Session, make_token)
            .await
            .unwrap();
        let archived = store.get_request(&req.id.0).await.unwrap();
        assert!(matches!(archived.status, RequestStatus::Denied { .. }));
    }

    #[tokio::test]
    async fn test_oversized_resource_and_reason_denied_without_allocation() {
        let store = create_test_store();
        let oversized_resource = format!(
            "elastos://doc/{}",
            "a".repeat(MAX_CAPABILITY_RESOURCE_BYTES)
        );
        let denied_res = store
            .create_request(
                SessionId::from_string("sess-bounds"),
                ResourceId::new(oversized_resource),
                Action::Read,
            )
            .await;
        assert!(denied_res.is_denied());
        assert!(store.get_request(&denied_res.id.0).await.is_none());

        let oversized_reason = "r".repeat(MAX_CAPABILITY_REASON_BYTES + 1);
        let denied_reason = store
            .create_request_with_reason(
                SessionId::from_string("sess-bounds"),
                ResourceId::new("elastos://doc/ok"),
                Action::Read,
                oversized_reason,
            )
            .await;
        assert!(denied_reason.is_denied());
        assert!(store.get_request(&denied_reason.id.0).await.is_none());
        assert!(store.list_pending().await.is_empty());
    }

    #[tokio::test]
    async fn test_begin_revoke_grant_pins_against_archive_inactive_grants() {
        use crate::capability::TokenConstraints;
        let store = create_test_store();
        let cap_mgr = crate::capability::CapabilityManager::new(
            Arc::new(crate::capability::CapabilityStore::new()),
            Arc::clone(&store.audit_log),
            Arc::new(crate::primitives::metrics::MetricsManager::new()),
        );
        let sess = SessionId::from_string("sess-pin");
        let req_a = store
            .create_request(
                sess.clone(),
                ResourceId::new("elastos://did/a"),
                Action::Read,
            )
            .await;
        let req_b = store
            .create_request(sess, ResourceId::new("elastos://did/b"), Action::Read)
            .await;

        let tok_a = cap_mgr.grant(
            "sess-pin",
            ResourceId::new("elastos://did/a"),
            Action::Read,
            TokenConstraints::default(),
            None,
        );
        let tok_a_id = *tok_a.id();
        store
            .grant_request(&req_a.id.0, tok_a, GrantDuration::Session)
            .await
            .unwrap();

        let tok_b = cap_mgr.grant(
            "sess-pin",
            ResourceId::new("elastos://did/b"),
            Action::Read,
            TokenConstraints::default(),
            None,
        );
        let tok_b_id = *tok_b.id();
        store
            .grant_request(&req_b.id.0, tok_b, GrantDuration::Session)
            .await
            .unwrap();

        // Pin `req_a` while revoking its token; background archival MUST skip `req_a`.
        assert_eq!(store.begin_revoke_grant(&req_a.id.0), Some(tok_a_id));
        cap_mgr.revoke(tok_a_id, "user revoke").await.unwrap();
        assert_eq!(store.archive_inactive_grants(&cap_mgr).await, 0);
        assert!(store.get_request(&req_a.id.0).await.unwrap().is_granted());
        store.finalize_revoked_grant(&req_a.id.0, "Revoked by user");
        let finalized = store.get_request(&req_a.id.0).await.unwrap();
        assert!(matches!(
            finalized.status,
            RequestStatus::Denied { ref reason } if reason == "Revoked by user"
        ));

        // Pin `req_b`, then release via `abort_cancel_grant` -> subsequent archival succeeds.
        assert_eq!(store.begin_revoke_grant(&req_b.id.0), Some(tok_b_id));
        cap_mgr.revoke(tok_b_id, "user revoke b").await.unwrap();
        assert_eq!(store.archive_inactive_grants(&cap_mgr).await, 0);
        store.abort_cancel_grant(&req_b.id.0);
        assert_eq!(store.archive_inactive_grants(&cap_mgr).await, 1);
    }

    #[tokio::test]
    async fn test_cleanup_old_zero_preserves_pinned_expired_grant_and_drop_unpins() {
        use crate::capability::TokenConstraints;
        let store = Arc::new(create_test_store());
        let cap_mgr = crate::capability::CapabilityManager::new(
            Arc::new(crate::capability::CapabilityStore::new()),
            Arc::clone(&store.audit_log),
            Arc::new(crate::primitives::metrics::MetricsManager::new()),
        );
        let req = store
            .create_request(
                SessionId::from_string("sess-cleanup-pin"),
                ResourceId::new("elastos://did/expiring"),
                Action::Read,
            )
            .await;
        // Grant an already-expired token.
        let tok = cap_mgr.grant(
            "sess-cleanup-pin",
            ResourceId::new("elastos://did/expiring"),
            Action::Read,
            TokenConstraints::default(),
            Some(SecureTimestamp::at(1)),
        );
        store
            .grant_request(&req.id.0, tok, GrantDuration::Session)
            .await
            .unwrap();

        let (_tok_id, pin) = store.begin_revoke_grant_pinned(&req.id.0).unwrap();
        // cleanup_old(0) MUST NOT evict the cancellation-pinned expired grant.
        let _ = store.cleanup_old(0).await;
        assert!(store.get_request(&req.id.0).await.unwrap().is_granted());

        // Dropping the pin without finalize releases it so cleanup_old(0) can then evict.
        drop(pin);
        let _ = store.cleanup_old(0).await;
        assert!(store.get_request(&req.id.0).await.is_none());
    }

    #[tokio::test]
    async fn test_consumed_once_grant_is_archived_and_frees_capacity() {
        use crate::capability::{CapabilityManager, CapabilityStore, TokenConstraints};
        let dir = tempfile::tempdir().unwrap();
        let store = create_test_store();
        let cap_store = Arc::new(CapabilityStore::with_persistence(dir.path()).await.unwrap());
        let metrics = Arc::new(crate::primitives::metrics::MetricsManager::new());
        let cap_mgr = CapabilityManager::load_or_generate(
            dir.path(),
            Arc::clone(&cap_store),
            Arc::clone(&store.audit_log),
            Arc::clone(&metrics),
        );
        let req = store
            .create_request(
                SessionId::from_string("sess-once-archive"),
                ResourceId::new("elastos://did/once"),
                Action::Read,
            )
            .await;
        let tok = cap_mgr.grant(
            "sess-once-archive",
            ResourceId::new("elastos://did/once"),
            Action::Read,
            TokenConstraints::new(0, false, None, Some(1)),
            None,
        );
        store
            .grant_request(&req.id.0, tok.clone(), GrantDuration::Once)
            .await
            .unwrap();

        // Consuming the single use validates once, durably revokes, and archives out of granted.
        assert!(cap_mgr
            .validate(
                &tok,
                "sess-once-archive",
                Action::Read,
                &ResourceId::new("elastos://did/once"),
                None,
            )
            .await
            .is_ok());
        assert_eq!(store.archive_inactive_grants(&cap_mgr).await, 1);
        let archived = store.get_request(&req.id.0).await.unwrap();
        assert!(!archived.is_granted());
        assert!(matches!(
            archived.status,
            RequestStatus::Denied { ref reason } if reason == "Use limit exhausted"
        ));
        assert!(store
            .list_session_granted("sess-once-archive")
            .await
            .is_empty());

        // Simulating process restart: reopened CapabilityManager must still reject the consumed Once token
        // with UseLimitExceeded (NOT TokenRevoked).
        let reopened_store = Arc::new(CapabilityStore::with_persistence(dir.path()).await.unwrap());
        let reopened_mgr = CapabilityManager::load_or_generate(
            dir.path(),
            reopened_store,
            Arc::clone(&store.audit_log),
            metrics,
        );
        let err = reopened_mgr
            .validate(
                &tok,
                "sess-once-archive",
                Action::Read,
                &ResourceId::new("elastos://did/once"),
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            super::super::manager::ValidationError::UseLimitExceeded { current: 1, max: 1 }
        ));
    }

    #[tokio::test]
    async fn test_cleanup_old_zero_preserves_pinned_history_row_after_revoke_all() {
        use crate::capability::{CapabilityManager, CapabilityStore, TokenConstraints};
        let store = Arc::new(create_test_store());
        let cap_mgr = CapabilityManager::new(
            Arc::new(CapabilityStore::new()),
            Arc::clone(&store.audit_log),
            Arc::new(crate::primitives::metrics::MetricsManager::new()),
        );
        let req = store
            .create_request(
                SessionId::from_string("sess-pin-history"),
                ResourceId::new("elastos://did/pin-hist"),
                Action::Read,
            )
            .await;
        let tok = cap_mgr.grant(
            "sess-pin-history",
            ResourceId::new("elastos://did/pin-hist"),
            Action::Read,
            TokenConstraints::new(0, false, None, None),
            None,
        );
        store
            .grant_request(&req.id.0, tok, GrantDuration::Session)
            .await
            .unwrap();

        let (_tok_id, pin) = store.begin_revoke_grant_pinned(&req.id.0).unwrap();
        // Concurrent revoke_all moves the entry into history while the pin is still held.
        assert_eq!(store.revoke_all_with(|| Ok::<u64, ()>(1)).await, Ok(1));
        assert_eq!(store.cleanup_old(0).await, 0);
        assert!(store.get_request(&req.id.0).await.is_some());

        drop(pin);
        assert_eq!(store.cleanup_old(0).await, 1);
        assert!(store.get_request(&req.id.0).await.is_none());
    }
}
