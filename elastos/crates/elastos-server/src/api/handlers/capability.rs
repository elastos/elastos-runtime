//! Capability request handlers
//!
//! Handles capability request/grant/deny flow.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};

use elastos_common::localhost::{is_supported_resource_scheme, is_system_only_backend_resource};
use elastos_runtime::capability::{
    pending::PendingRequestStore, Action, CancelPendingOutcome, CapabilityManager, GrantDuration,
    GrantRequestError, PolicyEvaluator, PolicyOutcome, ResourceId, TokenConstraints,
};
use elastos_runtime::session::Session;

use crate::provider_resource::ensure_generic_wallet_capability;
use crate::resource_bridge::reject_localhost_user_area_root;

/// Shared state for capability handlers
#[derive(Clone)]
pub struct CapabilityState {
    pub pending_store: Arc<PendingRequestStore>,
    pub capability_manager: Arc<CapabilityManager>,
    pub policy_evaluator: Arc<PolicyEvaluator>,
}

// === Request Capability ===

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestCapabilityInput {
    /// Resource to request access to (e.g., "localhost://MyWebSite/Pictures/*")
    pub resource: String,
    /// Action to request (e.g., "read", "write")
    pub action: String,
    /// Plain-language reason shown during approval.
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct RequestCapabilityOutput {
    /// Status: "pending", "granted", or "auto_denied"
    pub status: String,
    /// Request ID (if pending)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Capability token (if auto-granted)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Reason (if auto-denied)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// POST /api/capability/request
///
/// Request a capability token. Returns immediately with either:
/// - status: "pending" + request_id (needs user approval)
/// - status: "granted" + token (auto-granted)
/// - status: "auto_denied" + reason (policy rejection)
pub async fn request_capability(
    State(state): State<CapabilityState>,
    Extension(session): Extension<Session>,
    Json(input): Json<RequestCapabilityInput>,
) -> Result<Json<RequestCapabilityOutput>, (StatusCode, String)> {
    // Parse action
    let action = match input.action.to_lowercase().as_str() {
        "read" => Action::Read,
        "write" => Action::Write,
        "execute" => Action::Execute,
        "delete" => Action::Delete,
        "message" => Action::Message,
        "admin" => Action::Admin,
        "buy" => Action::Buy,
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "Invalid action: {}. Expected: read, write, execute, delete, message, admin, buy",
                    input.action
                ),
            ));
        }
    };

    if input.resource.len() > elastos_runtime::capability::MAX_CAPABILITY_RESOURCE_BYTES
        || input.reason.len() > elastos_runtime::capability::MAX_CAPABILITY_REASON_BYTES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Capability request exceeds maximum field size".to_string(),
        ));
    }

    if !is_supported_resource_scheme(&input.resource) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Unsupported resource scheme. Allowed: elastos://, localhost://".to_string(),
        ));
    }
    reject_localhost_user_area_root(&input.resource)
        .map_err(|message| (StatusCode::FORBIDDEN, message))?;

    if input.resource == "elastos://browser/internet" {
        return Ok(Json(RequestCapabilityOutput {
            status: "denied".into(),
            request_id: None,
            token: None,
            reason: Some(
                "An admin of this Home can allow Browser to use the internet from its request in Inbox."
                    .into(),
            ),
        }));
    }
    if is_system_only_backend_resource(&input.resource) {
        return Ok(Json(RequestCapabilityOutput {
            status: "denied".to_string(),
            request_id: None,
            token: None,
            reason: Some(
                "system backends are not app capabilities; use elastos://content".to_string(),
            ),
        }));
    }

    if let Err(reason) = ensure_generic_wallet_capability(&input.resource, action) {
        return Ok(Json(RequestCapabilityOutput {
            status: "denied".to_string(),
            request_id: None,
            token: None,
            reason: Some(reason),
        }));
    }

    let resource = ResourceId::new(&input.resource);

    // For now, all requests go to pending (no auto-grant policy yet)
    // Future: check if session already has this capability, or if policy allows auto-grant

    let request = state
        .pending_store
        .create_request_with_reason(session.id.clone(), resource, action, input.reason)
        .await;

    // If pre-denied (e.g. rate limit), surface the denial immediately
    if request.is_denied() {
        return Ok(Json(RequestCapabilityOutput {
            status: "denied".to_string(),
            request_id: Some(request.id.to_string()),
            token: None,
            reason: Some("Too many pending requests".to_string()),
        }));
    }

    Ok(Json(RequestCapabilityOutput {
        status: "pending".to_string(),
        request_id: Some(request.id.to_string()),
        token: None,
        reason: None,
    }))
}

/// HTTP route wrapper for `POST /api/capability/request` exposing `x-elastos-capability-request-id`
/// in response headers so remote bridge callers can cancel even if reading the body fails.
pub async fn request_capability_http(
    state: State<CapabilityState>,
    session: Extension<Session>,
    input: Json<RequestCapabilityInput>,
) -> Result<Response, (StatusCode, String)> {
    let Json(output) = request_capability(state, session, input).await?;
    let request_id_header = output.request_id.clone();
    let mut response = Json(output).into_response();
    if let Some(req_id) = request_id_header {
        if let Ok(val) = HeaderValue::from_str(&req_id) {
            response.headers_mut().insert(
                HeaderName::from_static("x-elastos-capability-request-id"),
                val,
            );
        }
    }
    Ok(response)
}

// === Request Status ===

#[derive(Debug, Serialize)]
pub struct RequestStatusOutput {
    /// Status: "pending", "granted", "denied", or "expired"
    pub status: String,
    /// Capability token (if granted)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Reason (if denied)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// GET /api/capability/request/:id
///
/// Check the status of a capability request.
pub async fn request_status(
    State(state): State<CapabilityState>,
    Extension(session): Extension<Session>,
    Path(request_id): Path<String>,
) -> Result<Json<RequestStatusOutput>, (StatusCode, String)> {
    let request = state
        .pending_store
        .get_request(&request_id)
        .await
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Request not found: {}", request_id),
            )
        })?;

    // Verify the request belongs to this session
    if request.session_id != session.id {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot access another session's request".to_string(),
        ));
    }

    match &request.status {
        elastos_runtime::capability::RequestStatus::Granted { token, .. } => {
            Ok(Json(RequestStatusOutput {
                status: "granted".to_string(),
                token: Some(token.to_base64().unwrap_or_default()),
                reason: None,
            }))
        }
        elastos_runtime::capability::RequestStatus::Denied { reason } => {
            Ok(Json(RequestStatusOutput {
                status: "denied".to_string(),
                token: None,
                reason: Some(reason.clone()),
            }))
        }
        elastos_runtime::capability::RequestStatus::Expired => Ok(Json(RequestStatusOutput {
            status: "expired".to_string(),
            token: None,
            reason: Some("Request timed out".to_string()),
        })),
        elastos_runtime::capability::RequestStatus::Pending => {
            if request.is_expired() {
                Ok(Json(RequestStatusOutput {
                    status: "expired".to_string(),
                    token: None,
                    reason: Some("Request timed out".to_string()),
                }))
            } else {
                Ok(Json(RequestStatusOutput {
                    status: "pending".to_string(),
                    token: None,
                    reason: None,
                }))
            }
        }
    }
}

/// DELETE /api/capability/request/:id
///
/// Atomically cancel a caller-owned pending capability request (or revoke a race-winning grant).
/// Returns 204 NO_CONTENT only when a pending request was cancelled or a race-grant was revoked.
pub async fn cancel_request(
    State(state): State<CapabilityState>,
    Extension(session): Extension<Session>,
    Path(request_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let (outcome, pin) = state
        .pending_store
        .cancel_or_peek_grant_sync_pinned(&request_id, Some(&session.id.0));
    match outcome {
        CancelPendingOutcome::Cancelled => Ok(StatusCode::NO_CONTENT),
        CancelPendingOutcome::RevokedGrant(token_id) => {
            let _pin = pin;
            state
                .capability_manager
                .revoke(token_id, "Capability request cancelled by requester")
                .await
                .map_err(|err| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to revoke concurrently granted token: {err}"),
                    )
                })?;
            if let Some(pin) = _pin {
                pin.finalize("Cancelled by requester");
            }
            Ok(StatusCode::NO_CONTENT)
        }
        CancelPendingOutcome::Forbidden => Err((
            StatusCode::FORBIDDEN,
            "Cannot cancel another session's request".to_string(),
        )),
        CancelPendingOutcome::AlreadyTerminal => Err((
            StatusCode::CONFLICT,
            "Capability request is no longer pending".to_string(),
        )),
        CancelPendingOutcome::NotFound => Err((
            StatusCode::NOT_FOUND,
            "Capability request not found".to_string(),
        )),
    }
}

// === List Pending (Shell Only) ===

#[derive(Debug, Serialize)]
pub struct PendingRequestOutput {
    pub request_id: String,
    pub session_id: String,
    pub resource: String,
    pub action: String,
    pub reason: String,
    pub requested_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Serialize)]
pub struct ListPendingOutput {
    pub requests: Vec<PendingRequestOutput>,
}

/// GET /api/capability/pending
///
/// List all pending capability requests (shell only).
pub async fn list_pending(
    State(state): State<CapabilityState>,
    Extension(_session): Extension<Session>, // Shell check done by middleware
) -> Json<ListPendingOutput> {
    let pending = state.pending_store.list_pending().await;

    let requests = pending
        .into_iter()
        .map(|r| PendingRequestOutput {
            request_id: r.id.to_string(),
            session_id: r.session_id.to_string(),
            resource: r.resource.to_string(),
            action: r.action.to_string(),
            reason: r.reason,
            requested_at: r.requested_at.unix_secs,
            expires_at: r.expires_at.unix_secs,
        })
        .collect();

    Json(ListPendingOutput { requests })
}

// === Grant Request (Shell Only) ===

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequestInput {
    /// Request ID to grant
    pub request_id: String,
    /// Duration: "once" or "session"
    #[serde(default = "default_duration")]
    pub duration: String,
    /// Shell's rationale for granting (passed to PolicyEvaluator audit)
    #[serde(default)]
    pub rationale: Option<String>,
}

fn default_duration() -> String {
    "session".to_string()
}

#[derive(Debug, Serialize)]
pub struct GrantRequestOutput {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// POST /api/capability/grant
///
/// Grant a pending capability request (shell only).
pub async fn grant_request(
    State(state): State<CapabilityState>,
    Extension(_session): Extension<Session>, // Shell check done by middleware
    Json(input): Json<GrantRequestInput>,
) -> Result<Json<GrantRequestOutput>, (StatusCode, String)> {
    // Parse duration
    let duration: GrantDuration = input
        .duration
        .parse()
        .map_err(|e: String| (StatusCode::BAD_REQUEST, e))?;

    state
        .pending_store
        .archive_inactive_grants(&state.capability_manager)
        .await;

    let rationale = input.rationale.as_deref().unwrap_or("Shell auto-grant");
    let constraints = match duration {
        GrantDuration::Once => TokenConstraints::new(0, false, None, Some(1)),
        GrantDuration::Session => TokenConstraints::default(),
    };

    // Atomically verify Pending, evaluate policy, mint token, and transition to Granted.
    let (_, token) = state
        .pending_store
        .grant_request_with(&input.request_id, duration, |request| {
            let _decision =
                state
                    .policy_evaluator
                    .evaluate(request, PolicyOutcome::Grant, rationale);
            state.capability_manager.grant(
                &request.session_id.to_string(),
                request.resource.clone(),
                request.action,
                constraints,
                None, // No expiry for now (session-scoped)
            )
        })
        .await
        .map_err(|err| match err {
            GrantRequestError::NotFound(msg) => (StatusCode::NOT_FOUND, msg),
            GrantRequestError::NotPending(msg) | GrantRequestError::Expired(msg) => {
                (StatusCode::BAD_REQUEST, msg)
            }
            GrantRequestError::CapacityExceeded(msg) => (StatusCode::TOO_MANY_REQUESTS, msg),
        })?;

    Ok(Json(GrantRequestOutput {
        success: true,
        token: Some(token.to_base64().unwrap_or_default()),
        error: None,
    }))
}

// === Deny Request (Shell Only) ===

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyRequestInput {
    /// Request ID to deny
    pub request_id: String,
    /// Reason for denial (optional)
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DenyRequestOutput {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// POST /api/capability/deny
///
/// Deny a pending capability request (shell only).
pub async fn deny_request(
    State(state): State<CapabilityState>,
    Extension(_session): Extension<Session>, // Shell check done by middleware
    Json(input): Json<DenyRequestInput>,
) -> Result<Json<DenyRequestOutput>, (StatusCode, String)> {
    let reason = input.reason.unwrap_or_else(|| "Denied by user".to_string());

    // Policy evaluation (observational)
    if let Some(request) = state.pending_store.get_request(&input.request_id).await {
        let _decision = state
            .policy_evaluator
            .evaluate(&request, PolicyOutcome::Deny, &reason);
    }

    state
        .pending_store
        .deny_request(&input.request_id, &reason)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    Ok(Json(DenyRequestOutput {
        success: true,
        error: None,
    }))
}

// === List Capabilities ===

#[derive(Debug, Serialize)]
pub struct CapabilityOutput {
    pub request_id: String,
    pub resource: String,
    pub action: String,
    pub duration: String,
    pub granted_at: u64,
}

#[derive(Debug, Serialize)]
pub struct ListCapabilitiesOutput {
    pub capabilities: Vec<CapabilityOutput>,
}

/// GET /api/capability/list
///
/// List active capabilities for the current session.
pub async fn list_capabilities(
    State(state): State<CapabilityState>,
    Extension(session): Extension<Session>,
) -> Json<ListCapabilitiesOutput> {
    state
        .pending_store
        .archive_inactive_grants(&state.capability_manager)
        .await;
    // Get granted requests for this session
    let session_id = session.id.to_string();
    let granted_requests = state.pending_store.list_session_granted(&session_id).await;

    let mut capabilities = Vec::new();
    for r in granted_requests {
        if let elastos_runtime::capability::RequestStatus::Granted { duration, .. } = &r.status {
            capabilities.push(CapabilityOutput {
                request_id: r.id.to_string(),
                resource: r.resource.to_string(),
                action: r.action.to_string(),
                duration: duration.to_string(),
                granted_at: r.requested_at.unix_secs,
            });
        }
    }

    Json(ListCapabilitiesOutput { capabilities })
}

// === Revoke Capability (Shell Only) ===

#[derive(Debug, Serialize)]
pub struct RevokeCapabilityOutput {
    pub success: bool,
    pub revoked_request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// DELETE /api/capability/:id
///
/// Revoke a specific capability by request ID (shell only).
pub async fn revoke_capability(
    State(state): State<CapabilityState>,
    Extension(_session): Extension<Session>, // Shell check done by middleware
    Path(request_id): Path<String>,
) -> Result<Json<RevokeCapabilityOutput>, (StatusCode, String)> {
    let Some((token_id, pin)) = state.pending_store.begin_revoke_grant_pinned(&request_id) else {
        if state.pending_store.get_request(&request_id).await.is_none() {
            return Err((
                StatusCode::NOT_FOUND,
                format!("Capability request not found: {}", request_id),
            ));
        }
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Capability {} was not granted", request_id),
        ));
    };

    state
        .capability_manager
        .revoke(token_id, "Revoked by user via API")
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Revocation could not be saved: {error}"),
            )
        })?;

    pin.finalize("Revoked by user");

    Ok(Json(RevokeCapabilityOutput {
        success: true,
        revoked_request_id: request_id,
        error: None,
    }))
}

// === Revoke All Capabilities (Shell Only) ===

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAllInput {
    /// Reason for revoking all capabilities
    #[serde(default = "default_revoke_reason")]
    pub reason: String,
}

fn default_revoke_reason() -> String {
    "Revoked all by user".to_string()
}

#[derive(Debug, Serialize)]
pub struct RevokeAllOutput {
    pub success: bool,
    pub new_epoch: u64,
    pub reason: String,
}

/// POST /api/capability/revoke-all
///
/// Revoke all capabilities by advancing the epoch (shell only).
/// All tokens with epoch < new_epoch will be rejected.
pub async fn revoke_all_capabilities(
    State(state): State<CapabilityState>,
    Extension(_session): Extension<Session>, // Shell check done by middleware
    Json(input): Json<RevokeAllInput>,
) -> Result<Json<RevokeAllOutput>, (StatusCode, String)> {
    let reason = input.reason.clone();
    let new_epoch = state
        .pending_store
        .revoke_all_with(|| state.capability_manager.try_revoke_all(&reason))
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to durably advance revocation epoch: {}", e),
            )
        })?;

    Ok(Json(RevokeAllOutput {
        success: true,
        new_epoch,
        reason: input.reason,
    }))
}

// === Session Info ===

#[derive(Debug, Serialize)]
pub struct SessionInfoOutput {
    pub session_id: String,
    pub session_type: String,
    pub vm_id: Option<String>,
    pub capabilities_count: usize,
    pub created_at: u64,
    pub last_active: u64,
}

/// GET /api/session
///
/// Get information about the current session.
pub async fn session_info(
    State(state): State<CapabilityState>,
    Extension(session): Extension<Session>,
) -> Json<SessionInfoOutput> {
    let session_id = session.id.to_string();
    let capabilities_count = state
        .pending_store
        .list_session_granted(&session_id)
        .await
        .len();

    Json(SessionInfoOutput {
        session_id,
        session_type: session.session_type.to_string(),
        vm_id: session.vm_id.clone(),
        capabilities_count,
        created_at: session.created_at.unix_secs,
        last_active: session.last_active.unix_secs,
    })
}

// === Audit Log API (Shell Only) ===

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogQuery {
    /// Maximum number of events to return (default: 100, max: 1000)
    #[serde(default = "default_audit_limit")]
    pub limit: usize,
    /// Filter by event type (e.g., "capability_grant", "capability_revoke")
    #[serde(rename = "type")]
    pub event_type: Option<String>,
}

fn default_audit_limit() -> usize {
    100
}

#[derive(Debug, Serialize)]
pub struct AuditLogOutput {
    /// List of audit events (newest first)
    pub events: Vec<elastos_runtime::primitives::audit::AuditEvent>,
    /// Total events in memory buffer
    pub total_in_memory: usize,
    /// Current epoch
    pub current_epoch: u64,
}

/// GET /api/audit
///
/// Get recent audit log events (shell only).
/// Query params:
/// - limit: Max events to return (default 100, max 1000)
/// - type: Filter by event type (e.g., "capability_grant")
pub async fn get_audit_log(
    State(state): State<CapabilityState>,
    Extension(_session): Extension<Session>, // Shell check done by middleware
    Query(query): Query<AuditLogQuery>,
) -> Json<AuditLogOutput> {
    let limit = query.limit.min(1000);
    let audit_log = state.capability_manager.audit_log();

    let events = if let Some(ref event_type) = query.event_type {
        audit_log.recent_events_filtered(limit, Some(event_type))
    } else {
        audit_log.recent_events(limit)
    };

    Json(AuditLogOutput {
        events,
        total_in_memory: audit_log.event_count(),
        current_epoch: state.capability_manager.current_epoch(),
    })
}

/// Available audit event types for filtering
#[derive(Debug, Serialize)]
pub struct AuditEventTypesOutput {
    pub event_types: Vec<&'static str>,
}

/// GET /api/audit/types
///
/// List available audit event types for filtering.
pub async fn get_audit_event_types(
    Extension(_session): Extension<Session>,
) -> Json<AuditEventTypesOutput> {
    Json(AuditEventTypesOutput {
        event_types: vec![
            "runtime_start",
            "runtime_stop",
            "capsule_launch",
            "capsule_stop",
            "capability_grant",
            "capability_revoke",
            "capability_use",
            "capability_requested",
            "capability_denied",
            "content_fetch",
            "auth_attempt",
            "epoch_advance",
            "config_change",
            "security_warning",
            "session_created",
            "session_destroyed",
            "policy_proposal",
            "policy_decision_made",
            "policy_divergence",
            "custom",
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn capability_route_refuses_user_area_roots_before_pending() {
        let state = test_state();
        for area in ["Users", "UsersAI"] {
            for suffix in [
                "",
                "/",
                "/.",
                "/./",
                "//.",
                "/./.",
                "/x/..",
                "/self/..",
                "/ /",
                "/\t/",
                "/\u{a0}/",
                "// /",
                "/. /",
                "/.\t/",
                "/.\u{a0}/",
                "//.\u{a0}/",
                "/.\u{3000}/",
                "/.\u{2028}/",
                "//. /",
                "/. //",
            ] {
                let resource = format!("localhost://{area}{suffix}");
                let error = request_capability(
                    State(state.clone()),
                    Extension(Session::new_capsule("test-app".into())),
                    Json(RequestCapabilityInput {
                        resource: resource.clone(),
                        action: "read".into(),
                        reason: "fixture".into(),
                    }),
                )
                .await
                .expect_err(&resource);
                assert_eq!(error.0, StatusCode::FORBIDDEN, "{resource}");
                assert_eq!(
                    error.1,
                    if suffix.ends_with("/..") {
                        "localhost paths cannot contain .."
                    } else {
                        "Capsules cannot access a localhost user area root"
                    },
                    "{resource}"
                );
                assert!(
                    state.pending_store.list_pending().await.is_empty(),
                    "{resource}"
                );
            }
        }
    }

    #[tokio::test]
    async fn review559_exit_and_net_are_system_only_resources() {
        for scheme in ["exit", "net"] {
            for suffix in ["", "/http", "?query", "#fragment"] {
                let resource = format!("elastos://{scheme}{suffix}");
                assert!(is_system_only_backend_resource(&resource));
                let result = request_capability(
                    State(test_state()),
                    Extension(Session::new_capsule("test-app".into())),
                    Json(RequestCapabilityInput {
                        resource,
                        action: "write".into(),
                        reason: "fixture".into(),
                    }),
                )
                .await
                .unwrap()
                .0;
                assert_eq!(result.status, "denied");
                assert!(result.request_id.is_none());
                assert!(result.token.is_none());
            }
        }
    }

    #[test]
    fn test_supported_resource_schemes() {
        assert!(is_supported_resource_scheme("elastos://did/*"));
        assert!(is_supported_resource_scheme(
            "localhost://MyWebSite/Documents/*"
        ));
    }

    #[test]
    fn test_rejects_unsupported_resource_schemes() {
        assert!(!is_supported_resource_scheme("elastos:/broken"));
        assert!(!is_supported_resource_scheme("localhost:/broken"));
        assert!(!is_supported_resource_scheme("resource-without-scheme"));
        assert!(!is_supported_resource_scheme(""));
    }

    #[test]
    fn test_system_only_backend_resource_detection() {
        assert!(is_system_only_backend_resource("elastos://ipfs/add"));
        assert!(is_system_only_backend_resource("elastos://ipfs"));
        assert!(is_system_only_backend_resource("elastos://kubo/rpc"));
        assert!(is_system_only_backend_resource(
            "elastos://ipfs-cluster/pins"
        ));
        assert!(is_system_only_backend_resource("elastos://elacity-sdk/pin"));
        assert!(is_system_only_backend_resource(
            "elastos://ipfs-provider/add"
        ));
        assert!(is_system_only_backend_resource("elastos://gateway/raw"));
        assert!(!is_system_only_backend_resource(
            "elastos://content/publish"
        ));
        assert!(!is_system_only_backend_resource(
            "localhost://MyWebSite/Documents/x"
        ));
    }

    fn assert_rejects_unknown_field<T: serde::de::DeserializeOwned>(value: serde_json::Value) {
        let err = match serde_json::from_value::<T>(value) {
            Ok(_) => panic!("expected capability body to reject unknown fields"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("unknown field"), "{err}");
    }

    #[test]
    fn test_capability_inputs_reject_hidden_authority_fields() {
        assert_rejects_unknown_field::<RequestCapabilityInput>(json!({
            "resource": "elastos://content/publish",
            "action": "write",
            "capability_token": "must-not-be-accepted"
        }));
        assert_rejects_unknown_field::<GrantRequestInput>(json!({
            "request_id": "request:test",
            "duration": "session",
            "rationale": "ok",
            "token": "must-not-be-accepted"
        }));
        assert_rejects_unknown_field::<DenyRequestInput>(json!({
            "request_id": "request:test",
            "reason": "no",
            "override": true
        }));
        assert_rejects_unknown_field::<RevokeAllInput>(json!({
            "reason": "rotate",
            "session_id": "session:other"
        }));
        assert_rejects_unknown_field::<AuditLogQuery>(json!({
            "limit": 10,
            "type": "capability_grant",
            "include_private": true
        }));
    }

    fn test_state() -> CapabilityState {
        let audit_log = std::sync::Arc::new(elastos_runtime::primitives::audit::AuditLog::new());
        let store = std::sync::Arc::new(elastos_runtime::capability::CapabilityStore::new());
        let metrics =
            std::sync::Arc::new(elastos_runtime::primitives::metrics::MetricsManager::new());
        let capability_manager =
            std::sync::Arc::new(CapabilityManager::new(store, audit_log.clone(), metrics));

        CapabilityState {
            pending_store: std::sync::Arc::new(PendingRequestStore::new(audit_log.clone())),
            capability_manager,
            policy_evaluator: std::sync::Arc::new(PolicyEvaluator::new(
                Box::new(elastos_runtime::capability::evaluator::ShellPassthroughVerifier),
                audit_log,
            )),
        }
    }

    #[tokio::test]
    async fn browser_internet_is_not_a_generic_app_capability() {
        let output = request_capability(
            State(test_state()),
            Extension(Session::new_capsule("browser".into())),
            Json(RequestCapabilityInput {
                resource: "elastos://browser/internet".into(),
                action: "execute".into(),
                reason: "Browser".into(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(output.status, "denied");
        assert!(output.request_id.is_none());
        assert!(output.token.is_none());
    }

    #[tokio::test]
    async fn test_request_capability_denies_ipfs_backend() {
        let output = request_capability(
            State(test_state()),
            Extension(Session::new_capsule("capsule-1".to_string())),
            Json(RequestCapabilityInput {
                resource: "elastos://ipfs/add".to_string(),
                action: "write".to_string(),
                reason: "publish content".to_string(),
            }),
        )
        .await
        .expect("ipfs backend request should return a structured denial")
        .0;

        assert_eq!(output.status, "denied");
        assert_eq!(output.request_id, None);
        assert!(output.reason.unwrap().contains("elastos://content"));
    }

    #[tokio::test]
    async fn test_request_capability_allows_content_contract() {
        let output = request_capability(
            State(test_state()),
            Extension(Session::new_capsule("capsule-1".to_string())),
            Json(RequestCapabilityInput {
                resource: "elastos://content/publish".to_string(),
                action: "write".to_string(),
                reason: "publish content".to_string(),
            }),
        )
        .await
        .expect("content contract request should be accepted")
        .0;

        assert_eq!(output.status, "pending");
        assert!(output.request_id.is_some());
        assert!(output.reason.is_none());
    }

    #[tokio::test]
    async fn generic_wallet_capability_requests_fail_before_pending() {
        let state = test_state();
        for (resource, action) in [
            ("elastos://wallet/*", "read"),
            ("elastos://wallet/account/list", "read"),
            ("elastos://wallet/proof/challenge", "read"),
            ("elastos://wallet/approval", "write"),
            ("elastos://wallet/meta/status", "write"),
        ] {
            let output = request_capability(
                State(state.clone()),
                Extension(Session::new_capsule("capsule-1".to_string())),
                Json(RequestCapabilityInput {
                    resource: resource.to_string(),
                    action: action.to_string(),
                    reason: "request generic Wallet authority".to_string(),
                }),
            )
            .await
            .expect("generic Wallet capability request should return a structured denial")
            .0;

            assert_eq!(output.status, "denied", "{resource} {action}");
            assert_eq!(output.request_id, None, "{resource} {action}");
            assert!(
                output
                    .reason
                    .unwrap()
                    .contains("private Runtime Wallet Bus"),
                "{resource} {action}"
            );
        }

        assert!(
            state.pending_store.list_pending().await.is_empty(),
            "rejected Wallet capability requests must not create pending approvals"
        );
    }

    #[tokio::test]
    async fn read_only_wallet_status_capability_remains_requestable() {
        let state = test_state();
        let output = request_capability(
            State(state.clone()),
            Extension(Session::new_capsule("capsule-1".to_string())),
            Json(RequestCapabilityInput {
                resource: crate::provider_resource::WALLET_STATUS_RESOURCE.to_string(),
                action: "read".to_string(),
                reason: "read Wallet provider status".to_string(),
            }),
        )
        .await
        .expect("read-only Wallet status capability should remain requestable")
        .0;

        assert_eq!(output.status, "pending");
        assert!(output.request_id.is_some());
        let pending = state.pending_store.list_pending().await;
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].resource.to_string(),
            crate::provider_resource::WALLET_STATUS_RESOURCE
        );
        assert_eq!(pending[0].action, Action::Read);
    }

    #[tokio::test]
    async fn test_cleanup_old_zero_preserves_granted_and_revoke_succeeds() {
        let state = test_state();
        let caller = Session::new_capsule("capsule-live".to_string());
        let shell = Session::new_capsule("shell".to_string());

        let req = request_capability(
            State(state.clone()),
            Extension(caller.clone()),
            Json(RequestCapabilityInput {
                resource: "elastos://content/publish".to_string(),
                action: "write".to_string(),
                reason: "publish content".to_string(),
            }),
        )
        .await
        .unwrap()
        .0;
        let request_id = req.request_id.unwrap();

        let granted = grant_request(
            State(state.clone()),
            Extension(shell.clone()),
            Json(GrantRequestInput {
                request_id: request_id.clone(),
                duration: "session".to_string(),
                rationale: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert!(granted.success);

        assert_eq!(state.pending_store.cleanup_old(0).await, 0);

        let revoked = revoke_capability(
            State(state.clone()),
            Extension(shell),
            Path(request_id.clone()),
        )
        .await
        .unwrap()
        .0;
        assert!(revoked.success);
        assert_eq!(revoked.revoked_request_id, request_id);

        let status = request_status(State(state), Extension(caller), Path(request_id))
            .await
            .unwrap()
            .0;
        assert_eq!(status.status, "denied");
    }

    #[tokio::test]
    async fn test_granted_request_status_past_pending_ttl_reports_granted() {
        let audit_log = std::sync::Arc::new(elastos_runtime::primitives::audit::AuditLog::new());
        let store = std::sync::Arc::new(elastos_runtime::capability::CapabilityStore::new());
        let metrics =
            std::sync::Arc::new(elastos_runtime::primitives::metrics::MetricsManager::new());
        let capability_manager =
            std::sync::Arc::new(CapabilityManager::new(store, audit_log.clone(), metrics));
        let state = CapabilityState {
            pending_store: std::sync::Arc::new(PendingRequestStore::with_timeout(
                audit_log.clone(),
                300,
            )),
            capability_manager,
            policy_evaluator: std::sync::Arc::new(PolicyEvaluator::new(
                Box::new(elastos_runtime::capability::evaluator::ShellPassthroughVerifier),
                audit_log,
            )),
        };

        let caller = Session::new_capsule("capsule-ttl".to_string());
        let shell = Session::new_capsule("shell".to_string());
        let pending = state
            .pending_store
            .create_request(
                caller.id.clone(),
                ResourceId::new("elastos://content/publish"),
                Action::Write,
            )
            .await;
        let request_id = pending.id.to_string();

        let _ = grant_request(
            State(state.clone()),
            Extension(shell),
            Json(GrantRequestInput {
                request_id: request_id.clone(),
                duration: "session".to_string(),
                rationale: None,
            }),
        )
        .await
        .unwrap();

        // Even past the 5m pending TTL, a granted request remains granted; simulate >5m
        // by creating a 0s-TTL store where pending expires immediately after granting.
        let expired_ttl_store = std::sync::Arc::new(PendingRequestStore::with_timeout(
            state.capability_manager.audit_log().clone(),
            1,
        ));
        let state_short = CapabilityState {
            pending_store: expired_ttl_store,
            capability_manager: state.capability_manager.clone(),
            policy_evaluator: state.policy_evaluator.clone(),
        };
        let p2 = state_short
            .pending_store
            .create_request(
                caller.id.clone(),
                ResourceId::new("elastos://content/publish"),
                Action::Read,
            )
            .await;
        let id2 = p2.id.to_string();
        let _ = grant_request(
            State(state_short.clone()),
            Extension(Session::new_capsule("shell".to_string())),
            Json(GrantRequestInput {
                request_id: id2.clone(),
                duration: "session".to_string(),
                rationale: None,
            }),
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

        let status = request_status(State(state_short), Extension(caller), Path(id2))
            .await
            .unwrap()
            .0;
        assert_eq!(status.status, "granted");
        assert!(status.token.is_some());
    }

    #[tokio::test]
    async fn test_grant_request_does_not_mint_orphaned_token_when_not_pending() {
        let state = test_state();
        let caller = Session::new_capsule("capsule-orphan".to_string());
        let shell = Session::new_capsule("shell".to_string());

        let req = request_capability(
            State(state.clone()),
            Extension(caller),
            Json(RequestCapabilityInput {
                resource: "elastos://content/publish".to_string(),
                action: "write".to_string(),
                reason: "publish content".to_string(),
            }),
        )
        .await
        .unwrap()
        .0;
        let request_id = req.request_id.unwrap();

        let _ = deny_request(
            State(state.clone()),
            Extension(shell.clone()),
            Json(DenyRequestInput {
                request_id: request_id.clone(),
                reason: Some("denied".to_string()),
            }),
        )
        .await
        .unwrap();

        let err = grant_request(
            State(state.clone()),
            Extension(shell),
            Json(GrantRequestInput {
                request_id,
                duration: "session".to_string(),
                rationale: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        let events = state.capability_manager.audit_log().recent_events(50);
        assert!(
            !events.iter().any(|ev| matches!(
                ev,
                elastos_runtime::primitives::audit::AuditEvent::CapabilityGrant { .. }
            )),
            "failed grant on non-Pending request must not mint a token or log CapabilityGrant"
        );
    }

    #[tokio::test]
    async fn test_cancel_request_atomically_revokes_race_grant_and_returns_conflict_on_terminal() {
        let state = test_state();
        let caller = Session::new_capsule("capsule-cancel".to_string());
        let shell = Session::new_capsule("shell".to_string());

        let req = request_capability(
            State(state.clone()),
            Extension(caller.clone()),
            Json(RequestCapabilityInput {
                resource: "elastos://content/publish".to_string(),
                action: "write".to_string(),
                reason: "publish content".to_string(),
            }),
        )
        .await
        .unwrap()
        .0;
        let request_id = req.request_id.unwrap();

        let granted = grant_request(
            State(state.clone()),
            Extension(shell),
            Json(GrantRequestInput {
                request_id: request_id.clone(),
                duration: "session".to_string(),
                rationale: None,
            }),
        )
        .await
        .unwrap()
        .0;
        let token_b64 = granted.token.unwrap();

        // Cancelling after a grant race revokes the race-winning token and returns 204 NO_CONTENT.
        let status = cancel_request(
            State(state.clone()),
            Extension(caller.clone()),
            Path(request_id.clone()),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);

        let token = elastos_runtime::capability::CapabilityToken::from_base64(&token_b64).unwrap();
        assert!(
            state
                .capability_manager
                .validate(
                    &token,
                    &caller.id.to_string(),
                    Action::Write,
                    &ResourceId::new("elastos://content/publish"),
                    None,
                )
                .await
                .is_err(),
            "race-winning grant must be revoked by DELETE /api/capability/request/:id"
        );

        // Calling cancel_request again on an already-terminal entry returns 409 CONFLICT, not 204.
        let conflict = cancel_request(State(state), Extension(caller), Path(request_id))
            .await
            .unwrap_err();
        assert_eq!(conflict.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn test_failed_revocation_persistence_does_not_archive_granted_entry() {
        let dir = tempfile::tempdir().unwrap();
        let cap_dir = dir.path().join("cap");
        let audit = Arc::new(elastos_runtime::primitives::AuditLog::new());
        let metrics = Arc::new(elastos_runtime::primitives::metrics::MetricsManager::new());
        let store = Arc::new(
            elastos_runtime::capability::CapabilityStore::with_persistence(&cap_dir)
                .await
                .unwrap(),
        );
        let mgr = Arc::new(CapabilityManager::new(store, Arc::clone(&audit), metrics));
        let state = CapabilityState {
            pending_store: Arc::new(PendingRequestStore::new(Arc::clone(&audit))),
            capability_manager: Arc::clone(&mgr),
            policy_evaluator: Arc::new(PolicyEvaluator::new(
                Box::new(elastos_runtime::capability::evaluator::ShellPassthroughVerifier),
                audit,
            )),
        };
        let caller = Session::new_capsule("cap-persist-fail".to_string());
        let shell = Session::new_capsule("shell".to_string());

        let req = request_capability(
            State(state.clone()),
            Extension(caller.clone()),
            Json(RequestCapabilityInput {
                resource: "elastos://content/publish".to_string(),
                action: "write".to_string(),
                reason: "persist retry test".to_string(),
            }),
        )
        .await
        .unwrap()
        .0;
        let req_id = req.request_id.unwrap();
        let _ = grant_request(
            State(state.clone()),
            Extension(shell.clone()),
            Json(GrantRequestInput {
                request_id: req_id.clone(),
                duration: "session".to_string(),
                rationale: None,
            }),
        )
        .await
        .unwrap();

        // Simulate revoked_tokens persistence failure (target path is a directory).
        let revoked_dir = cap_dir.join("revoked_tokens");
        std::fs::create_dir(&revoked_dir).unwrap();
        let err = revoke_capability(
            State(state.clone()),
            Extension(shell.clone()),
            Path(req_id.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);

        // Failed revocation persistence MUST keep the entry in `state.granted` AND visible
        // in `list_capabilities` so callers/users can retry `DELETE /api/capability/:id`.
        let list = list_capabilities(State(state.clone()), Extension(caller)).await;
        assert_eq!(list.0.capabilities.len(), 1);
        assert_eq!(list.0.capabilities[0].request_id, req_id);
        assert!(state
            .pending_store
            .get_request(&req_id)
            .await
            .unwrap()
            .is_granted());

        // Fix disk path and retry DELETE /api/capability/:id -> succeeds cleanly!
        std::fs::remove_dir(&revoked_dir).unwrap();
        let ok = revoke_capability(State(state), Extension(shell), Path(req_id))
            .await
            .unwrap();
        assert!(ok.0.success);
    }
}
