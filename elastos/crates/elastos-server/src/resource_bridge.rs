//! Capsule resource bridge for stdio ↔ provider dispatch.
//!
//! The product bridge reads JSON-line requests from a Unix socket connected to
//! a microVM console, dispatches to providers, and writes responses back.
//!
//! Wire format: newline-delimited JSON matching `RequestEnvelope` / `ResponseEnvelope`
//! from `elastos-guest::runtime`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::local_http::LoopbackHttpBaseUrl;
use crate::provider_resource::{
    build_capability_resource, ensure_generic_wallet_capability, is_wallet_resource,
    provider_operation_action, WALLET_STATUS_RESOURCE,
};
use anyhow::{Context, Result};
use elastos_common::localhost::{
    is_supported_resource_scheme, is_system_only_backend_resource, rooted_localhost_fs_path,
    rooted_localhost_uri,
};
use rand::RngCore;
use tokio::io::{AsyncWriteExt, BufReader};

use elastos_runtime::auth::RuntimeAuditEventV1;
use elastos_runtime::capability::{Action, CapabilityManager, CapabilityToken, ResourceId};
use elastos_runtime::provider::ProviderRegistry;

#[path = "resource_bridge/capability_wait.rs"]
mod capability_wait;

const CAPABILITY_APPROVAL_POLL_MS: u64 = 100;
const CAPABILITY_APPROVAL_MAX_POLLS: usize = 300;
const MAX_RESOURCE_FRAME_BYTES: usize = 1_048_576;

/// Resources needed by the bridge to handle requests.
#[derive(Clone)]
pub struct BridgeContext {
    pub provider_registry: Arc<ProviderRegistry>,
    pub capability_manager: Arc<CapabilityManager>,
    pub pending_store: Arc<elastos_runtime::capability::pending::PendingRequestStore>,
    /// Capsule identity for token minting (session ID or capsule name)
    pub capsule_id: String,
    /// Runtime principal used to resolve capsule-facing `Users/self` aliases.
    pub principal_id: Option<String>,
    /// Manifest-declared resource ceilings for capsule-requestable authority.
    pub manifest_capabilities: Vec<String>,
    /// Runtime data directory used by protected principal-root storage helpers.
    pub data_dir: Option<PathBuf>,
}

/// Spawn a resource bridge handler for a microVM capsule.
///
/// Listens on a Unix socket that crosvm serial port 2 connects to.
/// Must be called BEFORE starting the VM so the socket exists when crosvm launches.
/// Reads `RequestEnvelope` JSON lines, dispatches to providers,
/// writes `ResponseEnvelope` JSON lines back.
pub async fn spawn_resource_bridge(
    socket_path: &Path,
    _provider_registry: Arc<ProviderRegistry>,
    _session_token: String,
    bridge_ctx: Option<BridgeContext>,
) -> Result<()> {
    // Remove stale socket and create a listener BEFORE crosvm starts.
    // crosvm --serial type=unix-stream connects to this socket on launch.
    let _ = tokio::fs::remove_file(socket_path).await;
    let listener = tokio::net::UnixListener::bind(socket_path)
        .context("Failed to bind microVM resource bridge socket")?;

    let socket_display = socket_path.display().to_string();
    let ctx = bridge_ctx;

    // Accept one bidirectional connection in background — crosvm connects when
    // the VM boots. The supported contract is a single `unix-stream` socket
    // with `input-unix-stream` enabled on the crosvm side.
    tokio::spawn(async move {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("Resource bridge accept failed: {}", e);
                return;
            }
        };
        tracing::info!(
            "Resource microVM bridge: bidirectional connection accepted for {}",
            socket_display
        );
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        loop {
            let line =
                match capability_wait::read_bounded_frame(&mut reader, MAX_RESOURCE_FRAME_BYTES)
                    .await
                {
                    Ok(capability_wait::BoundedFrame::Eof) => break,
                    Ok(capability_wait::BoundedFrame::TooLarge) => {
                        tracing::warn!(
                            "Resource bridge: frame exceeded {} bytes, closing stream",
                            MAX_RESOURCE_FRAME_BYTES
                        );
                        let error = serialize_bridge_response(request_too_large_envelope());
                        let _ = writer.write_all(&error).await;
                        let _ = writer.flush().await;
                        break;
                    }
                    Ok(capability_wait::BoundedFrame::Line(line)) => line,
                    Err(e) => {
                        tracing::debug!("Resource bridge read error: {}", e);
                        break;
                    }
                };

            let (response, delivery_guard) = match handle_request_with_delivery(&line, &ctx).await {
                Ok((resp, guard)) => {
                    tracing::debug!(
                        "[serial-bridge] handled request id={}",
                        resp.get("id").and_then(|value| value.as_u64()).unwrap_or(0)
                    );
                    (resp, guard)
                }
                Err(e) => {
                    tracing::warn!("[serial-bridge] error: {}", e);
                    (
                        serde_json::json!({
                            "id": 0,
                            "response": {"type": "error", "code": "bridge_error", "message": e.to_string()}
                        }),
                        None,
                    )
                }
            };

            let bytes = serialize_bridge_response(response);
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
            if let Some(mut guard) = delivery_guard {
                guard.disarm();
            }
        }
        tracing::info!("Resource bridge closed for {}", socket_display);
    });

    Ok(())
}

/// Parse an action string into a capability Action.
/// Returns None for unrecognized actions instead of silently defaulting.
fn parse_action(s: &str) -> Option<elastos_runtime::capability::Action> {
    use elastos_runtime::capability::Action;
    Some(match s.to_lowercase().as_str() {
        "read" => Action::Read,
        "write" => Action::Write,
        "execute" => Action::Execute,
        "message" => Action::Message,
        "delete" => Action::Delete,
        "admin" => Action::Admin,
        "buy" => Action::Buy,
        _ => return None,
    })
}

fn is_runtime_control_request(request_type: &str) -> bool {
    matches!(
        request_type,
        "list_capsules"
            | "launch_capsule"
            | "stop_capsule"
            | "grant_capability"
            | "revoke_capability"
            | "send_message"
            | "receive_messages"
            | "fetch_content"
            | "storage_read"
            | "storage_write"
            | "provider_call"
    )
}

struct ResourceInvokeDispatch {
    scheme: String,
    operation: String,
    request: serde_json::Value,
    resource: String,
    required_action: Action,
}

/// Why the bridge cannot turn a `resource_invoke` into a provider request.
///
/// `code` is the caller-visible error code; `message` keeps the free-form
/// detail the bridge has always reported.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResourceInvokeError {
    code: &'static str,
    message: String,
}

impl ResourceInvokeError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<String> for ResourceInvokeError {
    fn from(message: String) -> Self {
        Self::new("invalid_resource_invoke", message)
    }
}

impl From<&str> for ResourceInvokeError {
    fn from(message: &str) -> Self {
        Self::new("invalid_resource_invoke", message)
    }
}

impl std::fmt::Display for ResourceInvokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::ops::Deref for ResourceInvokeError {
    type Target = str;

    fn deref(&self) -> &str {
        &self.message
    }
}

impl PartialEq<&str> for ResourceInvokeError {
    fn eq(&self, other: &&str) -> bool {
        self.message == *other
    }
}

fn resource_invoke_dispatch(
    request: &serde_json::Value,
    principal_id: Option<&str>,
) -> Result<ResourceInvokeDispatch, ResourceInvokeError> {
    let uri = request["uri"]
        .as_str()
        .ok_or_else(|| "resource_invoke missing uri".to_string())?;
    if !is_supported_resource_scheme(uri) {
        return Err("resource URI must use elastos:// or localhost://".into());
    }
    if is_system_only_backend_resource(uri) {
        return Err("system backends are not app capabilities; use elastos://content".into());
    }
    let uri = scope_current_user_alias(uri, principal_id)?;

    let operation = request["operation"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "resource_invoke missing operation".to_string())?
        .to_string();

    let scheme = provider_scheme_for_resource_uri(&uri)?;
    let mut body = request
        .get("body")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if scheme == "wallet" {
        if uri != WALLET_STATUS_RESOURCE || operation != "status" {
            return Err(
                "generic Wallet dispatch is limited to read-only elastos://wallet/meta/status; use the private Runtime Wallet Bus for authority-bound operations"
                    .into(),
            );
        }
        body = serde_json::json!({});
    }
    if body.is_null() {
        body = serde_json::json!({});
    }
    if !body.is_object() {
        return Err("resource_invoke body must be a JSON object".into());
    }
    // Runtime binds each object request to its capsule's launch principal.
    // The object provider resolves that principal's root for the operation.
    if scheme == "object" {
        let Some(launch_principal) = principal_id else {
            return Err(ResourceInvokeError::new(
                "principal_context_required",
                "object requests require a principal-scoped launch context",
            ));
        };
        match body.get("principal_id") {
            None | Some(serde_json::Value::Null) => {
                body["principal_id"] = serde_json::Value::String(launch_principal.to_string());
            }
            Some(serde_json::Value::String(named)) if named == launch_principal => {}
            Some(_) => {
                return Err(ResourceInvokeError::new(
                    "object_principal_mismatch",
                    "object request principal_id must match the principal this capsule was launched for",
                ));
            }
        }
    }
    if scheme == "localhost" {
        if let Some(object) = body.as_object_mut() {
            object.remove("token");
        }
        let path = match body.get("path").and_then(|value| value.as_str()) {
            Some(path) => scope_current_user_alias(path, principal_id)?,
            None => uri.to_string(),
        };
        body["path"] = serde_json::Value::String(path);
    }
    if scheme == "chain" && body.get("network").is_none() {
        if let Some(network) = uri
            .strip_prefix("elastos://chain/")
            .and_then(|rest| rest.split('/').next())
            .filter(|network| !network.is_empty() && *network != "meta")
        {
            body["network"] = serde_json::Value::String(network.to_string());
        }
    }
    let resource = build_capability_resource(&scheme, &operation, &body)?;
    let required_action = provider_operation_action(&scheme, &operation).ok_or_else(|| {
        format!("Unsupported provider operation action mapping: {scheme}/{operation}")
    })?;
    ensure_generic_wallet_capability(&resource, required_action)?;
    body["op"] = serde_json::Value::String(operation.clone());

    Ok(ResourceInvokeDispatch {
        scheme,
        operation,
        request: body,
        resource,
        required_action,
    })
}

fn manifest_allows_resource(
    manifest_capabilities: &[String],
    resource: &str,
    principal_id: Option<&str>,
) -> bool {
    let requested = ResourceId::new(resource);
    manifest_capabilities.iter().any(|capability| {
        let pattern = if is_unscoped_current_user_alias(capability) {
            match scope_current_user_alias(capability, principal_id) {
                Ok(scoped) => scoped,
                Err(_) => return false,
            }
        } else {
            capability.clone()
        };
        requested.matches(&ResourceId::new(pattern))
    })
}

fn manifest_denied_response(resource: &str) -> serde_json::Value {
    resource_error_response(
        "manifest_capability_denied",
        &format!("capsule manifest does not declare authority for {resource}"),
    )
}

fn emit_component_invoke_audit(
    bridge_ctx: &BridgeContext,
    audit_id: &str,
    dispatch: &ResourceInvokeDispatch,
    phase: &str,
    outcome: Option<&str>,
) {
    bridge_ctx.pending_store.audit_log().emit(
        elastos_runtime::primitives::audit::AuditEvent::Custom {
            event_type: format!("component.invoke.{phase}"),
            details: serde_json::json!({
                "audit_id": audit_id,
                "capsule_id": bridge_ctx.capsule_id,
                "resource": dispatch.resource,
                "operation": dispatch.operation,
                "outcome": outcome,
            }),
        },
    );
    if let Some(data_dir) = bridge_ctx.data_dir.as_deref() {
        if let Err(err) = record_component_invoke_event(
            data_dir,
            ComponentInvokeAudit {
                capsule_id: &bridge_ctx.capsule_id,
                principal_id: bridge_ctx.principal_id.as_deref(),
                audit_id,
                phase,
                resource: &dispatch.resource,
                operation: &dispatch.operation,
                outcome: outcome.unwrap_or("pending"),
            },
        ) {
            tracing::warn!("failed to persist component invoke audit: {err}");
        }
    }
}

fn finish_component_invoke(
    bridge_ctx: &BridgeContext,
    audit_id: &str,
    dispatch: &ResourceInvokeDispatch,
    outcome: &str,
    mut response: serde_json::Value,
) -> serde_json::Value {
    emit_component_invoke_audit(bridge_ctx, audit_id, dispatch, "completed", Some(outcome));
    if let Some(object) = response.as_object_mut() {
        object.insert(
            "audit".to_string(),
            serde_json::Value::String(audit_id.to_string()),
        );
    }
    response
}

async fn authorize_and_dispatch_resource_invoke(
    request: &serde_json::Value,
    bridge_ctx: &BridgeContext,
) -> serde_json::Value {
    let token_b64 = request["token"].as_str().unwrap_or("");
    let mut dispatch = match resource_invoke_dispatch(request, bridge_ctx.principal_id.as_deref()) {
        Ok(dispatch) => dispatch,
        Err(err) => {
            return resource_error_response(err.code, &err.message);
        }
    };
    let audit_id = format!(
        "component-invoke:{}",
        elastos_runtime::capability::pending::RequestId::new()
    );
    emit_component_invoke_audit(bridge_ctx, &audit_id, &dispatch, "requested", None);

    if !manifest_allows_resource(
        &bridge_ctx.manifest_capabilities,
        &dispatch.resource,
        bridge_ctx.principal_id.as_deref(),
    ) {
        return finish_component_invoke(
            bridge_ctx,
            &audit_id,
            &dispatch,
            "denied",
            manifest_denied_response(&dispatch.resource),
        );
    }

    if token_b64.is_empty() {
        return finish_component_invoke(
            bridge_ctx,
            &audit_id,
            &dispatch,
            "denied",
            resource_error_response(
                "missing_token",
                "resource_invoke requires a capability token",
            ),
        );
    }

    let token = match CapabilityToken::from_base64(token_b64) {
        Ok(token) => token,
        Err(_) => {
            return finish_component_invoke(
                bridge_ctx,
                &audit_id,
                &dispatch,
                "denied",
                resource_error_response("invalid_token", "Invalid capability token"),
            )
        }
    };
    let resource_id = ResourceId::new(&dispatch.resource);
    if bridge_ctx
        .capability_manager
        .validate(
            &token,
            &bridge_ctx.capsule_id,
            dispatch.required_action,
            &resource_id,
            None,
        )
        .await
        .is_err()
    {
        return finish_component_invoke(
            bridge_ctx,
            &audit_id,
            &dispatch,
            "denied",
            resource_error_response("capability_denied", "Capability validation failed"),
        );
    }

    // A model run is bound to this bridge's caller.
    if dispatch.scheme == "model" && dispatch.operation != "offers_list" {
        match crate::api::gateway::bus_model_provider_request(
            &dispatch.operation,
            &dispatch.request,
            bridge_ctx.data_dir.as_deref(),
            bridge_ctx.principal_id.as_deref(),
            &bridge_ctx.capsule_id,
            &format!("capability:{}", token.id()),
            &bridge_ctx.capsule_id,
        ) {
            Ok(stamped) => dispatch.request = stamped,
            Err((code, message)) => {
                let refusal = resource_error_response(code, &message);
                return finish_component_invoke(
                    bridge_ctx, &audit_id, &dispatch, "denied", refusal,
                );
            }
        }
    }

    if let Some(response) = protected_principal_root_resource_response(
        bridge_ctx,
        &dispatch.operation,
        &dispatch.request,
    ) {
        let outcome =
            if response.get("type").and_then(|value| value.as_str()) == Some("resource_result") {
                "ok"
            } else {
                "error"
            };
        return finish_component_invoke(bridge_ctx, &audit_id, &dispatch, outcome, response);
    }

    match bridge_ctx
        .provider_registry
        .send_raw(&dispatch.scheme, &dispatch.request)
        .await
    {
        Ok(result) => finish_component_invoke(
            bridge_ctx,
            &audit_id,
            &dispatch,
            "ok",
            serde_json::json!({
                "type": "resource_result",
                "result": result,
            }),
        ),
        Err(e) => {
            tracing::warn!(
                "Bridge resource_invoke failed for {}/{}: {}",
                dispatch.scheme,
                dispatch.operation,
                e
            );
            finish_component_invoke(
                bridge_ctx,
                &audit_id,
                &dispatch,
                "error",
                resource_error_response("provider_error", "Provider operation failed"),
            )
        }
    }
}

fn protected_principal_root_resource_response(
    bridge_ctx: &BridgeContext,
    operation: &str,
    request: &serde_json::Value,
) -> Option<serde_json::Value> {
    let rooted = principal_root_read_write_uri(operation, request)?;

    let Some(principal_id) = bridge_ctx.principal_id.as_deref() else {
        return Some(resource_error_response(
            "principal_context_required",
            "localhost://Users requires a principal-scoped launch context",
        ));
    };
    let localhost_root = crate::auth::principal_localhost_root(principal_id);
    if rooted != localhost_root && !rooted.starts_with(&format!("{localhost_root}/")) {
        return Some(resource_error_response(
            "principal_context_required",
            "localhost://Users roots must use Users/self or the active principal root",
        ));
    }
    let Some(data_dir) = bridge_ctx.data_dir.as_deref() else {
        return Some(resource_error_response(
            "principal_context_required",
            "principal-root storage requires a local runtime data directory",
        ));
    };

    match crate::auth::load_principal_root_protection(data_dir, principal_id, &localhost_root) {
        Ok(Some(_)) => {}
        Ok(None) => return None,
        Err(err) => {
            return Some(resource_error_response(
                "principal_root_protection_invalid",
                &err.to_string(),
            ));
        }
    }

    let Some(path) = rooted_localhost_fs_path(data_dir, &rooted) else {
        return Some(resource_error_response(
            "invalid_localhost_path",
            "invalid principal-root object path",
        ));
    };

    match operation {
        "read" => {
            let bytes = match crate::auth::read_principal_root_object(
                data_dir,
                principal_id,
                &localhost_root,
                &rooted,
                &path,
            ) {
                Ok(bytes) => bytes,
                Err(err) => return Some(provider_error_result("read_failed", &err.to_string())),
            };
            let bytes = apply_read_window(
                bytes,
                request.get("offset").and_then(|value| value.as_u64()),
                request.get("length").and_then(|value| value.as_u64()),
            );
            Some(provider_ok_result(serde_json::json!({
                "content": bytes,
                "size": bytes.len(),
            })))
        }
        "write" => {
            let content = match request_content_bytes(request) {
                Ok(content) => content,
                Err(message) => return Some(resource_error_response("invalid_content", &message)),
            };
            let append = request
                .get("append")
                .and_then(|value| value.as_bool())
                .unwrap_or(false);
            let bytes = if append && path.is_file() {
                match crate::auth::read_principal_root_object(
                    data_dir,
                    principal_id,
                    &localhost_root,
                    &rooted,
                    &path,
                ) {
                    Ok(mut existing) => {
                        existing.extend_from_slice(&content);
                        existing
                    }
                    Err(err) => {
                        return Some(provider_error_result("read_failed", &err.to_string()))
                    }
                }
            } else {
                content.clone()
            };
            match crate::auth::write_principal_root_object(
                data_dir,
                principal_id,
                &localhost_root,
                &rooted,
                &path,
                &bytes,
            ) {
                Ok(()) => Some(provider_ok_result(serde_json::json!({
                    "bytes_written": content.len(),
                }))),
                Err(err) => Some(provider_error_result("write_failed", &err.to_string())),
            }
        }
        _ => None,
    }
}

fn principal_root_read_write_uri(operation: &str, request: &serde_json::Value) -> Option<String> {
    if !matches!(operation, "read" | "write") {
        return None;
    }
    let object_uri = request
        .get("path")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    let rooted = rooted_localhost_uri(object_uri)?;
    rooted.starts_with("localhost://Users/").then_some(rooted)
}

fn request_content_bytes(request: &serde_json::Value) -> Result<Vec<u8>, String> {
    let Some(value) = request.get("content") else {
        return Err("write request missing content".to_string());
    };
    if let Some(text) = value.as_str() {
        return Ok(text.as_bytes().to_vec());
    }
    serde_json::from_value::<Vec<u8>>(value.clone())
        .map_err(|err| format!("write content must be bytes or string: {err}"))
}

fn apply_read_window(bytes: Vec<u8>, offset: Option<u64>, length: Option<u64>) -> Vec<u8> {
    let start = offset.unwrap_or(0) as usize;
    if start >= bytes.len() {
        return Vec::new();
    }
    let end = match length {
        Some(length) => start.saturating_add(length as usize).min(bytes.len()),
        None => bytes.len(),
    };
    bytes[start..end].to_vec()
}

fn provider_ok_result(data: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "type": "resource_result",
        "result": {
            "status": "ok",
            "data": data,
        },
    })
}

fn provider_error_result(code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "resource_result",
        "result": {
            "status": "error",
            "code": code,
            "message": message,
        },
    })
}

fn resource_error_response(code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "error",
        "code": code,
        "message": message,
    })
}

fn bridge_error_envelope(id: u64, code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "response": resource_error_response(code, message),
    })
}

fn request_too_large_envelope() -> serde_json::Value {
    bridge_error_envelope(
        0,
        "request_too_large",
        "resource frame exceeds maximum size",
    )
}

fn response_too_large_envelope(id: u64) -> serde_json::Value {
    bridge_error_envelope(
        id,
        "response_too_large",
        "resource response exceeds maximum size",
    )
}

fn serialize_bridge_response(response: serde_json::Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&response).unwrap_or_default();
    if bytes.len() > MAX_RESOURCE_FRAME_BYTES {
        let id = response
            .get("id")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        bytes = serde_json::to_vec(&response_too_large_envelope(id)).unwrap_or_default();
    }
    bytes.push(b'\n');
    bytes
}

/// Apply the same area-root refusal at the capsule bridge and session HTTP routes.
/// Empty, white-space-only, and current-directory segments, including a single dot
/// with surrounding white space, do not count as children; parent segments are
/// refused before any capability or provider lookup.
pub(crate) fn reject_localhost_user_area_root(path_or_uri: &str) -> Result<(), String> {
    reject_localhost_user_area(path_or_uri, false)
}

pub(crate) fn reject_localhost_user_area_path(path_or_uri: &str) -> Result<(), String> {
    reject_localhost_user_area(path_or_uri, true)
}

fn reject_localhost_user_area(path_or_uri: &str, include_children: bool) -> Result<(), String> {
    let Some(rooted) = rooted_localhost_uri(path_or_uri) else {
        return Ok(());
    };
    let mut segments = rooted.trim_start_matches("localhost://").split('/');
    let root = segments.next().unwrap_or_default();
    let mut has_child = false;
    for segment in segments {
        match segment {
            "" | "." => {}
            _ if matches!(segment.trim(), "" | ".") => {}
            ".." => return Err("localhost paths cannot contain ..".to_string()),
            _ => has_child = true,
        }
    }
    if (include_children || !has_child) && matches!(root, "Users" | "UsersAI") {
        return Err("Capsules cannot access a localhost user area root".to_string());
    }
    Ok(())
}

fn scope_current_user_alias(
    uri_or_resource: &str,
    principal_id: Option<&str>,
) -> Result<String, String> {
    let Some(rooted) = rooted_localhost_uri(uri_or_resource) else {
        return Ok(uri_or_resource.to_string());
    };
    reject_localhost_user_area_root(&rooted)?;

    if is_unscoped_current_user_alias(&rooted) {
        let Some(principal_id) = principal_id else {
            return Err(
                "localhost://Users/self requires a principal-scoped launch context".to_string(),
            );
        };
        let principal_root = crate::auth::principal_localhost_root(principal_id);
        if rooted == "localhost://Users/self" {
            return Ok(principal_root);
        }
        let rest = rooted
            .strip_prefix("localhost://Users/self/")
            .ok_or_else(|| format!("Invalid current-user alias: {uri_or_resource}"))?;
        return Ok(format!("{principal_root}/{rest}"));
    }

    if rooted.starts_with("localhost://Users/") {
        let Some(principal_id) = principal_id else {
            return Err("localhost://Users requires a principal-scoped launch context".to_string());
        };
        let principal_root = crate::auth::principal_localhost_root(principal_id);
        if rooted == principal_root || rooted.starts_with(&format!("{principal_root}/")) {
            return Ok(rooted);
        }
        return Err(
            "localhost://Users roots must use Users/self or the active principal root".to_string(),
        );
    }

    Ok(rooted)
}

fn is_unscoped_current_user_alias(uri_or_resource: &str) -> bool {
    let Some(rooted) = rooted_localhost_uri(uri_or_resource) else {
        return false;
    };
    rooted == "localhost://Users/self" || rooted.starts_with("localhost://Users/self/")
}

fn provider_scheme_for_resource_uri(uri: &str) -> Result<String, String> {
    if uri.starts_with("localhost://") {
        if rooted_localhost_uri(uri).is_none() {
            return Err(format!("Invalid rooted localhost URI: {}", uri));
        }
        return Ok("localhost".to_string());
    }

    let rest = uri
        .strip_prefix("elastos://")
        .ok_or_else(|| "resource URI must use elastos:// or localhost://".to_string())?;
    let scheme = rest
        .split(['/', '?', '#'])
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "elastos URI missing provider".to_string())?;
    Ok(scheme.to_string())
}

pub(crate) async fn handle_component_resource_request_encoded(
    line: &str,
    ctx: BridgeContext,
) -> Result<String> {
    encode_with_delivery(handle_request_with_delivery(line, &Some(ctx)).await)
}

fn encode_with_delivery(
    res: Result<(
        serde_json::Value,
        Option<capability_wait::CapabilityDeliveryGuard>,
    )>,
) -> Result<String> {
    let (resp, guard) = res?;
    let encoded = serde_json::to_string(&resp)?;
    if let Some(mut guard) = guard {
        guard.disarm();
    }
    Ok(encoded)
}

/// Handle a single request from a component capsule host call.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn handle_component_resource_request(
    line: &str,
    ctx: BridgeContext,
) -> Result<serde_json::Value> {
    handle_request(line, &Some(ctx)).await
}

/// Handle a single request from the guest capsule.
#[cfg_attr(not(test), allow(dead_code))]
async fn handle_request(line: &str, ctx: &Option<BridgeContext>) -> Result<serde_json::Value> {
    let (resp, guard) = handle_request_with_delivery(line, ctx).await?;
    if let Some(mut guard) = guard {
        guard.disarm();
    }
    Ok(resp)
}

async fn handle_request_with_delivery(
    line: &str,
    ctx: &Option<BridgeContext>,
) -> Result<(
    serde_json::Value,
    Option<capability_wait::CapabilityDeliveryGuard>,
)> {
    if line.len() > MAX_RESOURCE_FRAME_BYTES {
        return Ok((request_too_large_envelope(), None));
    }
    if let Some(err) = capability_wait::check_request_capability_frame_size(line) {
        return Ok((err, None));
    }

    let envelope: serde_json::Value =
        serde_json::from_str(line.trim()).context("Invalid JSON from guest")?;

    let id = envelope["id"].as_u64().unwrap_or(0);
    let request = &envelope["request"];
    let request_type = request["type"].as_str().unwrap_or("");
    let mut delivery_guard = None;

    let response = match request_type {
        "resource_invoke" => {
            let bridge_ctx = ctx
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("no bridge context"))?;
            authorize_and_dispatch_resource_invoke(request, bridge_ctx).await
        }

        "request_capability" => {
            let resource = request["resource"].as_str().unwrap_or("");
            let action_str = request["action"].as_str().unwrap_or("execute");
            let reason = request["reason"].as_str().unwrap_or("").to_string();
            if let Some(err) = capability_wait::validate_capability_request_bounds(
                &serde_json::json!(id),
                resource,
                &reason,
            ) {
                return Ok((err, None));
            }

            if let Some(ctx) = ctx {
                if !is_supported_resource_scheme(resource) {
                    return Ok((
                        serde_json::json!({
                            "id": id,
                            "response": {
                                "type": "error",
                                "code": "unsupported_resource",
                                "message": "capability resources must use elastos:// or localhost://",
                            },
                        }),
                        None,
                    ));
                }
                if is_system_only_backend_resource(resource) {
                    return Ok((
                        serde_json::json!({
                            "id": id,
                            "response": {
                                "type": "error",
                                "code": "system_backend_denied",
                                "message": "system backends are not app capabilities; use elastos://content",
                            },
                        }),
                        None,
                    ));
                }
                let scoped_resource =
                    match scope_current_user_alias(resource, ctx.principal_id.as_deref()) {
                        Ok(resource) => resource,
                        Err(message) => {
                            return Ok((
                                serde_json::json!({
                                    "id": id,
                                    "response": {
                                        "type": "error",
                                        "code": "principal_context_required",
                                        "message": message,
                                    },
                                }),
                                None,
                            ));
                        }
                    };
                let resource = scoped_resource.as_str();
                let action = match parse_action(action_str) {
                    Some(a) => a,
                    None => {
                        return Ok((
                            serde_json::json!({
                                "id": id,
                                "response": {
                                    "type": "error",
                                    "code": "invalid_action",
                                    "message": format!("Unknown action: {}", action_str),
                                }
                            }),
                            None,
                        ));
                    }
                };
                if let Err(message) = ensure_generic_wallet_capability(resource, action) {
                    return Ok((
                        serde_json::json!({
                            "id": id,
                            "response": {
                                "type": "error",
                                "code": "generic_wallet_denied",
                                "message": message,
                            },
                        }),
                        None,
                    ));
                }
                if !manifest_allows_resource(
                    &ctx.manifest_capabilities,
                    resource,
                    ctx.principal_id.as_deref(),
                ) {
                    return Ok((
                        serde_json::json!({
                            "id": id,
                            "response": manifest_denied_response(resource),
                        }),
                        None,
                    ));
                }
                let resource_id = elastos_runtime::capability::ResourceId::new(resource);

                // Create a pending request — the shell decides whether to grant.
                let pending = ctx
                    .pending_store
                    .create_request_with_reason(
                        elastos_runtime::session::SessionId(ctx.capsule_id.clone()),
                        resource_id.clone(),
                        action,
                        reason,
                    )
                    .await;
                let request_id = pending.id.to_string();

                if pending.is_denied() {
                    tracing::info!(
                        "bridge: denied {} {} for capsule '{}' (capacity)",
                        action,
                        resource,
                        ctx.capsule_id,
                    );
                    serde_json::json!({
                        "type": "error",
                        "code": "denied",
                        "message": "capability request denied (too many pending)",
                    })
                } else {
                    let (resp, guard) = capability_wait::await_local_capability_token(
                        Arc::clone(&ctx.pending_store),
                        Arc::clone(&ctx.capability_manager),
                        &ctx.capsule_id,
                        &request_id,
                        action,
                        resource,
                    )
                    .await;
                    delivery_guard = guard;
                    resp
                }
            } else {
                // Infrastructure trust domain: this capsule was launched without
                // a capability context (e.g. gateway service-plane capsules).
                // Capability requests are denied — infrastructure capsules should
                // not need user-facing capabilities.
                tracing::warn!(
                    "bridge: infrastructure capsule requested capability {} {} (denied)",
                    resource,
                    action_str,
                );
                serde_json::json!({
                    "type": "error",
                    "code": "infrastructure_capsule",
                    "message": "infrastructure capsules do not participate in user capability approval",
                })
            }
        }

        "ping" => serde_json::json!({"type": "pong"}),

        "get_runtime_info" => serde_json::json!({
            "type": "runtime_info",
            "version": env!("ELASTOS_VERSION"),
            "capsule_count": 0,
        }),

        request_type if is_runtime_control_request(request_type) => serde_json::json!({
            "type": "error",
            "code": "not_capsule_kernel_abi",
            "message": format!("{} is not exposed through the capsule kernel ABI", request_type),
        }),

        _ => serde_json::json!({
            "type": "error",
            "code": "unknown_request",
            "message": format!("Unknown request type: {}", request_type),
        }),
    };

    Ok((
        serde_json::json!({
            "id": id,
            "response": response,
        }),
        delivery_guard,
    ))
}

pub(super) fn encode_bridge_capability_token(
    token: &elastos_runtime::capability::token::CapabilityToken,
) -> String {
    token.to_base64().unwrap_or_default()
}

pub async fn handle_remote_request(
    line: &str,
    api_url: &str,
    client_token: &str,
    capsule_id: &str,
    manifest_capabilities: &[String],
    principal_id: Option<&str>,
) -> Result<serde_json::Value> {
    handle_remote_request_with_audit_dir(
        line,
        api_url,
        client_token,
        capsule_id,
        manifest_capabilities,
        principal_id,
        None,
    )
    .await
}

pub async fn handle_remote_request_with_audit_dir(
    line: &str,
    api_url: &str,
    client_token: &str,
    capsule_id: &str,
    manifest_capabilities: &[String],
    principal_id: Option<&str>,
    audit_data_dir: Option<&Path>,
) -> Result<serde_json::Value> {
    let (resp, guard) = handle_remote_request_with_audit_dir_delivery(
        line,
        api_url,
        client_token,
        capsule_id,
        manifest_capabilities,
        principal_id,
        audit_data_dir,
    )
    .await?;
    if let Some(mut guard) = guard {
        guard.disarm();
    }
    Ok(resp)
}

pub async fn handle_remote_request_encoded_with_audit_dir(
    line: &str,
    api_url: &str,
    client_token: &str,
    capsule_id: &str,
    manifest_capabilities: &[String],
    principal_id: Option<&str>,
    audit_data_dir: Option<&Path>,
) -> Result<String> {
    encode_with_delivery(
        handle_remote_request_with_audit_dir_delivery(
            line,
            api_url,
            client_token,
            capsule_id,
            manifest_capabilities,
            principal_id,
            audit_data_dir,
        )
        .await,
    )
}

async fn handle_remote_request_with_audit_dir_delivery(
    line: &str,
    api_url: &str,
    client_token: &str,
    capsule_id: &str,
    manifest_capabilities: &[String],
    principal_id: Option<&str>,
    audit_data_dir: Option<&Path>,
) -> Result<(
    serde_json::Value,
    Option<capability_wait::CapabilityDeliveryGuard>,
)> {
    if line.len() > MAX_RESOURCE_FRAME_BYTES {
        return Ok((request_too_large_envelope(), None));
    }
    if let Some(err) = capability_wait::check_request_capability_frame_size(line) {
        return Ok((err, None));
    }

    let api_base = LoopbackHttpBaseUrl::parse(api_url).map_err(|e| {
        anyhow::anyhow!(
            "attached component bridge requires a local runtime API URL; rejecting remote transport: {}",
            e
        )
    })?;

    let envelope: serde_json::Value =
        serde_json::from_str(line.trim()).context("Invalid JSON from guest")?;

    let id = envelope["id"].as_u64().unwrap_or(0);
    let request = &envelope["request"];
    let request_type = request["type"].as_str().unwrap_or("");
    let client = reqwest::Client::new();

    let wrap =
        |resp: serde_json::Value| Ok((serde_json::json!({"id": id, "response": resp}), None));

    let response = match request_type {
        "resource_invoke" => {
            if request["uri"]
                .as_str()
                .is_some_and(|uri| provider_scheme_for_resource_uri(uri).as_deref() == Ok("object"))
            {
                return wrap(resource_error_response(
                    "principal_context_required",
                    "principal-root storage requires an in-runtime protected storage bridge",
                ));
            }
            let dispatch = match resource_invoke_dispatch(request, principal_id) {
                Ok(dispatch) => dispatch,
                Err(err) => {
                    return wrap(serde_json::json!({
                        "type": "error",
                        "code": err.code,
                        "message": err.message,
                    }));
                }
            };
            let cap_token = request["token"].as_str().unwrap_or("");
            if !manifest_allows_resource(manifest_capabilities, &dispatch.resource, principal_id) {
                return wrap(manifest_denied_response(&dispatch.resource));
            }
            if cap_token.is_empty() {
                return wrap(resource_error_response(
                    "missing_token",
                    "resource_invoke requires a capability token",
                ));
            }
            if principal_root_read_write_uri(&dispatch.operation, &dispatch.request).is_some() {
                return wrap(resource_error_response(
                    "principal_context_required",
                    "principal-root storage requires an in-runtime protected storage bridge",
                ));
            }
            if dispatch.scheme == "model" && dispatch.operation != "offers_list" {
                return wrap(resource_error_response(
                    "principal_context_required",
                    "model runs require the in-runtime Bus bridge, which binds them to a principal",
                ));
            }

            let audit_id = format!(
                "component-invoke:{}",
                elastos_runtime::capability::pending::RequestId::new()
            );
            if let Some(data_dir) = audit_data_dir {
                record_component_invoke_event(
                    data_dir,
                    ComponentInvokeAudit {
                        capsule_id,
                        principal_id,
                        audit_id: &audit_id,
                        phase: "requested",
                        resource: &dispatch.resource,
                        operation: &dispatch.operation,
                        outcome: "pending",
                    },
                )?;
            }

            tracing::debug!(
                "[remote-resource-bridge] resource_invoke {}/{} token_present={}",
                dispatch.scheme,
                dispatch.operation,
                !cap_token.is_empty()
            );

            let req = client
                .post(api_base.join(&format!(
                    "/api/provider/{}/{}",
                    dispatch.scheme, dispatch.operation
                ))?)
                .header("Authorization", format!("Bearer {}", client_token))
                .header("X-Elastos-Capsule-Id", capsule_id)
                .header("X-Capability-Token", cap_token)
                .json(&dispatch.request);

            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    if let Some(data_dir) = audit_data_dir {
                        record_component_invoke_event(
                            data_dir,
                            ComponentInvokeAudit {
                                capsule_id,
                                principal_id,
                                audit_id: &audit_id,
                                phase: "completed",
                                resource: &dispatch.resource,
                                operation: &dispatch.operation,
                                outcome: "error",
                            },
                        )?;
                    }
                    return Err(err.into());
                }
            };
            let status = resp.status();
            let body: serde_json::Value = resp.json().await?;
            tracing::debug!(
                "[remote-resource-bridge] {}/{} -> {}",
                dispatch.scheme,
                dispatch.operation,
                status
            );
            if let Some(data_dir) = audit_data_dir {
                record_component_invoke_event(
                    data_dir,
                    ComponentInvokeAudit {
                        capsule_id,
                        principal_id,
                        audit_id: &audit_id,
                        phase: "completed",
                        resource: &dispatch.resource,
                        operation: &dispatch.operation,
                        outcome: if status.is_success() { "ok" } else { "error" },
                    },
                )?;
            }
            serde_json::json!({
                "type": "resource_result",
                "result": body,
                "audit": audit_id,
            })
        }
        "request_capability" => {
            let resource = request["resource"].as_str().unwrap_or("");
            let action_str = request["action"].as_str().unwrap_or("execute");
            let reason = request["reason"].as_str().unwrap_or("");
            if let Some(err) = capability_wait::validate_capability_request_bounds(
                &serde_json::json!(id),
                resource,
                reason,
            ) {
                return Ok((err, None));
            }

            let scoped_resource = match scope_current_user_alias(resource, principal_id) {
                Ok(resource) => resource,
                Err(message) => {
                    return Ok((
                        serde_json::json!({
                            "id": id,
                            "response": {
                                "type": "error",
                                "code": "principal_context_required",
                                "message": message,
                            }
                        }),
                        None,
                    ));
                }
            };
            let resource = scoped_resource.as_str();
            if is_wallet_resource(resource) {
                let action = match parse_action(action_str) {
                    Some(action) => action,
                    None => {
                        return Ok((
                            bridge_error_envelope(
                                id,
                                "invalid_action",
                                &format!("Unknown action: {action_str}"),
                            ),
                            None,
                        ));
                    }
                };
                if let Err(message) = ensure_generic_wallet_capability(resource, action) {
                    return Ok((
                        bridge_error_envelope(id, "generic_wallet_denied", &message),
                        None,
                    ));
                }
            }
            if !manifest_allows_resource(manifest_capabilities, resource, principal_id) {
                return Ok((
                    serde_json::json!({
                        "id": id,
                        "response": manifest_denied_response(resource),
                    }),
                    None,
                ));
            }

            return capability_wait::dispatch_remote_capability_request(
                id,
                &client,
                &api_base,
                client_token,
                resource,
                action_str,
                reason,
            )
            .await;
        }
        "ping" => serde_json::json!({"type": "pong"}),
        "get_runtime_info" => serde_json::json!({
            "type": "runtime_info",
            "version": env!("ELASTOS_VERSION"),
            "capsule_count": 0,
        }),
        request_type if is_runtime_control_request(request_type) => serde_json::json!({
            "type": "error",
            "code": "not_capsule_kernel_abi",
            "message": format!("{} is not exposed through the capsule kernel ABI", request_type),
        }),

        _ => serde_json::json!({
            "type": "error",
            "code": "unknown_request",
            "message": format!("Unknown request type: {}", request_type),
        }),
    };

    Ok((
        serde_json::json!({
            "id": id,
            "response": response,
        }),
        None,
    ))
}

struct ComponentInvokeAudit<'a> {
    capsule_id: &'a str,
    principal_id: Option<&'a str>,
    audit_id: &'a str,
    phase: &'a str,
    resource: &'a str,
    operation: &'a str,
    outcome: &'a str,
}

fn record_component_invoke_event(data_dir: &Path, event: ComponentInvokeAudit<'_>) -> Result<()> {
    let occurred_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    crate::auth::append_audit_event(
        data_dir,
        RuntimeAuditEventV1 {
            schema: RuntimeAuditEventV1::SCHEMA.to_string(),
            event_id: format!("audit:{}", random_hex(16)),
            event_type: format!("component.invoke.{}", event.phase),
            principal_id: event.principal_id.map(ToString::to_string),
            proof_binding_id: None,
            session_id: Some(event.capsule_id.to_string()),
            challenge_id: Some(event.audit_id.to_string()),
            capsule_id: Some(event.capsule_id.to_string()),
            result: event.outcome.to_string(),
            reason: format!("{} {}", event.operation, event.resource),
            occurred_at,
            signer_did: None,
            signature: None,
        },
    )
}

fn random_hex(bytes_len: usize) -> String {
    let mut bytes = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use ed25519_dalek::SigningKey;
    use elastos_runtime::{
        capability::token::{Action, CapabilityToken, ResourceId, TokenConstraints},
        primitives::time::SecureTimestamp,
        provider::{Provider, ProviderError, ResourceRequest, ResourceResponse},
    };
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct CapturingProvider {
        requests: Mutex<Vec<serde_json::Value>>,
    }

    impl CapturingProvider {
        async fn requests(&self) -> Vec<serde_json::Value> {
            self.requests.lock().await.clone()
        }
    }

    #[async_trait::async_trait]
    impl Provider for CapturingProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "raw provider fixture does not implement ResourceRequest".to_string(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["localhost"]
        }

        fn name(&self) -> &'static str {
            "capturing-localhost"
        }

        async fn send_raw(
            &self,
            request: &serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            self.requests.lock().await.push(request.clone());
            Ok(serde_json::json!({
                "status": "ok",
                "data": {
                    "ok": true
                }
            }))
        }
    }

    #[derive(Default)]
    struct CapturingWalletProvider {
        requests: Mutex<Vec<serde_json::Value>>,
    }

    impl CapturingWalletProvider {
        async fn requests(&self) -> Vec<serde_json::Value> {
            self.requests.lock().await.clone()
        }
    }

    #[async_trait::async_trait]
    impl Provider for CapturingWalletProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "raw wallet fixture does not implement ResourceRequest".to_string(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["wallet"]
        }

        fn name(&self) -> &'static str {
            "capturing-wallet"
        }

        async fn send_raw(
            &self,
            request: &serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            self.requests.lock().await.push(request.clone());
            Ok(serde_json::json!({
                "status": "ok",
                "request_id": "wallet-approval:test"
            }))
        }
    }

    fn bridge_context() -> BridgeContext {
        let audit_log = Arc::new(elastos_runtime::primitives::audit::AuditLog::new());
        let store = Arc::new(elastos_runtime::capability::CapabilityStore::new());
        let metrics = Arc::new(elastos_runtime::primitives::metrics::MetricsManager::new());
        let capability_manager = Arc::new(elastos_runtime::capability::CapabilityManager::new(
            store,
            audit_log.clone(),
            metrics,
        ));

        BridgeContext {
            provider_registry: Arc::new(elastos_runtime::provider::ProviderRegistry::new()),
            capability_manager,
            pending_store: Arc::new(
                elastos_runtime::capability::pending::PendingRequestStore::new(audit_log),
            ),
            capsule_id: "test-capsule".to_string(),
            principal_id: None,
            manifest_capabilities: vec![
                "localhost://Local/SharedByLocalUsersAndBots/Home/*".to_string()
            ],
            data_dir: None,
        }
    }

    #[test]
    fn manifest_bound_users_self_matches_active_principal_root_only_with_context() {
        let principal_id = "person:local:abc123";
        let resource = format!(
            "{}/.AppData/LocalHost/Chat/state.json",
            crate::auth::principal_localhost_root(principal_id)
        );
        let bounds = vec!["localhost://Users/self/.AppData/LocalHost/Chat/*".to_string()];

        assert!(manifest_allows_resource(
            &bounds,
            &resource,
            Some(principal_id)
        ));
        assert!(!manifest_allows_resource(&bounds, &resource, None));
    }

    fn bridge_token(ctx: &BridgeContext, resource: &str, action: Action) -> String {
        let token = ctx.capability_manager.grant(
            &ctx.capsule_id,
            ResourceId::new(resource),
            action,
            TokenConstraints::default(),
            None,
        );
        encode_bridge_capability_token(&token)
    }

    #[test]
    fn test_parse_action_known() {
        assert!(parse_action("read").is_some());
        assert!(parse_action("write").is_some());
        assert!(parse_action("execute").is_some());
        assert!(parse_action("message").is_some());
        assert!(parse_action("delete").is_some());
        assert!(parse_action("admin").is_some());
        assert!(parse_action("buy").is_some());
    }

    #[test]
    fn test_parse_action_unknown_rejected() {
        assert!(parse_action("INVALID").is_none());
        assert!(parse_action("").is_none());
        assert!(parse_action("drop_table").is_none());
    }

    #[test]
    fn test_parse_action_case_insensitive() {
        assert!(parse_action("READ").is_some());
        assert!(parse_action("Write").is_some());
        assert!(parse_action("EXECUTE").is_some());
    }

    #[test]
    fn test_runtime_control_request_classification() {
        assert!(is_runtime_control_request("launch_capsule"));
        assert!(is_runtime_control_request("storage_read"));
        assert!(is_runtime_control_request("provider_call"));
        assert!(!is_runtime_control_request("resource_invoke"));
        assert!(!is_runtime_control_request("request_capability"));
    }

    #[test]
    fn resource_invoke_dispatch_uses_uri_resource_contract() {
        let dispatch = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": "localhost://Local/SharedByLocalUsersAndBots/Home/a.md",
                "operation": "read",
                "body": {}
            }),
            None,
        )
        .expect("localhost resource invoke should dispatch");

        assert_eq!(dispatch.scheme, "localhost");
        assert_eq!(dispatch.operation, "read");
        assert_eq!(
            dispatch.resource,
            "localhost://Local/SharedByLocalUsersAndBots/Home/a.md"
        );
        assert_eq!(
            dispatch
                .request
                .get("path")
                .and_then(|value| value.as_str()),
            Some("localhost://Local/SharedByLocalUsersAndBots/Home/a.md")
        );
    }

    #[test]
    fn resource_invoke_dispatch_rejects_unscoped_current_user_alias() {
        let result = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": "localhost://Users/self/Documents/a.md",
                "operation": "read",
                "body": {}
            }),
            None,
        );
        assert!(
            result.is_err(),
            "capsule-kernel Users/self requires a principal context"
        );
        let error = result.err().unwrap();

        assert_eq!(
            error,
            "localhost://Users/self requires a principal-scoped launch context"
        );
    }

    #[test]
    fn resource_invoke_dispatch_scopes_current_user_alias_with_principal() {
        let principal_id = "person:local:test-principal";
        let expected_root = crate::auth::principal_localhost_root(principal_id);
        let dispatch = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": "localhost://Users/self/Documents/a.md",
                "operation": "read",
                "body": {}
            }),
            Some(principal_id),
        )
        .expect("principal-scoped current-user alias should dispatch");

        let expected_path = format!("{expected_root}/Documents/a.md");
        assert_eq!(dispatch.resource, expected_path);
        assert_eq!(
            dispatch
                .request
                .get("path")
                .and_then(|value| value.as_str()),
            Some(expected_path.as_str())
        );
    }

    #[test]
    fn resource_invoke_dispatch_allows_active_explicit_principal_root() {
        let principal_id = "person:local:test-principal";
        let principal_root = crate::auth::principal_localhost_root(principal_id);
        let path = format!("{principal_root}/Documents/a.md");
        let dispatch = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": path,
                "operation": "read",
                "body": {}
            }),
            Some(principal_id),
        )
        .expect("active explicit principal root should dispatch");

        assert_eq!(dispatch.resource, path);
    }

    #[test]
    fn resource_invoke_dispatch_rejects_foreign_principal_root() {
        let active_principal_id = "person:local:active";
        let foreign_root = crate::auth::principal_localhost_root("person:local:foreign");
        let result = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": format!("{foreign_root}/Documents/a.md"),
                "operation": "read",
                "body": {}
            }),
            Some(active_principal_id),
        );

        assert_eq!(
            result.err().as_deref(),
            Some("localhost://Users roots must use Users/self or the active principal root")
        );
    }

    #[test]
    fn resource_invoke_dispatch_derives_chain_network() {
        let dispatch = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": "elastos://chain/esc-mainnet/block_number",
                "operation": "block_number",
                "body": {}
            }),
            None,
        )
        .expect("chain resource invoke should dispatch");

        assert_eq!(dispatch.scheme, "chain");
        assert_eq!(
            dispatch
                .request
                .get("network")
                .and_then(|value| value.as_str()),
            Some("esc-mainnet")
        );
        assert_eq!(
            dispatch.resource,
            "elastos://chain/esc-mainnet/block_number"
        );
    }

    #[test]
    fn resource_invoke_dispatch_refuses_non_object_body() {
        let targets = [
            (
                "localhost://Local/SharedByLocalUsersAndBots/Home/a.md",
                "read",
            ),
            ("elastos://chain/esc-mainnet/block_number", "block_number"),
            ("elastos://content/status", "status"),
        ];
        for (uri, operation) in targets {
            for body in [
                serde_json::json!(["a"]),
                serde_json::json!("a"),
                serde_json::json!(1),
                serde_json::json!(true),
            ] {
                let result = resource_invoke_dispatch(
                    &serde_json::json!({
                        "type": "resource_invoke",
                        "uri": uri,
                        "operation": operation,
                        "body": body
                    }),
                    None,
                );
                assert_eq!(
                    result.err().as_deref(),
                    Some("resource_invoke body must be a JSON object"),
                    "{uri} with body {body}"
                );
            }
            let dispatch = resource_invoke_dispatch(
                &serde_json::json!({
                    "type": "resource_invoke",
                    "uri": uri,
                    "operation": operation,
                    "body": null
                }),
                None,
            )
            .unwrap_or_else(|err| panic!("{uri} with null body should dispatch: {err}"));
            assert_eq!(dispatch.request["op"], operation);
        }
    }

    #[test]
    fn resource_invoke_dispatch_rejects_wallet_signing_and_raw_contract() {
        for (uri, operation) in [
            (
                "elastos://wallet/eip155:20/sign/transaction_intent",
                "request_signature",
            ),
            ("elastos://wallet/account/list", "accounts"),
            ("elastos://wallet/meta/status", "wallet_contract"),
        ] {
            let error = resource_invoke_dispatch(
                &serde_json::json!({
                    "type": "resource_invoke",
                    "uri": uri,
                    "operation": operation,
                    "body": {
                        "principal_id": "caller-selected-principal",
                        "token": "caller-selected-token"
                    }
                }),
                None,
            )
            .err()
            .expect("generic Wallet operations must fail closed");

            assert!(error.contains("private Runtime Wallet Bus"), "{error}");
        }
    }

    #[test]
    fn resource_invoke_dispatch_bounds_wallet_status_body() {
        let dispatch = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": "elastos://wallet/meta/status",
                "operation": "status",
                "body": {
                    "principal_id": "caller-selected-principal",
                    "token": "caller-selected-token",
                    "request": {"op": "wallet_contract"}
                }
            }),
            None,
        )
        .expect("read-only Wallet status should remain available");

        assert_eq!(dispatch.scheme, "wallet");
        assert_eq!(dispatch.operation, "status");
        assert_eq!(dispatch.resource, WALLET_STATUS_RESOURCE);
        assert_eq!(dispatch.required_action, Action::Read);
        assert_eq!(dispatch.request, serde_json::json!({"op": "status"}));
    }

    #[test]
    fn test_bridge_capability_token_encoding_matches_runtime_transport() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let mut token = CapabilityToken::new(
            "test-capsule".to_string(),
            verifying_key.to_bytes(),
            ResourceId::new("elastos://peer/*"),
            Action::Execute,
            TokenConstraints::default(),
            SecureTimestamp::now(),
            None,
        );
        token.sign(&signing_key);

        let encoded = encode_bridge_capability_token(&token);
        assert!(!encoded.starts_with('{'));

        let decoded =
            CapabilityToken::from_base64(&encoded).expect("bridge token should decode as base64");
        assert_eq!(token.id(), decoded.id());
        assert_eq!(token.capsule(), decoded.capsule());
        assert_eq!(token.action(), decoded.action());
    }

    #[tokio::test]
    async fn handle_remote_request_rejects_non_loopback_api_url() {
        let err = handle_remote_request(
            r#"{"id":1,"request":{"type":"ping"}}"#,
            "https://example.com",
            "client-token",
            "test-capsule",
            &[],
            None,
        )
        .await
        .unwrap_err();

        assert!(err
            .to_string()
            .contains("attached component bridge requires a local runtime API URL"));
    }

    #[tokio::test]
    async fn runtime_info_reports_the_release_version_the_cli_shows() {
        let response = handle_remote_request(
            r#"{"id":3,"request":{"type":"get_runtime_info"}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &[],
            None,
        )
        .await
        .expect("runtime info is answered locally");

        assert_eq!(response["response"]["version"], env!("ELASTOS_VERSION"));
    }

    #[tokio::test]
    async fn handle_remote_request_rejects_raw_runtime_control_api() {
        let response = handle_remote_request(
            r#"{"id":8,"request":{"type":"launch_capsule","cid":"QmExample","config":{}}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &[],
            None,
        )
        .await
        .expect("browser host adapter should reject runtime control before HTTP dispatch");

        assert_eq!(response["id"], 8);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "not_capsule_kernel_abi");
    }

    #[tokio::test]
    async fn handle_remote_request_refuses_non_object_resource_body() {
        let response = handle_remote_request(
            r#"{"id":44,"request":{"type":"resource_invoke","uri":"localhost://Local/SharedByLocalUsersAndBots/Home/a.md","operation":"read","body":["a"]}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &[],
            None,
        )
        .await
        .expect("attached bridge should refuse a non-object body before HTTP dispatch");

        assert_eq!(response["id"], 44);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "invalid_resource_invoke");
    }

    #[tokio::test]
    async fn handle_remote_request_refuses_object_requests() {
        let response = handle_remote_request(
            r#"{"id":45,"request":{"type":"resource_invoke","uri":"elastos://object/read","operation":"read","token":"tok","body":{"principal_id":"person:local:object-owner","uri":"localhost://Users/Users/owner/Documents/a.md"}}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &["elastos://object/*".to_string()],
            Some("person:local:object-owner"),
        )
        .await
        .expect("attached bridge should refuse object before HTTP dispatch");

        assert_eq!(response["id"], 45);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "principal_context_required");
        assert_eq!(
            response["response"]["message"],
            "principal-root storage requires an in-runtime protected storage bridge"
        );
    }

    #[tokio::test]
    async fn attached_bridge_refuses_object_before_http_dispatch() {
        for uri in [
            "elastos://object/read",
            "elastos://object?x",
            "elastos://object#x",
        ] {
            let line = serde_json::json!({
                "id": 46,
                "request": {
                    "type": "resource_invoke", "uri": uri, "operation": "read", "token": "tok",
                    "body": {"principal_id": "person:local:object-owner", "uri": "localhost://Users/Users/owner/Documents/a.md"},
                },
            }).to_string();
            let response = handle_remote_request(
                &line,
                "http://127.0.0.1:12345",
                "client-token",
                "test-capsule",
                &["elastos://object/*".to_string()],
                Some("person:local:object-owner"),
            )
            .await
            .unwrap_or_else(|error| panic!("{uri}: {error}"));

            assert_eq!(response["id"], 46);
            assert_eq!(response["response"]["code"], "principal_context_required");
            assert_eq!(
                response["response"]["message"],
                "principal-root storage requires an in-runtime protected storage bridge"
            );
        }
    }

    #[tokio::test]
    async fn attached_bridge_refuses_user_area_roots_before_http() {
        let root = "localhost://UsersAI/.";
        for request in [
            serde_json::json!({
                "type": "resource_invoke", "uri": root, "operation": "list",
                "token": "test-token", "body": {},
            }),
            serde_json::json!({
                "type": "resource_invoke",
                "uri": "localhost://Local/SharedByLocalUsersAndBots/Home/fixture",
                "operation": "delete", "token": "test-token",
                "body": {"path": "UsersAI/.", "recursive": true},
            }),
            serde_json::json!({
                "type": "request_capability", "resource": root, "action": "read",
            }),
        ] {
            let line = serde_json::json!({"id": 45, "request": request}).to_string();
            let response = handle_remote_request(
                &line,
                "http://127.0.0.1:12345",
                "client-token",
                "test-capsule",
                &["localhost://UsersAI".to_string()],
                Some("person:local:active"),
            )
            .await
            .expect("attached bridge should reject before HTTP dispatch");
            assert_eq!(response["response"]["type"], "error");
            assert_eq!(
                response["response"]["message"],
                "Capsules cannot access a localhost user area root"
            );
        }
    }

    #[tokio::test]
    async fn handle_remote_request_denies_users_self_before_runtime_prompt() {
        let response = handle_remote_request(
            r#"{"id":12,"request":{"type":"request_capability","resource":"localhost://Users/self/Documents/*","action":"read"}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &[],
            None,
        )
        .await
        .expect("attached component bridge should reject before runtime dispatch");

        assert_eq!(response["id"], 12);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "principal_context_required");
    }

    #[tokio::test]
    async fn handle_remote_request_enforces_manifest_bound_before_provider_proxy() {
        let response = handle_remote_request(
            r#"{"id":15,"request":{"type":"resource_invoke","uri":"localhost://Local/SharedByLocalUsersAndBots/Home/denied/a.md","operation":"read","token":"tok","body":{}}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &["localhost://Local/SharedByLocalUsersAndBots/Home/allowed/*".to_string()],
            None,
        )
        .await
        .expect("attached bridge should reject before provider proxy dispatch");

        assert_eq!(response["id"], 15);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "manifest_capability_denied");
    }

    #[tokio::test]
    async fn attached_bridge_wallet_contract_fails_before_http_dispatch() {
        let response = handle_remote_request(
            r#"{"id":16,"request":{"type":"resource_invoke","uri":"elastos://wallet/meta/status","operation":"wallet_contract","token":"caller-token","body":{"principal_id":"caller-selected-principal","request":{"operation":{"kind":"list_accounts"}}}}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &["elastos://wallet/*".to_string()],
            None,
        )
        .await
        .expect("attached bridge should reject raw Wallet Bus dispatch before HTTP");

        assert_eq!(response["id"], 16);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "invalid_resource_invoke");
    }

    #[tokio::test]
    async fn attached_bridge_rejects_wallet_capability_before_http_dispatch() {
        let response = handle_remote_request(
            r#"{"id":17,"request":{"type":"request_capability","resource":"elastos://wallet/account/list","action":"read"}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &["elastos://wallet/*".to_string()],
            None,
        )
        .await
        .expect("attached bridge should reject Wallet authority before HTTP");

        assert_eq!(response["id"], 17);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "generic_wallet_denied");
    }

    #[tokio::test]
    async fn handle_remote_request_rejects_users_root_storage_without_protected_bridge() {
        let principal_id = "person:local:active";
        let object_uri = format!(
            "{}/Documents/a.md",
            crate::auth::principal_localhost_root(principal_id)
        );
        let response = handle_remote_request(
            r#"{"id":13,"request":{"type":"resource_invoke","uri":"localhost://Users/self/Documents/a.md","operation":"read","token":"tok","body":{}}}"#,
            "http://127.0.0.1:12345",
            "client-token",
            "test-capsule",
            &[object_uri],
            Some(principal_id),
        )
        .await
        .expect("attached bridge should reject before provider dispatch");

        assert_eq!(response["id"], 13);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "principal_context_required");
        assert!(response["response"]["message"]
            .as_str()
            .unwrap()
            .contains("protected storage bridge"));
    }

    #[tokio::test]
    async fn handle_request_rejects_raw_runtime_control_api() {
        let response = handle_request(
            r#"{"id":7,"request":{"type":"launch_capsule","cid":"QmExample","config":{}}}"#,
            &None,
        )
        .await
        .expect("bridge should produce a fail-closed response");

        assert_eq!(response["id"], 7);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "not_capsule_kernel_abi");
    }

    #[tokio::test]
    async fn handle_request_rejects_oversized_frame_before_json_parse() {
        let line = "x".repeat(MAX_RESOURCE_FRAME_BYTES + 1);
        let response = handle_request(&line, &None)
            .await
            .expect("oversized bridge frame should produce a structured error");

        assert_eq!(response["id"], 0);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "request_too_large");
    }

    #[tokio::test]
    async fn handle_remote_request_rejects_oversized_frame_before_http_setup() {
        let line = "x".repeat(MAX_RESOURCE_FRAME_BYTES + 1);
        let response = handle_remote_request(
            &line,
            "https://example.com",
            "client-token",
            "test-capsule",
            &[],
            None,
        )
        .await
        .expect("oversized attached bridge frame should produce a structured error");

        assert_eq!(response["id"], 0);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "request_too_large");
    }

    #[test]
    fn serialize_bridge_response_replaces_oversized_response() {
        let response = serde_json::json!({
            "id": 44,
            "response": {
                "type": "resource_result",
                "result": {
                    "content": "x".repeat(MAX_RESOURCE_FRAME_BYTES)
                }
            }
        });

        let bytes = serialize_bridge_response(response);
        assert!(bytes.len() <= MAX_RESOURCE_FRAME_BYTES);
        let decoded: serde_json::Value =
            serde_json::from_slice(bytes.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(decoded["id"], 44);
        assert_eq!(decoded["response"]["type"], "error");
        assert_eq!(decoded["response"]["code"], "response_too_large");
    }

    #[tokio::test]
    async fn handle_request_rejects_old_provider_call_shape() {
        let response = handle_request(
            r#"{"id":10,"request":{"type":"provider_call","scheme":"did","op":"get_did","body":{},"token":"tok"}}"#,
            &None,
        )
        .await
        .expect("bridge should reject old provider-call ABI");

        assert_eq!(response["id"], 10);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "not_capsule_kernel_abi");
    }

    #[tokio::test]
    async fn handle_request_denies_system_backend_capability_before_pending() {
        let ctx = bridge_context();
        let pending_store = ctx.pending_store.clone();
        let response = handle_request(
            r#"{"id":8,"request":{"type":"request_capability","resource":"elastos://ipfs-provider/add","action":"write"}}"#,
            &Some(ctx),
        )
        .await
        .expect("bridge should fail closed before creating a pending request");

        assert_eq!(response["id"], 8);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "system_backend_denied");
        assert!(
            pending_store.list_pending().await.is_empty(),
            "system backend denials must not create approval prompts"
        );
    }

    #[tokio::test]
    async fn handle_request_denies_unsupported_capability_scheme_before_pending() {
        let ctx = bridge_context();
        let pending_store = ctx.pending_store.clone();
        let response = handle_request(
            r#"{"id":9,"request":{"type":"request_capability","resource":"https://example.com/raw","action":"read"}}"#,
            &Some(ctx),
        )
        .await
        .expect("bridge should fail closed before creating a pending request");

        assert_eq!(response["id"], 9);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "unsupported_resource");
        assert!(
            pending_store.list_pending().await.is_empty(),
            "unsupported resource denials must not create approval prompts"
        );
    }

    #[tokio::test]
    async fn handle_request_denies_users_self_without_principal_before_pending() {
        let ctx = bridge_context();
        let pending_store = ctx.pending_store.clone();
        let response = handle_request(
            r#"{"id":11,"request":{"type":"request_capability","resource":"localhost://Users/self/Documents/*","action":"read"}}"#,
            &Some(ctx),
        )
        .await
        .expect("bridge should require principal context before creating a pending request");

        assert_eq!(response["id"], 11);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "principal_context_required");
        assert!(
            pending_store.list_pending().await.is_empty(),
            "principal-context denials must not create approval prompts"
        );
    }

    #[tokio::test]
    async fn handle_request_denies_foreign_user_root_before_pending() {
        let mut ctx = bridge_context();
        ctx.principal_id = Some("person:local:active".to_string());
        let pending_store = ctx.pending_store.clone();
        let foreign_root = crate::auth::principal_localhost_root("person:local:foreign");
        let response = handle_request(
            &format!(
                r#"{{"id":12,"request":{{"type":"request_capability","resource":"{foreign_root}/Documents/*","action":"read"}}}}"#
            ),
            &Some(ctx),
        )
        .await
        .expect("bridge should reject foreign principal roots before creating a pending request");

        assert_eq!(response["id"], 12);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "principal_context_required");
        assert_eq!(
            response["response"]["message"],
            "localhost://Users roots must use Users/self or the active principal root"
        );
        assert!(
            pending_store.list_pending().await.is_empty(),
            "foreign-root denials must not create approval prompts"
        );
    }

    #[tokio::test]
    async fn handle_request_uses_protected_principal_root_object_for_users_self_writes() {
        let temp = tempfile::tempdir().unwrap();
        let principal_id = "person:local:active";
        let protection =
            crate::auth::store_test_principal_root_protection(temp.path(), principal_id);
        let mut ctx = bridge_context();
        ctx.principal_id = Some(principal_id.to_string());
        ctx.data_dir = Some(temp.path().to_path_buf());

        let object_uri = format!(
            "{}/.AppData/LocalHost/Chat/state.json",
            protection.localhost_root
        );
        ctx.manifest_capabilities = vec![object_uri.clone()];
        let write_token = bridge_token(&ctx, &object_uri, Action::Write);
        let write_line = serde_json::json!({
            "id": 21,
            "request": {
                "type": "resource_invoke",
                "uri": "localhost://Users/self/.AppData/LocalHost/Chat/state.json",
                "operation": "write",
                "token": write_token,
                "body": {
                    "content": b"secret-chat-state".to_vec(),
                    "append": false
                }
            }
        })
        .to_string();
        let ctx_opt = Some(ctx.clone());
        let write_response = handle_request(&write_line, &ctx_opt)
            .await
            .expect("protected write should produce a bridge response");

        assert_eq!(write_response["id"], 21);
        assert_eq!(write_response["response"]["type"], "resource_result");
        assert_eq!(write_response["response"]["result"]["status"], "ok");

        let path = rooted_localhost_fs_path(temp.path(), &object_uri).unwrap();
        let stored = std::fs::read_to_string(path).unwrap();
        assert!(stored.contains("elastos.principal-root.object/v1"));
        assert!(stored.contains(&protection.data_key_id));
        assert!(!stored.contains("secret-chat-state"));

        let read_token = bridge_token(&ctx, &object_uri, Action::Read);
        let read_line = serde_json::json!({
            "id": 22,
            "request": {
                "type": "resource_invoke",
                "uri": "localhost://Users/self/.AppData/LocalHost/Chat/state.json",
                "operation": "read",
                "token": read_token,
                "body": {}
            }
        })
        .to_string();
        let read_response = handle_request(&read_line, &ctx_opt)
            .await
            .expect("protected read should produce a bridge response");
        let content: Vec<u8> =
            serde_json::from_value(read_response["response"]["result"]["data"]["content"].clone())
                .unwrap();
        assert_eq!(content, b"secret-chat-state");
    }

    #[tokio::test]
    async fn resource_invoke_localhost_uses_envelope_token_and_redacts_body_token() {
        let ctx = bridge_context();
        let provider = Arc::new(CapturingProvider::default());
        ctx.provider_registry.register(provider.clone()).await;
        let uri = "localhost://Local/SharedByLocalUsersAndBots/Home/a.md";
        let preview = resource_invoke_dispatch(
            &serde_json::json!({
                "type": "resource_invoke",
                "uri": uri,
                "operation": "read",
                "body": {
                    "path": uri,
                    "token": "body-token-must-not-reach-provider"
                }
            }),
            None,
        )
        .unwrap();
        let token = bridge_token(&ctx, &preview.resource, Action::Read);
        let line = serde_json::json!({
            "id": 31,
            "request": {
                "type": "resource_invoke",
                "uri": uri,
                "operation": "read",
                "token": token,
                "body": {
                    "path": uri,
                    "token": "body-token-must-not-reach-provider"
                }
            }
        })
        .to_string();

        let response = handle_request(&line, &Some(ctx))
            .await
            .expect("resource invoke should dispatch through provider");

        assert_eq!(response["id"], 31);
        assert_eq!(response["response"]["type"], "resource_result");
        assert_eq!(response["response"]["result"]["status"], "ok");
        let requests = provider.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["op"], "read");
        assert_eq!(requests[0]["path"], uri);
        assert!(
            requests[0].get("token").is_none(),
            "localhost provider body token must be redacted before provider dispatch"
        );
    }

    #[tokio::test]
    async fn resource_invoke_refuses_user_area_roots_with_a_grant() {
        let mut ctx = bridge_context();
        let grant = "localhost://UsersAI/*";
        ctx.manifest_capabilities = vec![grant.to_string()];
        let provider = Arc::new(CapturingProvider::default());
        ctx.provider_registry.register(provider.clone()).await;
        let root = "localhost://UsersAI/ /";

        for (operation, action) in [("list", Action::Read), ("delete", Action::Delete)] {
            let token = bridge_token(&ctx, grant, action);
            assert!(manifest_allows_resource(
                &ctx.manifest_capabilities,
                root,
                ctx.principal_id.as_deref()
            ));
            ctx.capability_manager
                .validate(
                    &CapabilityToken::from_base64(&token).unwrap(),
                    &ctx.capsule_id,
                    action,
                    &ResourceId::new(root),
                    None,
                )
                .await
                .expect("fixture token is valid");
            for (uri, body) in [
                (root, serde_json::json!({"recursive": true})),
                (
                    "localhost://UsersAI/agent-1/notes.md",
                    serde_json::json!({"path": root, "recursive": true}),
                ),
            ] {
                let line = serde_json::json!({
                    "id": 47,
                    "request": {
                        "type": "resource_invoke", "uri": uri, "operation": operation,
                        "token": token, "body": body,
                    },
                })
                .to_string();
                let response = handle_request(&line, &Some(ctx.clone()))
                    .await
                    .expect("area refusal should produce a bridge response");
                assert_eq!(response["response"]["type"], "error");
                assert_eq!(response["response"]["code"], "invalid_resource_invoke");
                assert_eq!(
                    response["response"]["message"],
                    "Capsules cannot access a localhost user area root",
                    "{operation} {uri} with body {body}"
                );
                assert!(provider.requests().await.is_empty());
            }
        }
    }

    #[test]
    fn user_area_guard_refuses_whitespace_roots_after_each_parse() {
        for area in ["Users", "UsersAI"] {
            for suffix in [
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
                let raw = format!("localhost://{area}{suffix}");
                let once = rooted_localhost_uri(&raw).unwrap();
                let twice = rooted_localhost_uri(&once).unwrap();
                for (parses, resource) in [raw, once, twice].iter().enumerate() {
                    assert_eq!(
                        reject_localhost_user_area_root(resource).err().as_deref(),
                        Some("Capsules cannot access a localhost user area root"),
                        "{parses} parses: {resource:?}"
                    );
                }
            }
        }
        for area in ["Users", "UsersAI"] {
            for suffix in [
                "/agent-1/notes.md",
                "/ /x",
                "/. /x",
                "/my notes/a.md",
                "/ lead",
                "/trail /",
                "/ lead /",
                "/nested/. /x",
                "/person:local:abc",
                "/self",
                "/self/Documents",
                "/\u{200b}/",
            ] {
                let raw = format!("localhost://{area}{suffix}");
                let once = rooted_localhost_uri(&raw).unwrap();
                let twice = rooted_localhost_uri(&once).unwrap();
                for (parses, resource) in [raw, once, twice].iter().enumerate() {
                    assert_eq!(
                        reject_localhost_user_area_root(resource),
                        Ok(()),
                        "{parses} parses: {resource:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn resource_invoke_refuses_bare_user_area_roots_before_provider() {
        let mut ctx = bridge_context();
        ctx.principal_id = Some("person:local:active".to_string());
        ctx.manifest_capabilities = vec![
            "localhost://Users".to_string(),
            "localhost://UsersAI".to_string(),
            "localhost://Users/self".to_string(),
        ];
        let provider = Arc::new(CapturingProvider::default());
        ctx.provider_registry.register(provider.clone()).await;

        for area in ["Users", "UsersAI"] {
            let root = format!("localhost://{area}");
            let spellings = [
                root.clone(),
                format!("{root}/"),
                format!("{root}/."),
                format!("{root}/./"),
                format!("{root}//."),
                format!("{root}/./."),
                format!("{root}/x/.."),
                format!("{root}/self/.."),
                format!("{root}/ /"),
                format!("{root}/\t/"),
                format!("{root}// /"),
                format!("{root}/./ /"),
            ];
            for (operation, action) in [("list", Action::Read), ("delete", Action::Delete)] {
                let token = bridge_token(&ctx, &root, action);
                for (uri, body, spelling) in spellings
                    .iter()
                    .flat_map(|spelling| {
                        [
                            (
                                spelling.clone(),
                                serde_json::json!({"recursive": true}),
                                spelling.clone(),
                            ),
                            (
                                "localhost://Local/SharedByLocalUsersAndBots/Home/fixture"
                                    .to_string(),
                                serde_json::json!({"path": spelling, "recursive": true}),
                                spelling.clone(),
                            ),
                        ]
                    })
                    .chain(["/.", "/ /", "/\t/", "// /", "/./ /"].map(|suffix| {
                        let spelling = format!("{area}{suffix}");
                        (
                            "localhost://Local/SharedByLocalUsersAndBots/Home/fixture".to_string(),
                            serde_json::json!({"path": spelling, "recursive": true}),
                            spelling,
                        )
                    }))
                {
                    let line = serde_json::json!({
                        "id": 41,
                        "request": {
                            "type": "resource_invoke",
                            "uri": uri,
                            "operation": operation,
                            "token": token.clone(),
                            "body": body,
                        }
                    })
                    .to_string();
                    let response = handle_request(&line, &Some(ctx.clone()))
                        .await
                        .expect("bare area root refusal should produce a bridge response");

                    assert_eq!(
                        response["response"]["code"], "invalid_resource_invoke",
                        "{spelling}"
                    );
                    assert_eq!(
                        response["response"]["message"],
                        if spelling.split('/').any(|segment| segment == "..") {
                            "localhost paths cannot contain .."
                        } else {
                            "Capsules cannot access a localhost user area root"
                        },
                        "{spelling}"
                    );
                    assert!(
                        provider.requests().await.is_empty(),
                        "{spelling} must not reach the localhost provider"
                    );
                }
            }
        }

        let own_root = "localhost://Users/self";
        let principal_root = crate::auth::principal_localhost_root("person:local:active");
        let line = serde_json::json!({
            "id": 42,
            "request": {
                "type": "resource_invoke",
                "uri": own_root,
                "operation": "list",
                "token": bridge_token(&ctx, &principal_root, Action::Read),
                "body": {},
            }
        })
        .to_string();
        let response = handle_request(&line, &Some(ctx))
            .await
            .expect("own root listing should produce a bridge response");
        assert_eq!(response["response"]["type"], "resource_result");
        let requests = provider.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["path"], principal_root);
    }

    #[tokio::test]
    async fn capability_request_refuses_bare_user_area_roots_before_pending() {
        let mut ctx = bridge_context();
        ctx.principal_id = Some("person:local:active".to_string());
        ctx.manifest_capabilities = vec![
            "localhost://Users".to_string(),
            "localhost://UsersAI".to_string(),
        ];
        let pending_store = ctx.pending_store.clone();

        for resource in [
            "localhost://Users",
            "localhost://Users/",
            "localhost://Users/.",
            "localhost://Users/./",
            "localhost://Users//.",
            "localhost://Users/./.",
            "localhost://Users/x/..",
            "localhost://Users/self/..",
            "localhost://UsersAI",
            "localhost://UsersAI/",
            "localhost://UsersAI/.",
            "localhost://UsersAI/./",
            "localhost://UsersAI//.",
            "localhost://UsersAI/./.",
            "localhost://UsersAI/x/..",
            "localhost://UsersAI/self/..",
        ] {
            let line = serde_json::json!({
                "id": 43,
                "request": {
                    "type": "request_capability",
                    "resource": resource,
                    "action": "read",
                }
            })
            .to_string();
            let response = handle_request(&line, &Some(ctx.clone()))
                .await
                .expect("bare area root refusal should produce a bridge response");
            assert_eq!(
                response["response"]["code"], "principal_context_required",
                "{resource}"
            );
            assert_eq!(
                response["response"]["message"],
                if resource.split('/').any(|segment| segment == "..") {
                    "localhost paths cannot contain .."
                } else {
                    "Capsules cannot access a localhost user area root"
                },
                "{resource}"
            );
            assert!(pending_store.list_pending().await.is_empty());
        }
    }

    #[tokio::test]
    async fn resource_invoke_validates_canonical_operation_action_not_token_action() {
        let ctx = bridge_context();
        let provider = Arc::new(CapturingProvider::default());
        ctx.provider_registry.register(provider.clone()).await;
        let uri = "localhost://Local/SharedByLocalUsersAndBots/Home/a.md";
        let write_token = bridge_token(&ctx, uri, Action::Write);
        let line = serde_json::json!({
            "id": 33,
            "request": {
                "type": "resource_invoke",
                "uri": uri,
                "operation": "read",
                "token": write_token,
                "body": {"path": uri}
            }
        })
        .to_string();

        let response = handle_request(&line, &Some(ctx.clone()))
            .await
            .expect("wrong action should produce a bridge response");

        assert_eq!(response["id"], 33);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "capability_denied");
        assert!(
            provider.requests().await.is_empty(),
            "wrong-action tokens must not reach the provider registry"
        );
        assert!(
            ctx.capability_manager
                .audit_log()
                .recent_events(10)
                .iter()
                .any(|event| matches!(
                    event,
                    elastos_runtime::primitives::audit::AuditEvent::CapabilityUse {
                        success: false,
                        ..
                    }
                )),
            "canonical action denial must be audited by the capability manager"
        );
    }

    #[tokio::test]
    async fn resource_invoke_enforces_manifest_capability_upper_bound() {
        let mut ctx = bridge_context();
        ctx.manifest_capabilities =
            vec!["localhost://Local/SharedByLocalUsersAndBots/Home/allowed/*".to_string()];
        let provider = Arc::new(CapturingProvider::default());
        ctx.provider_registry.register(provider.clone()).await;
        let uri = "localhost://Local/SharedByLocalUsersAndBots/Home/denied/a.md";
        let read_token = bridge_token(&ctx, uri, Action::Read);
        let line = serde_json::json!({
            "id": 34,
            "request": {
                "type": "resource_invoke",
                "uri": uri,
                "operation": "read",
                "token": read_token,
                "body": {"path": uri}
            }
        })
        .to_string();

        let response = handle_request(&line, &Some(ctx))
            .await
            .expect("manifest denial should produce a bridge response");

        assert_eq!(response["id"], 34);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "manifest_capability_denied");
        assert!(
            provider.requests().await.is_empty(),
            "manifest-denied component imports must not reach the provider registry"
        );
    }

    #[tokio::test]
    async fn resource_wallet_status_is_bounded_and_non_principal_specific() {
        let mut ctx = bridge_context();
        ctx.manifest_capabilities = vec![WALLET_STATUS_RESOURCE.to_string()];
        let provider = Arc::new(CapturingWalletProvider::default());
        ctx.provider_registry.register(provider.clone()).await;
        let token = bridge_token(&ctx, WALLET_STATUS_RESOURCE, Action::Read);
        let line = serde_json::json!({
            "id": 37,
            "request": {
                "type": "resource_invoke",
                "uri": WALLET_STATUS_RESOURCE,
                "operation": "status",
                "token": token,
                "body": {
                    "principal_id": "caller-selected-principal",
                    "token": "caller-selected-local-token",
                    "request": {"op": "wallet_contract"}
                }
            }
        })
        .to_string();

        let response = handle_request(&line, &Some(ctx))
            .await
            .expect("read-only Wallet status should produce a bridge response");

        assert_eq!(response["id"], 37);
        assert_eq!(response["response"]["type"], "resource_result");
        let requests = provider.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0], serde_json::json!({"op": "status"}));
    }

    #[tokio::test]
    async fn component_bridge_wallet_contract_fails_before_provider_invocation() {
        let mut ctx = bridge_context();
        ctx.manifest_capabilities = vec!["elastos://wallet/*".to_string()];
        let provider = Arc::new(CapturingWalletProvider::default());
        ctx.provider_registry.register(provider.clone()).await;
        let response = handle_component_resource_request(
            r#"{"id":35,"request":{"type":"resource_invoke","uri":"elastos://wallet/meta/status","operation":"wallet_contract","token":"caller-token","body":{"principal_id":"caller-selected-principal","request":{"operation":{"kind":"list_accounts"}}}}}"#,
            ctx,
        )
        .await
        .expect("component bridge should reject raw Wallet Bus dispatch");

        assert_eq!(response["id"], 35);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "invalid_resource_invoke");
        assert!(
            provider.requests().await.is_empty(),
            "raw component Wallet dispatch must not reach ProviderRegistry"
        );
    }

    #[tokio::test]
    async fn resource_bridge_refuses_non_object_body() {
        let ctx = bridge_context();
        let response = handle_request(
            r#"{"id":45,"request":{"type":"resource_invoke","uri":"elastos://chain/esc-mainnet/block_number","operation":"block_number","body":"a"}}"#,
            &Some(ctx),
        )
        .await
        .expect("resource bridge should refuse a non-object body");

        assert_eq!(response["id"], 45);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "invalid_resource_invoke");
    }

    #[tokio::test]
    async fn resource_wallet_operations_fail_before_provider_invocation() {
        let mut ctx = bridge_context();
        ctx.manifest_capabilities = vec!["elastos://wallet/*".to_string()];
        let provider = Arc::new(CapturingWalletProvider::default());
        ctx.provider_registry.register(provider.clone()).await;

        for (id, uri, operation) in [
            (38, "elastos://wallet/account/list", "accounts"),
            (39, "elastos://wallet/proof/challenge", "challenge"),
            (
                40,
                "elastos://wallet/eip155:20/sign/transaction_intent",
                "request_signature",
            ),
        ] {
            let line = serde_json::json!({
                "id": id,
                "request": {
                    "type": "resource_invoke",
                    "uri": uri,
                    "operation": operation,
                    "token": "caller-token",
                    "body": {
                        "principal_id": "caller-selected-principal",
                        "token": "caller-selected-local-token"
                    }
                }
            })
            .to_string();
            let response = handle_request(&line, &Some(ctx.clone()))
                .await
                .expect("Resource bridge should reject generic Wallet authority");

            assert_eq!(response["id"], id);
            assert_eq!(response["response"]["type"], "error");
            assert_eq!(response["response"]["code"], "invalid_resource_invoke");
        }

        assert!(
            provider.requests().await.is_empty(),
            "rejected Carrier Wallet operations must not reach ProviderRegistry"
        );
    }

    #[tokio::test]
    async fn request_capability_rejects_wallet_authority_before_pending_capacity() {
        let mut ctx = bridge_context();
        ctx.manifest_capabilities = vec!["elastos://wallet/*".to_string()];
        let pending_store = ctx.pending_store.clone();
        let response = handle_request(
            r#"{"id":35,"request":{"type":"request_capability","resource":"elastos://wallet/account/list","action":"read"}}"#,
            &Some(ctx),
        )
        .await
        .expect("manifest denial should produce a bridge response");

        assert_eq!(response["id"], 35);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "generic_wallet_denied");
        assert!(
            pending_store.list_pending().await.is_empty(),
            "generic Wallet requests must not consume pending capacity or prompt the user"
        );
    }

    #[tokio::test]
    async fn resource_invoke_localhost_rejects_missing_envelope_token_even_with_body_token() {
        let ctx = bridge_context();
        let provider = Arc::new(CapturingProvider::default());
        ctx.provider_registry.register(provider.clone()).await;
        let uri = "localhost://Local/SharedByLocalUsersAndBots/Home/a.md";
        let line = serde_json::json!({
            "id": 32,
            "request": {
                "type": "resource_invoke",
                "uri": uri,
                "operation": "read",
                "body": {
                    "path": uri,
                    "token": "body-token-must-not-authorize"
                }
            }
        })
        .to_string();

        let response = handle_request(&line, &Some(ctx))
            .await
            .expect("resource invoke should reject missing envelope token");

        assert_eq!(response["id"], 32);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "missing_token");
        assert!(
            provider.requests().await.is_empty(),
            "body token must not reach provider when the envelope token is missing"
        );
    }

    #[tokio::test]
    async fn handle_request_rejects_users_root_resource_invoke_without_data_dir() {
        let principal_id = "person:local:active";
        let mut ctx = bridge_context();
        ctx.principal_id = Some(principal_id.to_string());
        let object_uri = format!(
            "{}/Documents/a.md",
            crate::auth::principal_localhost_root(principal_id)
        );
        ctx.manifest_capabilities = vec![object_uri.clone()];
        let read_token = bridge_token(&ctx, &object_uri, Action::Read);
        let line = serde_json::json!({
            "id": 23,
            "request": {
                "type": "resource_invoke",
                "uri": "localhost://Users/self/Documents/a.md",
                "operation": "read",
                "token": read_token,
                "body": {}
            }
        })
        .to_string();

        let response = handle_request(&line, &Some(ctx))
            .await
            .expect("missing data dir should produce a fail-closed response");

        assert_eq!(response["id"], 23);
        assert_eq!(response["response"]["type"], "error");
        assert_eq!(response["response"]["code"], "principal_context_required");
        assert!(response["response"]["message"]
            .as_str()
            .unwrap()
            .contains("local runtime data directory"));
    }

    /// Raw object requests go to the object-provider process unchanged, exactly
    /// as `capsules/object-provider` forwards them to
    /// `library::handle_object_provider_raw_request`.
    struct ObjectRawProvider {
        data_dir: std::path::PathBuf,
        requests: Mutex<Vec<serde_json::Value>>,
    }

    impl ObjectRawProvider {
        async fn requests(&self) -> Vec<serde_json::Value> {
            self.requests.lock().await.clone()
        }
    }

    #[async_trait::async_trait]
    impl Provider for ObjectRawProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "object fixture does not implement ResourceRequest".to_string(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["object"]
        }

        fn name(&self) -> &'static str {
            "object-provider-raw"
        }

        async fn send_raw(
            &self,
            request: &serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            self.requests.lock().await.push(request.clone());
            Ok(crate::library::handle_object_provider_raw_request(
                &self.data_dir,
                request,
            ))
        }
    }

    /// Object dispatch requires the launch principal. Runtime applies that
    /// binding before provider access and preserves other principals' data.
    #[tokio::test]
    async fn object_requests_require_the_launch_principal() {
        let temp = tempfile::tempdir().unwrap();
        let owner = "person:local:object-owner";
        let other = "person:local:object-other";
        crate::auth::store_test_principal_root_protection(temp.path(), owner);
        crate::auth::store_test_principal_root_protection(temp.path(), other);
        let other_root = crate::auth::principal_localhost_root(other);
        let secret = b"fixture bytes";
        let secret_uri = format!("{other_root}/Documents/a.txt");
        let secret_path = rooted_localhost_fs_path(temp.path(), &secret_uri).unwrap();
        std::fs::create_dir_all(secret_path.parent().unwrap()).unwrap();
        crate::auth::write_principal_root_object(
            temp.path(),
            other,
            &other_root,
            &secret_uri,
            &secret_path,
            secret,
        )
        .unwrap();

        let mut ctx = bridge_context();
        ctx.principal_id = Some(owner.to_string());
        ctx.data_dir = Some(temp.path().to_path_buf());
        ctx.manifest_capabilities = vec!["elastos://object/*".to_string()];
        let provider = Arc::new(ObjectRawProvider {
            data_dir: temp.path().to_path_buf(),
            requests: Mutex::new(Vec::new()),
        });
        ctx.provider_registry.register(provider.clone()).await;
        let token = bridge_token(&ctx, "elastos://object/read", Action::Read);
        let line = serde_json::json!({
            "id": 90,
            "request": {
                "type": "resource_invoke",
                "uri": "elastos://object/read",
                "operation": "read",
                "token": token,
                "body": {
                    "principal_id": other,
                    "uri": secret_uri
                }
            }
        })
        .to_string();

        let response = handle_request(&line, &Some(ctx))
            .await
            .expect("object resource invoke should produce a bridge response");

        assert_eq!(response["response"]["type"], "error", "{response}");
        assert_eq!(
            response["response"]["code"], "object_principal_mismatch",
            "{response}"
        );
        assert!(provider.requests().await.is_empty(), "{response}");
        let secret_b64 = base64::engine::general_purpose::STANDARD.encode(secret);
        assert!(!response.to_string().contains(&secret_b64), "{response}");
    }

    /// Every object operation goes through the same dispatch, so the binding
    /// holds for read, write and list alike: another principal is refused, the
    /// launch principal is kept, and a body that names no principal is filled
    /// in with the launch principal.
    #[test]
    fn object_requests_are_bound_to_the_launch_principal() {
        let launch = "person:local:object-launch";
        let other = "person:local:object-other";
        let invoke = |op: &str, body: serde_json::Value, principal: Option<&str>| {
            resource_invoke_dispatch(
                &serde_json::json!({
                    "type": "resource_invoke",
                    "uri": format!("elastos://object/{op}"),
                    "operation": op,
                    "body": body,
                }),
                principal,
            )
        };

        for op in ["read", "write", "list"] {
            let err = invoke(op, serde_json::json!({"principal_id": other}), Some(launch))
                .err()
                .unwrap_or_else(|| panic!("{op} naming another principal must be refused"));
            assert_eq!(err.code, "object_principal_mismatch", "{op}: {err}");
        }

        for op in ["read", "write", "list"] {
            let dispatch = invoke(
                op,
                serde_json::json!({"principal_id": launch}),
                Some(launch),
            )
            .unwrap_or_else(|err| panic!("{op} naming the launch principal must dispatch: {err}"));
            assert_eq!(
                dispatch.request["principal_id"], launch,
                "{op} must keep the launch principal"
            );
        }

        for op in ["read", "write", "list"] {
            let dispatch = invoke(op, serde_json::json!({}), Some(launch))
                .unwrap_or_else(|err| panic!("{op} without a principal must be filled: {err}"));
            assert_eq!(
                dispatch.request["principal_id"], launch,
                "{op} must be filled with the launch principal"
            );
        }

        let err = invoke("read", serde_json::json!({"principal_id": launch}), None)
            .err()
            .expect("an object request without a launch principal must be refused");
        assert_eq!(err.code, "principal_context_required");
    }
    /// Stands in for the model-provider capsule, which this crate cannot link
    /// (its own workspace; its library exports only `run_main`). A run is
    /// created from the contract's create binding under the contract's run
    /// id, and reached only by the principal and capsule that created it:
    /// `assert_run_owner` in capsules/model-provider/src/state.rs.
    #[derive(Default)]
    struct OwnedRunsModelProvider {
        requests: Mutex<Vec<serde_json::Value>>,
        owners: Mutex<std::collections::HashMap<String, (String, String)>>,
    }

    #[async_trait::async_trait]
    impl Provider for OwnedRunsModelProvider {
        async fn handle(&self, _: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider("raw model fixture".to_string()))
        }
        fn schemes(&self) -> Vec<&'static str> {
            vec!["model"]
        }
        fn name(&self) -> &'static str {
            "owned-runs-model"
        }
        async fn send_raw(
            &self,
            request: &serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            use elastos_model_contract::{RuntimeAccessBinding, RuntimeCreateBinding};
            self.requests.lock().await.push(request.clone());
            let refused = |code: &str| serde_json::json!({"status": "error", "code": code});
            let binding = request["runtime_binding"].clone();
            let field = |key: &str| request[key].as_str().unwrap_or("");
            if request["op"] == "runs_create" {
                let created = serde_json::from_value::<RuntimeCreateBinding>(binding)
                    .ok()
                    .filter(|b| {
                        let input = &request["input"];
                        b.validate(field("offer_id"), field("operation"), input)
                            .is_ok()
                    });
                let Some(created) = created else {
                    return Ok(refused("invalid_request"));
                };
                let run_id = elastos_model_contract::model_run_id(&created);
                let owner = (created.principal_id, created.capsule_id);
                self.owners.lock().await.insert(run_id.clone(), owner);
                return Ok(serde_json::json!({"status": "ok", "data": {"run_id": run_id}}));
            }
            let run_id = field("run_id");
            let access = serde_json::from_value::<RuntimeAccessBinding>(binding)
                .ok()
                .filter(|b| b.validate(run_id).is_ok());
            let Some(access) = access else {
                return Ok(refused("invalid_request"));
            };
            Ok(match self.owners.lock().await.get(run_id) {
                None => refused("run_not_found"),
                Some(owner) if *owner != (access.principal_id, access.capsule_id) => {
                    refused("unauthorized_run_access")
                }
                Some(_) => serde_json::json!({"status": "ok", "data": {"run_id": run_id}}),
            })
        }
    }

    const ALICE: &str = "person:local:alice";
    const BOB: &str = "person:local:bob";

    async fn model_bus(
        principal: Option<&str>,
        capsule: &str,
    ) -> (
        BridgeContext,
        Arc<OwnedRunsModelProvider>,
        tempfile::TempDir,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let mut ctx = bridge_context();
        ctx.capsule_id = capsule.to_string();
        ctx.principal_id = principal.map(str::to_string);
        ctx.data_dir = Some(temp.path().to_path_buf());
        ctx.manifest_capabilities = vec!["elastos://model/*".to_string()];
        let provider = Arc::new(OwnedRunsModelProvider::default());
        let registry = &ctx.provider_registry;
        registry
            .register_sub_provider("model", provider.clone())
            .await
            .unwrap();
        (ctx, provider, temp)
    }

    async fn model_invoke(
        ctx: &BridgeContext,
        op: &str,
        action: Action,
        body: serde_json::Value,
    ) -> serde_json::Value {
        let token = bridge_token(ctx, "elastos://model/*", action);
        let line = serde_json::json!({"id": 71, "request": {"type": "resource_invoke",
            "uri": format!("elastos://model/{op}"), "operation": op, "token": token, "body": body}});
        handle_request(&line.to_string(), &Some(ctx.clone()))
            .await
            .unwrap()
    }

    fn model_create(offer_id: &str) -> serde_json::Value {
        serde_json::json!({"offer_id": offer_id, "operation": "text.generate",
            "input": {"prompt": "hi"}, "request_id": "model-v1:1700000000000:n1",
            "runtime_binding": {"principal_id": "person:local:fixture-b", "capsule_id": "capsule-fixture"}})
    }

    #[tokio::test]
    async fn model_dispatch_stamps_the_bridge_caller() {
        let (ctx, provider, _temp) = model_bus(Some(ALICE), "capsule-x").await;
        let response = model_invoke(&ctx, "runs_create", Action::Execute, model_create("m")).await;
        let kind = &response["response"]["type"];
        assert_eq!(kind, "resource_result", "{response}");
        let sent = provider.requests.lock().await.clone();
        let binding = &sent[0]["runtime_binding"];
        assert_eq!(binding["principal_id"], "person:local:alice", "{binding}");
        assert_eq!(binding["capsule_id"], "capsule-x", "{binding}");
        assert_eq!(binding["session_id"], "capsule-x", "{binding}");
        let grant = binding["grant_id"].as_str().unwrap();
        assert!(grant.starts_with("capability:"), "{grant}");
    }

    /// Model run access requires its creating principal and capsule for
    /// get, events and cancel operations.
    #[tokio::test]
    async fn bus_model_runs_require_the_creating_principal_and_capsule() {
        let (alice, _provider, _temp) = model_bus(Some(ALICE), "capsule-x").await;
        let created = model_invoke(&alice, "runs_create", Action::Execute, model_create("m")).await;
        let run_id = created["response"]["result"]["data"]["run_id"].clone();
        let run_id = run_id.as_str().expect("created run id").to_string();
        let presented_binding = elastos_model_contract::RuntimeAccessBinding {
            schema: elastos_model_contract::RUNTIME_ACCESS_BINDING_SCHEMA.to_string(),
            principal_id: ALICE.into(),
            session_id: "capsule-x".into(),
            capsule_id: "capsule-x".into(),
            grant_id: "capability:fixture".into(),
            request_id: "model-v1:1:n2".into(),
            run_id: run_id.clone(),
        };
        let body = serde_json::json!({"run_id": run_id, "request_id": "model-v1:1:n2",
            "runtime_binding": presented_binding});
        let (mut bob, mut elsewhere) = (alice.clone(), alice.clone());
        bob.principal_id = Some(BOB.to_string());
        elsewhere.capsule_id = "capsule-y".to_string();
        for (op, action) in [
            ("runs_get", Action::Read),
            ("runs_events", Action::Read),
            ("runs_cancel", Action::Execute),
        ] {
            for caller_context in [&bob, &elsewhere] {
                let response = model_invoke(caller_context, op, action, body.clone()).await;
                let code = &response["response"]["result"]["code"];
                assert_eq!(code, "unauthorized_run_access", "{op}: {response}");
            }
            let response = model_invoke(&alice, op, action, body.clone()).await;
            assert_eq!(
                response["response"]["result"]["status"], "ok",
                "{op}: {response}"
            );
        }
    }

    #[tokio::test]
    async fn a_model_run_without_a_principal_is_refused() {
        let (ctx, provider, _temp) = model_bus(None, "capsule-x").await;
        let response = model_invoke(&ctx, "runs_create", Action::Execute, model_create("m")).await;
        let code = &response["response"]["code"];
        assert_eq!(code, "principal_context_required", "{response}");
        assert!(provider.requests.lock().await.is_empty());
    }

    /// Hosted runs are admin-only.
    #[tokio::test]
    async fn bus_hosted_runs_are_admin_only() {
        let (ctx, provider, _temp) = model_bus(Some(BOB), "capsule-b").await;
        let local = model_invoke(&ctx, "runs_create", Action::Execute, model_create("m")).await;
        assert_eq!(local["response"]["type"], "resource_result", "{local}");
        let hosted = model_create("model:openrouter");
        let response = model_invoke(&ctx, "runs_create", Action::Execute, hosted).await;
        let code = &response["response"]["code"];
        assert_eq!(code, "hosted_run_admin_only", "{response}");
        assert_eq!(provider.requests.lock().await.len(), 1);
    }
    /// An attached component's model run gets a Bus-shaped refusal from the
    /// adapter, not the HTTP route's plain-text 403, and nothing is posted.
    #[tokio::test]
    async fn an_attached_component_model_run_gets_a_structured_refusal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", listener.local_addr().unwrap());
        let posted = Arc::new(AtomicUsize::new(0));
        let seen = posted.clone();
        tokio::spawn(async move {
            // What POST /api/provider/model/<run op> answers.
            let reply =
                "principal_context_required: model runs require a principal-scoped launch context";
            while let Ok((mut socket, _)) = listener.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = socket.read(&mut [0u8; 16 * 1024]).await;
                let head = format!("HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", reply.len());
                let _ = socket.write_all(format!("{head}{reply}").as_bytes()).await;
            }
        });
        let run_id = format!("run:sha256:{}", "a".repeat(64));
        for op in ["runs_create", "runs_get", "runs_events", "runs_cancel"] {
            let line = serde_json::json!({"id": 97, "request": {"type": "resource_invoke",
                "uri": format!("elastos://model/{op}"), "operation": op, "token": "tok",
                "body": {"run_id": run_id, "request_id": "model-v1:1:n", "offer_id": "m",
                    "operation": "text.generate", "input": {}}}});
            let manifest = ["elastos://model/*".to_string()];
            let response = handle_remote_request(
                &line.to_string(),
                &api_url,
                "client-token",
                "test-capsule",
                &manifest,
                Some(ALICE),
            )
            .await
            .expect("the guest gets a structured refusal, not a bridge error");
            let code = &response["response"]["code"];
            assert_eq!(code, "principal_context_required", "{op}: {response}");
        }
        assert_eq!(
            posted.load(Ordering::SeqCst),
            0,
            "a model run body was posted"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bridge_timeout_cancels_pending_request() {
        let mut ctx = bridge_context();
        ctx.manifest_capabilities = vec!["elastos://content/*".to_string()];
        let pending_store = ctx.pending_store.clone();
        let line = serde_json::json!({
            "id": 98,
            "request": {
                "type": "request_capability",
                "resource": "elastos://content/publish",
                "action": "write",
                "reason": "timeout test"
            }
        });

        let response = handle_request(&line.to_string(), &Some(ctx)).await.unwrap();
        assert_eq!(response["response"]["code"], "timeout");
        assert!(
            pending_store.list_pending().await.is_empty(),
            "30s timeout must cancel the orphaned Pending request"
        );
        assert_eq!(pending_store.pending_count().await, 0);
    }

    #[tokio::test]
    async fn bridge_cancelled_request_cancels_pending_request() {
        let mut ctx = bridge_context();
        ctx.manifest_capabilities = vec!["elastos://content/*".to_string()];
        let pending_store = ctx.pending_store.clone();
        let line = serde_json::json!({
            "id": 99,
            "request": {
                "type": "request_capability",
                "resource": "elastos://content/publish",
                "action": "write",
                "reason": "cancel test"
            }
        })
        .to_string();

        let ctx = Some(ctx);
        let mut fut = Box::pin(handle_request(&line, &ctx));
        tokio::select! {
            _ = &mut fut => panic!("expected request_capability to wait for approval"),
            _ = async {
                loop {
                    if !pending_store.list_pending().await.is_empty() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        let pending_id = pending_store.list_pending().await[0].id.to_string();
        drop(fut);

        assert!(
            pending_store.list_pending().await.is_empty(),
            "dropping/cancelling bridge request must cancel pending request"
        );
        let req = pending_store.get_request(&pending_id).await.unwrap();
        assert!(!req.is_pending());
    }

    #[tokio::test]
    async fn remote_bridge_cancel_dispatches_delete_on_abort_and_poll_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (delete_tx, delete_rx) = tokio::sync::oneshot::channel::<String>();
        let server = tokio::spawn(async move {
            let mut delete_tx = Some(delete_tx);
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = req.lines().next().unwrap_or("");
                if line.starts_with("POST /api/capability/request ") {
                    let body = r#"{"status":"pending","request_id":"req-remote-1"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if line.starts_with("GET /api/capability/request/req-remote-1 ") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno")
                        .await;
                } else if line.starts_with("DELETE /api/capability/request/req-remote-1 ") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    if let Some(tx) = delete_tx.take() {
                        let _ = tx.send(line.to_string());
                        break;
                    }
                }
            }
        });

        let base = LoopbackHttpBaseUrl::parse(&format!("http://{}", addr)).unwrap();
        let client = reqwest::Client::new();
        let res = super::capability_wait::await_remote_capability_token(
            &serde_json::json!(7),
            &client,
            &base,
            "token-abc",
            "req-remote-1",
            None,
        )
        .await;
        // Poll got invalid non-JSON ("no"), returning Err while Drop guard cancels req-remote-1.
        assert!(res.is_err());

        let deleted_line = tokio::time::timeout(std::time::Duration::from_secs(2), delete_rx)
            .await
            .expect("Drop guard must dispatch DELETE on poll error/cancellation")
            .unwrap();
        assert!(deleted_line.starts_with("DELETE /api/capability/request/req-remote-1 "));
        server.abort();
    }

    #[tokio::test]
    async fn dropped_delivery_guard_revokes_undelivered_local_grant_and_aborted_post_cancels_remote(
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Local bridge: dropping the returned CapabilityDeliveryGuard before disarming
        //    (e.g., if UnixStream write/flush fails) revokes the granted token.
        let mut bridge_ctx = bridge_context();
        bridge_ctx.manifest_capabilities = vec!["elastos://did/*".to_string()];
        let cap_mgr = Arc::clone(&bridge_ctx.capability_manager);
        let pending_store = Arc::clone(&bridge_ctx.pending_store);
        let ctx = Some(bridge_ctx);

        let req_line = r#"{"id":9,"request":{"type":"request_capability","resource":"elastos://did/1","action":"read","reason":"delivery guard test"}}"#;
        let bridge_fut = tokio::spawn({
            let line = req_line.to_string();
            async move { handle_request_with_delivery(&line, &ctx).await }
        });

        let req_id = loop {
            let pending = pending_store.list_pending().await;
            if let Some(first) = pending.into_iter().next() {
                break first.id.0;
            }
            tokio::task::yield_now().await;
        };
        let token = cap_mgr.grant(
            "test-capsule",
            elastos_runtime::capability::ResourceId::new("elastos://did/1"),
            elastos_runtime::capability::Action::Read,
            elastos_runtime::capability::TokenConstraints::default(),
            None,
        );
        let token_copy = token.clone();
        pending_store
            .grant_request(
                &req_id,
                token,
                elastos_runtime::capability::GrantDuration::Session,
            )
            .await
            .unwrap();

        let (resp, guard) = bridge_fut.await.unwrap().unwrap();
        assert_eq!(resp["response"]["type"], "capability_token");
        // Drop the guard WITHOUT calling disarm(), simulating socket write_all failure.
        drop(guard);
        for _ in 0..50 {
            if cap_mgr.is_token_inactive(&token_copy).await
                && !pending_store
                    .get_request(&req_id)
                    .await
                    .unwrap()
                    .is_granted()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!pending_store
            .get_request(&req_id)
            .await
            .unwrap()
            .is_granted());
        assert!(cap_mgr.is_token_inactive(&token_copy).await);

        // 2. Remote bridge: cancelling POST mid-response triggers DELETE /api/capability/request/:id.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (post_seen_tx, post_seen_rx) = tokio::sync::oneshot::channel::<()>();
        let (delete_tx, delete_rx) = tokio::sync::oneshot::channel::<String>();
        let post_seen_tx = Arc::new(std::sync::Mutex::new(Some(post_seen_tx)));
        let delete_tx = Arc::new(std::sync::Mutex::new(Some(delete_tx)));
        let server = tokio::spawn({
            let post_seen_tx = Arc::clone(&post_seen_tx);
            let delete_tx = Arc::clone(&delete_tx);
            async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let post_seen_tx = Arc::clone(&post_seen_tx);
                    let delete_tx = Arc::clone(&delete_tx);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let line = req.lines().next().unwrap_or("");
                        if line.starts_with("POST /api/capability/request ") {
                            let body = r#"{"status":"pending","request_id":"req-post-abort"}"#;
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            if let Some(tx) = post_seen_tx.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                            let _ = sock.write_all(body.as_bytes()).await;
                        } else if line.starts_with("DELETE /api/capability/request/req-post-abort ")
                        {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                            if let Some(tx) = delete_tx.lock().unwrap().take() {
                                let _ = tx.send(line.to_string());
                            }
                        }
                    });
                }
            }
        });
        let base = LoopbackHttpBaseUrl::parse(&format!("http://{}", addr)).unwrap();
        let client = reqwest::Client::new();
        let post_task = tokio::spawn({
            let client = client.clone();
            let base = base.clone();
            async move {
                super::capability_wait::send_remote_capability_request(
                    &client,
                    &base,
                    "token-abc",
                    "elastos://did/1",
                    "read",
                    "post abort test",
                )
                .await
            }
        });
        post_seen_rx.await.unwrap();
        post_task.abort();
        let _ = post_task.await;

        let deleted_line = tokio::time::timeout(std::time::Duration::from_secs(2), delete_rx)
            .await
            .expect("aborted POST must dispatch DELETE once response yields request_id")
            .unwrap();
        assert!(deleted_line.starts_with("DELETE /api/capability/request/req-post-abort "));
        server.abort();

        // 3. Remote bridge: truncated POST body with `x-elastos-capability-request-id` header
        //    still dispatches DELETE /api/capability/request/:id on body parse failure.
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let (delete2_tx, delete2_rx) = tokio::sync::oneshot::channel::<String>();
        let delete2_tx = Arc::new(std::sync::Mutex::new(Some(delete2_tx)));
        let server2 = tokio::spawn({
            let delete2_tx = Arc::clone(&delete2_tx);
            async move {
                loop {
                    let Ok((mut sock, _)) = listener2.accept().await else {
                        break;
                    };
                    let delete2_tx = Arc::clone(&delete2_tx);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let line = req.lines().next().unwrap_or("");
                        if line.starts_with("POST /api/capability/request ") {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nx-elastos-capability-request-id: req-header-cancel\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"truncated",
                                )
                                .await;
                        } else if line
                            .starts_with("DELETE /api/capability/request/req-header-cancel ")
                        {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                            if let Some(tx) = delete2_tx.lock().unwrap().take() {
                                let _ = tx.send(line.to_string());
                            }
                        }
                    });
                }
            }
        });
        let base2 = LoopbackHttpBaseUrl::parse(&format!("http://{}", addr2)).unwrap();
        let post_err = super::capability_wait::send_remote_capability_request(
            &client,
            &base2,
            "token-abc",
            "elastos://did/1",
            "read",
            "truncated body cancel test",
        )
        .await;
        assert!(post_err.is_err());
        let deleted2 = tokio::time::timeout(std::time::Duration::from_secs(2), delete2_rx)
            .await
            .expect("truncated POST body with header ID must dispatch DELETE")
            .unwrap();
        assert!(deleted2.starts_with("DELETE /api/capability/request/req-header-cancel "));
        server2.abort();
    }
}
