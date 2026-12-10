//! Principal-scoped listing and passkey-approved removal of local saved Recovery Kits.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::auth_gateway::{
    audit_event, auth_error_response, require_active_principal_for_context, AuditEventInput,
};
use super::gateway::{
    consume_passkey_step_up_token, require_home_launch_token_binding, GatewayState,
    HOME_CAPSULE_ID, SYSTEM_CAPSULE_ID,
};

const LOCAL_REMOVE_OPERATION: &str = "auth.full-recovery-bundle.local-remove";
const LOCAL_REMOVE_STEP_UP_TTL_SECS: u64 = 180;
const LOCAL_REMOVE_RESPONSE_SCHEMA: &str = "elastos.recovery-kit.local-remove.response/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveLocalRecoveryArchiveRequest {
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub all: bool,
    pub step_up_token: String,
}

#[derive(Serialize)]
struct LocalSavedArchiveSummary {
    folder: &'static str,
    sha256: String,
    filename: String,
    bytes: u64,
    kind: String,
    encrypted: bool,
    has_profile: bool,
}

#[derive(Serialize)]
struct RemoveLocalRecoveryArchiveResponse {
    schema: &'static str,
    removed: usize,
}

pub(crate) async fn enrich_recovery_status(
    data_dir: &std::path::Path,
    principal_id: &str,
    localhost_root: &str,
    status: &mut Value,
) {
    status["local_archive_export_available"] =
        json!(crate::recovery_kit_transfer::export_available(data_dir));
    status["creator_kit_coverage"] = json!(
        crate::protected_content_runtime::creator_kit_coverage_status_async(
            data_dir,
            principal_id,
            localhost_root,
        )
        .await
    );
    status["local_saved_archives"] =
        local_saved_archives_json(data_dir, principal_id, localhost_root).await;
}

pub(crate) async fn local_saved_archives_json(
    data_dir: &std::path::Path,
    principal_id: &str,
    localhost_root: &str,
) -> Value {
    let dir = data_dir.to_path_buf();
    let pid = principal_id.to_string();
    let root = localhost_root.to_string();
    match tokio::task::spawn_blocking(move || {
        crate::recovery_kit_transfer::list_saved_archives(&dir, Some((&pid, &root)))
    })
    .await
    {
        Ok(Ok(items)) => {
            let summaries: Vec<LocalSavedArchiveSummary> = items
                .into_iter()
                .map(|item| LocalSavedArchiveSummary {
                    folder: item.folder,
                    sha256: item.sha256,
                    filename: item.filename,
                    bytes: item.bytes,
                    kind: item.kind,
                    encrypted: item.encrypted,
                    has_profile: item.has_profile,
                })
                .collect();
            json!(summaries)
        }
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "failed to list saved local recovery kits");
            json!([])
        }
        Err(error) => {
            tracing::warn!(error = %error, "failed to join local recovery kit listing task");
            json!([])
        }
    }
}

pub async fn remove_local_recovery_archives(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<RemoveLocalRecoveryArchiveRequest>,
) -> Response {
    let sha256 = input
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    if sha256.is_some() == input.all {
        return (
            StatusCode::BAD_REQUEST,
            "Specify either sha256 or all=true when removing local Recovery Kits.",
        )
            .into_response();
    }
    if let Some(ref digest) = sha256 {
        if crate::recovery_kit_transfer::validate_archive_sha256(digest).is_err() {
            return (
                StatusCode::BAD_REQUEST,
                "Invalid Recovery Kit archive identifier.",
            )
                .into_response();
        }
    }
    let launch = match require_home_launch_token_binding(
        &state.data_dir,
        &headers,
        &[HOME_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    ) {
        Ok(launch) => launch,
        Err(err) => return auth_error_response(err),
    };
    if launch.context.proof_binding_id.is_none() {
        return auth_error_response(anyhow::anyhow!("missing proof-bound auth session"));
    }
    let context = launch.context.clone();
    let principal = match require_active_principal_for_context(&state, &context) {
        Ok(principal) => principal,
        Err(err) => return auth_error_response(err),
    };
    let intent = if let Some(ref digest) = sha256 {
        json!({ "sha256": digest })
    } else {
        json!({ "all": true })
    };
    if let Err(err) = consume_passkey_step_up_token(
        &state.data_dir,
        &input.step_up_token,
        &launch,
        LOCAL_REMOVE_STEP_UP_TTL_SECS,
        LOCAL_REMOVE_OPERATION,
        &intent,
    ) {
        return auth_error_response(err);
    }
    let dir = state.data_dir.clone();
    let pid = principal.principal_id.clone();
    let root = principal.localhost_root.clone();
    let remove_all = input.all;
    let target_sha = sha256.clone();
    let result = tokio::task::spawn_blocking(move || {
        if remove_all {
            crate::recovery_kit_transfer::remove_all_saved_archives(&dir, Some((&pid, &root)))
        } else {
            let digest = target_sha.as_deref().unwrap_or_default();
            crate::recovery_kit_transfer::remove_saved_archive(&dir, digest, Some((&pid, &root)))
                .map(usize::from)
        }
    })
    .await;
    let removed = match result {
        Ok(Ok(count)) => count,
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "failed to remove local recovery kit");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not remove local Recovery Kit on this Home.",
            )
                .into_response();
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to join local recovery kit removal task");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not remove local Recovery Kit on this Home.",
            )
                .into_response();
        }
    };
    let _ = crate::auth::append_audit_event(
        &super::gateway::home_launch_auth_data_dir(&state.data_dir),
        audit_event(AuditEventInput {
            event_type: "auth.full_recovery_bundle.local_removed",
            principal_id: Some(principal.principal_id),
            proof_binding_id: Some(principal.proof_binding_id),
            session_id: Some(context.session_id),
            result: "ok",
            reason: "local saved recovery kit removed after passkey verification",
            occurred_at: crate::auth::now_ts(),
            ..AuditEventInput::default()
        }),
    );
    Json(RemoveLocalRecoveryArchiveResponse {
        schema: LOCAL_REMOVE_RESPONSE_SCHEMA,
        removed,
    })
    .into_response()
}
