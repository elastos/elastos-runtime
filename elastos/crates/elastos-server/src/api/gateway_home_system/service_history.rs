use super::*;

/// Inbox copy per service kind: what the owner is asked for, and what an
/// approval does.
pub(super) fn home_services_request_notification_copy(
    kind: &str,
    uri: &str,
) -> (&'static str, &'static str) {
    if kind == crate::carrier::ENGINE_SERVICE_KIND && uri == crate::carrier::ENGINE_SERVICE_URI {
        (
            "Browser Engine",
            "Approval allows the requested Browser Engine operations through your Runtime.",
        )
    } else if kind == super::super::MODEL_SERVICE_KIND && uri == super::super::MODEL_SERVICE_URI {
        (
            "AI model",
            "Approval is for one named model offer through your Runtime. A generic request needs a new exact-offer request before approval.",
        )
    } else {
        (
            "Browser Exit Node",
            "Approval records your intent; Browser access still requires an installed remote Exit grant.",
        )
    }
}

pub(in crate::api::gateway) fn resolved_home_service_access_history(
    data_dir: &std::path::Path,
    context: &HomeLaunchTokenContext,
) -> Vec<HomeNotificationEntrySummary> {
    let Ok(state) = home_services_requests_state(data_dir, context) else {
        return Vec::new();
    };
    let now = now_ts();
    let mut rows = state
        .requests
        .values()
        .filter(|request| request.status != "pending")
        .map(|request| {
            let expired = request.status == "approved"
                && request
                    .grant_expires_at
                    .is_some_and(|expires_at| expires_at <= now);
            let (decision_status, outcome, verb) = if expired {
                ("expired", "Grant expired", "expired")
            } else {
                match request.status.as_str() {
                    "approved" => ("approved", "Access granted", "approved"),
                    "denied" => ("declined", "Access denied", "denied"),
                    "revoked" => ("revoked", "Access revoked", "revoked"),
                    other => (other, "Closed", other),
                }
            };
            let (service_noun, _) = home_services_request_notification_copy(
                &request.service_kind,
                &request.service_uri,
            );
            HomeNotificationEntrySummary {
                id: format!("service-access-history:{}", request.request_id),
                source_app: INBOX_CAPSULE_ID.to_string(),
                kind: "service_access_history".to_string(),
                title: format!(
                    "{} · {service_noun} ({verb})",
                    request.requester_display_name
                ),
                body: format!(
                    "{} · {}. {outcome}.",
                    request.requester_display_name, request.service_display_name
                ),
                severity: "info".to_string(),
                read: true,
                created_at: request.updated_at.max(request.created_at),
                approval_section: Some("history".to_string()),
                decision_status: Some(decision_status.to_string()),
                outcome: Some(outcome.to_string()),
                ..Default::default()
            }
        })
        .collect::<Vec<_>>();
    rows.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    rows
}
