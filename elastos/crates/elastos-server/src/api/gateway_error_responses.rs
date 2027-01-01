use super::*;

pub(super) fn system_error_response(err: anyhow::Error) -> Response {
    if let Some(response) = gateway_walletconnect::consent_conflict_response(&err) {
        return response;
    }
    if let Some(response) = protected_record_kept_elsewhere_response(&err) {
        return response;
    }
    if let Some(text) = gateway_home_system::home_appearance_preference_request_message(&err) {
        return (StatusCode::BAD_REQUEST, text.to_string()).into_response();
    }
    if let Some(text) = gateway_home_system_ai_provider::ai_provider_request_message(&err) {
        return (StatusCode::BAD_REQUEST, text.to_string()).into_response();
    }
    let text = err.to_string();
    let status = if text.contains("home launch token")
        || text.contains("admin passkey required")
        || text.contains("proof-bound passkey session required")
        || text.contains("fresh passkey")
        || text.contains("passkey step-up")
    {
        StatusCode::FORBIDDEN
    } else if text.contains("model retirement pending")
        || text.contains("model activation pending")
        || text.contains("selection_unavailable")
    {
        StatusCode::CONFLICT
    } else if text.contains("nickname must")
        || text.contains("missing")
        || text.contains("background image")
        || text.contains("wallet connector")
        || text.contains("WalletConnect connector")
        || text.contains("approval method")
        || text.contains("built-in wallet request")
        || text.contains("share terms")
        || text.contains("hosted connection is required")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, gateway_error_text("system", &err)).into_response()
}

pub(super) fn home_error_response(err: anyhow::Error) -> Response {
    if let Some(response) = protected_record_kept_elsewhere_response(&err) {
        return response;
    }
    let profile_required = gateway_home_system::profile_required_message(&err);
    let appearance_request = gateway_home_system::home_appearance_preference_request_message(&err);
    let text = profile_required
        .map(str::to_string)
        .or_else(|| appearance_request.map(str::to_string))
        .unwrap_or_else(|| err.to_string());
    let shown = gateway_shown_text("home", text.clone(), &err);
    if text.contains("home launch token") || text.contains("gateway identity") {
        return (StatusCode::FORBIDDEN, shown).into_response();
    }
    if text.contains("admin passkey required") {
        return (StatusCode::FORBIDDEN, shown).into_response();
    }
    if text.contains("share terms") || text.contains("hosted connection is required") {
        return (StatusCode::BAD_REQUEST, shown).into_response();
    }
    if profile_required.is_some()
        || text == crate::collaboration_release_network::COMMUNITY_LEFT_DETAIL
    {
        return (StatusCode::CONFLICT, shown).into_response();
    }
    if appearance_request.is_some() {
        return (StatusCode::BAD_REQUEST, shown).into_response();
    }
    let status = if text.contains("service access request delivery failed: service offer")
        || text.contains("service access request delivery failed: only Browser Exit")
    {
        StatusCode::BAD_REQUEST
    } else if text.contains("people discovery delivery failed")
        || text.contains("service access request delivery failed")
    {
        StatusCode::SERVICE_UNAVAILABLE
    } else if text.contains("service access request")
        || text.contains("service offer")
        || text.contains("provider grant")
        || text.contains("configured remote Exit grants")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, shown).into_response()
}
