use super::*;

pub(super) async fn inbox_summary(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Response {
    let authority =
        match require_runtime_wallet_authority(&state.data_dir, &headers, &[INBOX_CAPSULE_ID]) {
            Ok(authority) => authority,
            Err(err) => return inbox_error_response(err),
        };
    let context = authority.home_launch_context();

    let home_state = home_state(&state.data_dir);
    let mut notifications = home_state.notifications;
    let contact_authority =
        match super::gateway_home_system::load_configured_contact_authority_for_context(
            &state.data_dir,
            &context,
            state.collaboration_discovery_service.as_ref(),
        ) {
            Ok(authority) => authority,
            Err(err) => return inbox_error_response(err),
        };
    if let Err(err) = super::gateway_home_system::apply_contact_request_notification_projection(
        &state.data_dir,
        contact_authority.as_ref(),
        state.collaboration_chat_product_port.as_ref(),
        &mut notifications,
    ) {
        return inbox_error_response(err);
    }
    let wallet_approvals = system_wallet_approvals_summary(&state, &authority, true).await;
    let (pending_wallet_approvals, resolved_wallet_approvals): (Vec<_>, Vec<_>) = wallet_approvals
        .approval_requests
        .into_iter()
        .partition(|request| request.status == "pending");
    append_inbox_requests(
        &state,
        &context,
        pending_wallet_approvals,
        &mut notifications,
    )
    .await;
    let mut approval_history =
        wallet_approval_history_entries(&state, &context, resolved_wallet_approvals);
    approval_history.extend(
        super::gateway_home_system::resolved_home_service_access_history(&state.data_dir, &context),
    );
    approval_history.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    approval_history.truncate(50);
    // Inbox draws hosted decisions and their history from `hosted_routes`.
    #[cfg(unix)]
    let hosted_routes = match owner_hosted_routes(&state.data_dir, &context) {
        Ok(routes) => {
            let pending = routes.iter().filter(|route| route.is_pending()).count();
            notifications.attention_count += pending;
            notifications.unread_count += pending;
            notifications.pending_count += pending;
            routes
        }
        Err(err) => return inbox_error_response(err),
    };
    Json(InboxSummaryResponse {
        wallet_session: context
            .proof_binding_id
            .as_deref()
            .is_some_and(|id| id.starts_with("proof:signin-wallet:")),
        app: HomeCapsuleIdentity {
            id: INBOX_CAPSULE_ID.to_string(),
            route: "/apps/inbox/".to_string(),
        },
        notifications,
        approval_history,
        #[cfg(unix)]
        hosted_routes,
    })
    .into_response()
}

/// Adds the person's open Inbox requests kept outside the Home notification
/// store. Inbox, Home's summary and Home events all read this one list, so a
/// request Inbox shows also counts in Home's badge, raises its notification
/// and changes the Inbox events cursor. Owner hosted decisions come from
/// `owner_hosted_routes`.
pub(super) async fn append_inbox_requests(
    state: &GatewayState,
    context: &HomeLaunchTokenContext,
    wallet_approvals: Vec<SystemWalletApprovalSummary>,
    notifications: &mut HomeNotificationsSummary,
) {
    // Legacy hosted-route prompts in the store are superseded by the owner's
    // private decisions.
    #[cfg(unix)]
    {
        notifications.entries.retain(|entry| {
            !entry.action_ref.as_ref().is_some_and(|action| {
                action
                    .action_id
                    .starts_with(crate::api::model_provider_egress_decision::APPROVE_PREFIX)
            })
        });
        notifications.unread_count = notifications
            .entries
            .iter()
            .filter(|entry| !entry.read)
            .count();
        notifications.attention_count = notifications
            .entries
            .iter()
            .filter(|entry| entry.severity == "attention")
            .count();
    }
    append_home_service_access_notifications(&state.data_dir, context, notifications);
    append_custody_request_notifications(&state.data_dir, context, notifications);
    super::gateway_public_ipfs::append_public_metadata_notifications(state, context, notifications);
    if let Some(card) =
        super::gateway_collaboration_presence::community_presence_request_notification(
            state, context,
        )
    {
        notifications.unread_count += 1;
        notifications.attention_count += 1;
        notifications.entries.push(card);
    }
    if let Some(card) = gateway_browser_internet::notification(state, context) {
        notifications.unread_count += usize::from(!card.read);
        notifications.attention_count += usize::from(card.severity == "attention");
        notifications.entries.push(card);
    }
    if let Some(card) = gateway_walletconnect::notification(state, context) {
        notifications.unread_count += usize::from(!card.read);
        notifications.attention_count += usize::from(card.severity == "attention");
        notifications.entries.push(card);
    }
    append_wallet_approval_notifications(
        notifications,
        wallet_approvals,
        crate::public_metadata_consent::public_metadata_offered(&state.data_dir),
    );
    // Runtime capability requests are the admin's to answer.
    if ensure_admin_context(&state.data_dir, context).is_ok() {
        if let Some(card) = gateway_update_notice::notification(&state.data_dir, context).await {
            notifications.unread_count += usize::from(!card.read);
            notifications.entries.push(card);
        }
        if let Ok(capability_requests) = runtime_capability_pending_requests(&state.data_dir).await
        {
            append_runtime_capability_notifications(notifications, capability_requests);
        }
    }
    if let Ok(inspect_requests) =
        pending_inspect_action_requests(&state.data_dir, &context.principal_id)
    {
        append_inspect_action_notifications(notifications, inspect_requests);
    }
    finalize_inbox_notifications(notifications);
}

/// Canonical Runtime-owned classification for Inbox, Home, and Control Centre.
pub(in crate::api::gateway) fn classify_inbox_entry(entry: &mut HomeNotificationEntrySummary) {
    let action_id = entry
        .action_ref
        .as_ref()
        .map(|action| action.action_id.as_str())
        .unwrap_or("");
    let (section, default_status) = match entry.kind.as_str() {
        "wallet_approval_request"
        | "service_access_request"
        | "capability_request"
        | "inspect_action_request"
        | "external_http_request"
        | "hosted_route_decision"
        | "contact_request"
        | "browser_internet_request"
        | "walletconnect_internet_request"
        | "community_presence_request"
        | "public_metadata_consent"
        | "custody_node_request"
        | "custody_node_approving"
        | "custody_node_resumable"
        | "custody_node_taken"
        | "custody_node_incomplete"
        | "public_metadata_stopping" => (Some("pending"), Some("pending")),
        "service_access_grant" | "public_metadata_sharing" => (Some("permission"), Some("active")),
        crate::custody_surface::INBOX_KIND_PUBLIC_METADATA_OFF => (Some("permission"), Some("off")),
        "public_metadata_paused" => (Some("permission"), Some("paused")),
        "public_metadata_unreadable" => (Some("permission"), Some("unknown")),
        "browser_internet_decision" => {
            if action_id.starts_with("browser-internet-turn-off:") {
                (Some("permission"), Some("active"))
            } else {
                (Some("history"), Some("revoked"))
            }
        }
        "walletconnect_internet_decision" => {
            if action_id.starts_with("walletconnect-internet-turn-off:") {
                (Some("permission"), Some("active"))
            } else {
                (Some("history"), Some("revoked"))
            }
        }
        "hosted_route_history" => {
            if action_id.starts_with("model-egress-end:") {
                (Some("permission"), Some("active"))
            } else {
                (Some("history"), None)
            }
        }
        "wallet_approval_history" | "service_access_history" | "service_access_decision" => {
            (Some("history"), None)
        }
        "home_update_available" => (None, None),
        _ => (
            (entry.severity == "attention" && entry.action_ref.is_some()).then_some("pending"),
            None,
        ),
    };
    entry.approval_section = section.map(ToString::to_string);
    if entry.decision_status.is_none() {
        entry.decision_status = default_status.map(ToString::to_string);
    }
}

pub(in crate::api::gateway) fn finalize_inbox_notifications(
    notifications: &mut HomeNotificationsSummary,
) {
    let mut pending_count = 0usize;
    for entry in &mut notifications.entries {
        classify_inbox_entry(entry);
        if entry.approval_section.as_deref() == Some("pending") {
            pending_count += 1;
        }
    }
    notifications.pending_count = pending_count;
}

fn wallet_approval_history_reason(request: &SystemWalletApprovalSummary) -> String {
    match request.playback_item_title.as_deref() {
        Some(title)
            if request.intent
                == elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_INTENT
                || request.resource
                    == elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_RESOURCE =>
        {
            format!("Open \"{title}\"")
        }
        _ => request.reason.clone(),
    }
}

fn wallet_approval_history_entries(
    state: &GatewayState,
    context: &HomeLaunchTokenContext,
    resolved: Vec<SystemWalletApprovalSummary>,
) -> Vec<HomeNotificationEntrySummary> {
    let effects_by_approval =
        gateway_transaction_effects::approval_effect_outcomes(state, &context.principal_id);
    let wallet_outcomes_by_approval =
        gateway_transaction_effects::approval_wallet_activity_outcomes(
            state,
            &context.principal_id,
        );
    resolved
        .into_iter()
        .map(|request| {
            let capsule = request
                .requesting_app_name
                .clone()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| {
                    if request.capsule_id.trim().is_empty() {
                        "An app".to_string()
                    } else {
                        request.capsule_id.clone()
                    }
                });
            let projection = project_wallet_approval_history(
                &request,
                effects_by_approval.get(&request.request_id).copied(),
                wallet_outcomes_by_approval
                    .get(&request.request_id)
                    .copied(),
            );
            let timestamp = request
                .completed_at
                .or(request.approved_at)
                .unwrap_or(request.created_at);
            let reason_text = wallet_approval_history_reason(&request);
            HomeNotificationEntrySummary {
                requesting_origin: request.requesting_origin.clone(),
                id: format!("wallet-approval-history:{}", request.request_id),
                source_app: if request.capsule_id
                    == crate::protected_content_runtime::RUNTIME_PROVIDER_ID
                {
                    String::new()
                } else {
                    request.capsule_id.clone()
                },
                kind: "wallet_approval_history".to_string(),
                title: wallet_approval_display_title(
                    &request.intent,
                    &request.resource,
                    request.product_operation.as_deref(),
                ),
                body: format!("{capsule} · {reason_text}. {}.", projection.outcome),
                action_ref: None,
                severity: "info".to_string(),
                read: true,
                created_at: timestamp,
                approval_section: Some("history".to_string()),
                approval_decision: Some(projection.approval_decision.to_string()),
                decision_status: Some(projection.decision_status.to_string()),
                outcome: Some(projection.outcome.to_string()),
                ..Default::default()
            }
        })
        .collect()
}

/// Hosted access decisions and their history. They are the owner's alone, so
/// anyone else gets none.
#[cfg(unix)]
pub(super) fn owner_hosted_routes(
    data_dir: &std::path::Path,
    context: &HomeLaunchTokenContext,
) -> anyhow::Result<Vec<crate::api::model_provider_egress_decision::HostedRouteSummary>> {
    if ensure_admin_context(data_dir, context).is_err() {
        return Ok(Vec::new());
    }
    crate::api::model_provider_egress_decision::inbox_history(data_dir)
}

/// Each pending hosted decision as the owner's Home notification; Inbox
/// answers it with the same approve action.
#[cfg(unix)]
pub(super) fn append_hosted_route_notifications(
    notifications: &mut HomeNotificationsSummary,
    routes: &[crate::api::model_provider_egress_decision::HostedRouteSummary],
) {
    for route in routes.iter().filter(|route| route.is_pending()) {
        let provider = if route.provider.trim().is_empty() {
            "Hosted model"
        } else {
            route.provider.as_str()
        };
        notifications.unread_count += 1;
        notifications.attention_count += 1;
        notifications.entries.push(HomeNotificationEntrySummary {
            requesting_origin: None,
            id: format!("external-http-request:{}", route.id),
            source_app: INBOX_CAPSULE_ID.to_string(),
            kind: "hosted_route_decision".to_string(),
            title: format!("{provider} access request"),
            body: format!(
                "This Home asks to reach {provider} at {}. Approve or deny it in Inbox.",
                route.origin
            ),
            action_ref: Some(HomeNotificationActionSummary {
                app: INBOX_CAPSULE_ID.to_string(),
                action_id: format!(
                    "{}{}",
                    crate::api::model_provider_egress_decision::APPROVE_PREFIX,
                    route.id
                ),
            }),
            severity: "attention".to_string(),
            read: false,
            created_at: route.requested_at,
            passkey_approval: false,
            step_up_request: None,
            ..Default::default()
        });
    }
}

/// `metadata_public_line`: whether public metadata sharing is offered on
/// this Home (A5); only then does a creator approval say its metadata is
/// public.
pub(super) fn append_wallet_approval_notifications(
    notifications: &mut HomeNotificationsSummary,
    approval_requests: Vec<SystemWalletApprovalSummary>,
    metadata_public_line: bool,
) {
    for request in approval_requests {
        notifications.unread_count += 1;
        notifications.attention_count += 1;
        let review_in_wallet = request.intent == "browser_account_access"
            || !is_managed_wallet_proof_type(&request.proof_type)
            || request.connector_id.is_some();
        let passkey_approval = !review_in_wallet;
        let source_app =
            if request.capsule_id == crate::protected_content_runtime::RUNTIME_PROVIDER_ID {
                String::new()
            } else {
                request.capsule_id.clone()
            };
        let capsule = request
            .requesting_app_name
            .clone()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| {
                if request.capsule_id.trim().is_empty() {
                    "A capsule".to_string()
                } else {
                    request.capsule_id.clone()
                }
            });
        notifications.entries.push(HomeNotificationEntrySummary {
            requesting_origin: request.requesting_origin.clone(),
            id: format!("wallet-approval-request:{}", request.request_id),
            source_app,
            kind: "wallet_approval_request".to_string(),
            title: wallet_approval_display_title(
                &request.intent,
                &request.resource,
                request.product_operation.as_deref(),
            ),
            body: format!(
                "{} requests wallet approval for {}.{}",
                capsule,
                request.reason,
                // Display only: the hashed approval request is unchanged.
                if metadata_public_line
                    && (request.product_operation.as_deref()
                        == Some("protected_content_creator_mint")
                        || request.reason == RUNTIME_CUSTODY_CREATOR_APPROVAL_REASON)
                {
                    " This asset's metadata is public on IPFS."
                } else {
                    ""
                }
            ),
            action_ref: Some(HomeNotificationActionSummary {
                app: WALLET_CAPSULE_ID.to_string(),
                action_id: format!(
                    "{}:{}",
                    if review_in_wallet {
                        "wallet-review-request"
                    } else {
                        "wallet-approve-request"
                    },
                    request.request_id
                ),
            }),
            severity: "attention".to_string(),
            read: false,
            created_at: request.created_at,
            passkey_approval,
            step_up_request: None,
            ..Default::default()
        });
    }
}

pub(super) async fn runtime_capability_pending_requests(
    data_dir: &std::path::Path,
) -> anyhow::Result<Vec<RuntimeCapabilityPendingRequest>> {
    let coords = load_live_runtime_coords(data_dir)
        .await
        .ok_or_else(|| anyhow::anyhow!("local runtime is not running"))?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let shell_token = home_attach_shell(&client, &coords.api_url, &coords.attach_secret).await?;
    let response = client
        .get(format!("{}/api/capability/pending", coords.api_url))
        .header(AUTHORIZATION, format!("Bearer {shell_token}"))
        .send()
        .await?
        .error_for_status()?
        .json::<RuntimeCapabilityPendingResponse>()
        .await?;
    Ok(response.requests)
}

pub(super) fn append_runtime_capability_notifications(
    notifications: &mut HomeNotificationsSummary,
    capability_requests: Vec<RuntimeCapabilityPendingRequest>,
) {
    for request in capability_requests {
        notifications.unread_count += 1;
        notifications.attention_count += 1;
        notifications.entries.push(HomeNotificationEntrySummary {
            requesting_origin: None,
            id: format!("capability-request:{}", request.request_id),
            source_app: SYSTEM_CAPSULE_ID.to_string(),
            kind: "capability_request".to_string(),
            title: capability_request_title(&request.action),
            body: format!(
                "A capsule requests {} access to {}.",
                request.action, request.resource
            ),
            action_ref: Some(HomeNotificationActionSummary {
                app: SYSTEM_CAPSULE_ID.to_string(),
                action_id: format!("capability-approve-request:{}", request.request_id),
            }),
            severity: "attention".to_string(),
            read: false,
            created_at: request.requested_at,
            passkey_approval: false,
            step_up_request: None,
            ..Default::default()
        });
    }
}

fn capability_request_title(action: &str) -> String {
    match action {
        "read" => "Read access request".to_string(),
        "write" => "Write access request".to_string(),
        "execute" => "Execute access request".to_string(),
        "delete" => "Delete access request".to_string(),
        "message" => "Message access request".to_string(),
        "admin" => "Admin access request".to_string(),
        _ => "Capability request".to_string(),
    }
}

fn wallet_approval_title(intent: &str) -> String {
    match intent {
        "auth_challenge" => "Review sign-in request".to_string(),
        "capability_grant" => "Review access request".to_string(),
        "credential" => "Sign a credential".to_string(),
        "publish_envelope" => "Review publishing request".to_string(),
        "transaction_intent" => "Send transaction".to_string(),
        "browser_account_access" => "Share your wallet address with this site".to_string(),
        "browser_personal_sign" => "Sign a message".to_string(),
        "browser_typed_data_sign" => "Sign typed data".to_string(),
        "bitcoin_bip322_proof" => "Confirm this Bitcoin account is yours".to_string(),
        "revocation" => "Review request".to_string(),
        _ => "Review request".to_string(),
    }
}

fn wallet_approval_display_title(
    intent: &str,
    resource: &str,
    product_operation: Option<&str>,
) -> String {
    if intent == elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_INTENT
        || resource == elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_RESOURCE
    {
        return "Playback access".to_string();
    }
    if intent == "transaction_intent" {
        return match product_operation {
            Some("protected_content_purchase_approval") => "Spending limit".to_string(),
            Some("protected_content_purchase_buy") => "Purchase payment".to_string(),
            Some("protected_content_creator_mint") => "Publish release".to_string(),
            Some("protected_content_channel_create") => "Create channel".to_string(),
            Some("protected_content_earnings_withdraw") => "Withdraw earnings".to_string(),
            Some("protected_content_resale_approval") => "Resale approval".to_string(),
            Some("protected_content_resale_list") => "List for resale".to_string(),
            Some("protected_content_resale_cancel") => "Cancel resale listing".to_string(),
            Some("protected_content_resale_revoke") => "Revoke resale approval".to_string(),
            Some("marketplace_subscription_approval") => "Subscription spending limit".to_string(),
            Some("marketplace_subscription_subscribe") => "Channel subscription".to_string(),
            _ => wallet_approval_title(intent),
        };
    }
    wallet_approval_title(intent)
}

pub(super) async fn inbox_action(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let launch =
        match require_home_launch_token_binding(&state.data_dir, &headers, &[INBOX_CAPSULE_ID]) {
            Ok(launch) => launch,
            Err(err) => return inbox_error_response(err),
        };
    let authority = match runtime_wallet_authority(&launch) {
        Ok(authority) => authority,
        Err(err) => return inbox_error_response(err),
    };
    let context = launch.context.clone();

    let action = match parse_inbox_action_request(&headers, &body).map_err(anyhow::Error::msg) {
        Ok(req) => req,
        Err(err) => return inbox_error_response(err),
    };
    if action.action_id.starts_with("room-approve-request:")
        || action.action_id.starts_with("room-deny-request:")
    {
        if state.collaboration_chat_product_port.is_some() {
            return super::gateway_room::configured_legacy_room_control_unsupported_response();
        }
        if let Err(error) = ensure_admin_context(&state.data_dir, &context) {
            return inbox_error_response(error);
        }
    }
    if action.action_id.starts_with("capability-approve-request:")
        || action.action_id.starts_with("capability-deny-request:")
    {
        if let Err(error) = ensure_admin_context(&state.data_dir, &context) {
            return inbox_error_response(error);
        }
    }
    match dispatch_inbox_action(&state, &launch, &context, &authority, &action).await {
        Ok(message) => {
            let result = inspect_action_request_id_from_action(&action.action_id)
                .map(|request_id| inspect_action_result_receipt(&state.data_dir, request_id))
                .transpose();
            match result {
                Ok(result) => Json(InboxActionResponse { message, result }).into_response(),
                Err(err) => inbox_error_response(err),
            }
        }
        // A custody refusal answers with its code, as the Custody app's do.
        Err(err)
            if err
                .downcast_ref::<crate::custody_pool_setup::CustodyRefusal>()
                .is_some() =>
        {
            custody_error_response(err)
        }
        Err(err) => inbox_error_response(err),
    }
}

fn inspect_action_request_id_from_action(action_id: &str) -> Option<&str> {
    action_id
        .strip_prefix("inspect-approve-request:")
        .or_else(|| action_id.strip_prefix("inspect-deny-request:"))
}

fn parse_inbox_action_request(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<InboxActionRequest, String> {
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if content_type.starts_with("application/json") {
        serde_json::from_slice(body).map_err(|err| format!("invalid inbox action body: {err}"))
    } else if content_type.starts_with("application/x-www-form-urlencoded") {
        let action_id = form_urlencoded::parse(body.as_ref())
            .find_map(|(key, value)| (key == "action_id").then(|| value.into_owned()))
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| "missing action_id".to_string())?;
        Ok(InboxActionRequest {
            action_id,
            step_up_token: None,
            step_up_request: None,
        })
    } else {
        Err("unsupported inbox action content type".to_string())
    }
}

async fn dispatch_inbox_action(
    state: &GatewayState,
    launch: &RequiredHomeLaunchToken,
    context: &HomeLaunchTokenContext,
    authority: &RuntimeWalletAuthority,
    action: &InboxActionRequest,
) -> anyhow::Result<String> {
    let action_id = action.action_id.as_str();
    // Each positive permission decision from a wallet session uses the account's
    // passkey. Existing action-specific consumers keep their own exact intent.
    let positive = [
        "community-presence-always:",
        "community-presence-open:",
        "contact-accept-request:",
        "room-approve-request:",
        "capability-approve-request:",
        "service-approve-request:",
        "model-egress-approve:",
        crate::jev_approval_lens::HOSTED_HTTP_APPROVE_PREFIX,
    ]
    .iter()
    .any(|prefix| action_id.starts_with(prefix))
        || action_id == WALLET_PRICE_HTTP_APPROVE_ACTION_ID;
    let _approving_passkey = if positive {
        crate::api::auth_gateway::wallet_action_approval(
            state,
            launch,
            action.step_up_token.as_deref(),
            "inbox.approve",
            &serde_json::json!({"action_id":action_id}),
        )?
    } else {
        None
    };
    if action_id.starts_with("browser-internet-") {
        return gateway_browser_internet::answer(
            state,
            launch,
            action_id,
            action.step_up_token.as_deref(),
        )
        .await;
    }
    if action_id.starts_with("notification-read:home-update:")
        || action_id.starts_with("notification-dismiss:home-update:")
    {
        return gateway_update_notice::acknowledge(&state.data_dir, context, action_id).await;
    }
    if action_id.starts_with("walletconnect-internet-") {
        return gateway_walletconnect::answer(
            state,
            launch,
            action_id,
            action.step_up_token.as_deref(),
        )
        .await;
    }
    let data_dir = &state.data_dir;
    // Entries one account owns, such as its direct messages, change only for
    // that account.
    let viewer = super::gateway_home_system::load_profile_authority_for_context(data_dir, context)?
        .map(|profile| profile.document().profile_did.clone());
    if let Some(notification_id) = action_id.strip_prefix("notification-read:") {
        return Ok(
            match crate::notifications::mark_read(data_dir, viewer.as_deref(), notification_id)? {
                true => "Marked inbox entry read.".to_string(),
                false => "That inbox entry was already read or is no longer present.".to_string(),
            },
        );
    }
    if let Some(notification_id) = action_id.strip_prefix("notification-dismiss:") {
        return Ok(
            match crate::notifications::dismiss(data_dir, viewer.as_deref(), notification_id)? {
                true => "Dismissed inbox entry.".to_string(),
                false => "That inbox entry is already gone.".to_string(),
            },
        );
    }
    if let Some(answer) = super::gateway_collaboration_presence::answer_community_presence_request(
        state, context, action_id,
    )
    .await
    {
        return answer;
    }
    if let Some(request_hash) = action_id.strip_prefix("contact-accept-request:") {
        return decide_contact_request(
            state,
            context,
            request_hash,
            crate::collaboration_discovery::CollaborationContactDecision::Accepted,
        )
        .await;
    }
    if let Some(request_hash) = action_id.strip_prefix("contact-decline-request:") {
        return decide_contact_request(
            state,
            context,
            request_hash,
            crate::collaboration_discovery::CollaborationContactDecision::Declined,
        )
        .await;
    }
    if let Some(request_id) = action_id.strip_prefix("room-approve-request:") {
        let message = match crate::room_service::approve_request(data_dir, request_id)? {
            Some(outcome) => format!(
                "Approved Chat web guest request for {} on {}.",
                outcome.display_name, outcome.device_label
            ),
            None => "That web guest request is no longer pending.".to_string(),
        };
        let summary = crate::room_service::load_summary(data_dir)?;
        let _ = crate::notifications::sync_room_notifications(data_dir, &summary);
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        return Ok(message);
    }
    if let Some(request_id) = action_id.strip_prefix("room-deny-request:") {
        let message =
            match crate::room_service::deny_request(data_dir, request_id, "Denied from Inbox.")? {
                Some(outcome) => format!(
                    "Denied Chat web guest request for {} on {}.",
                    outcome.display_name, outcome.device_label
                ),
                None => "That web guest request is no longer pending.".to_string(),
            };
        let summary = crate::room_service::load_summary(data_dir)?;
        let _ = crate::notifications::sync_room_notifications(data_dir, &summary);
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        return Ok(message);
    }
    if let Some(request_id) = action_id.strip_prefix("wallet-approve-request:") {
        let pending = pending_wallet_approval_request(state, authority, request_id).await?;
        if pending.intent == "browser_account_access" {
            anyhow::bail!("Review Browser account access in Wallet before allowing it");
        }
        let Some(step_up_token) = action.step_up_token.as_deref() else {
            anyhow::bail!("fresh passkey verification is required to sign with a built-in wallet");
        };
        consume_passkey_step_up_token(
            data_dir,
            step_up_token,
            launch,
            180,
            "wallet.approve",
            &serde_json::json!({
                "request_id": request_id,
                "reason": "Approved in Inbox",
            }),
        )?;
        let outcome = approve_pending_managed_wallet_request(
            state,
            data_dir,
            context,
            authority,
            pending,
            "Approved in Inbox",
            INBOX_CAPSULE_ID,
        )
        .await?;
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        return Ok(outcome.message);
    }
    if let Some(request_id) = action_id.strip_prefix("wallet-reject-request:") {
        let rejected = runtime_wallet_data(
            state,
            authority,
            elastos_wallet_contract::WalletProviderOperationV2::RejectApproval {
                request_id: request_id.to_string(),
                reason: "Rejected in Inbox".to_string(),
            },
        )
        .await?;
        let dismissed = wallet_approval_is_dismissal(&rejected["approval_request"]);
        append_wallet_approval_audit(
            data_dir,
            WalletApprovalAuditInput {
                capsule_id: INBOX_CAPSULE_ID,
                event_type: if dismissed {
                    "wallet.approval.dismissed"
                } else {
                    "wallet.approval.rejected"
                },
                principal_id: &context.principal_id,
                session_id: &context.session_id,
                request_id,
                result: if dismissed { "dismissed" } else { "rejected" },
                reason: if dismissed {
                    elastos_wallet_contract::WALLETCONNECT_DISMISSAL_REASON
                } else {
                    "Wallet approval rejected through Runtime authority"
                },
            },
        )?;
        return Ok(if dismissed {
            "Request dismissed. This does not cancel the transaction in your wallet. Check your wallet before making a new request."
        } else {
            "Request rejected."
        }
        .to_string());
    }
    if let Some(request_id) = action_id
        .strip_prefix(crate::custody_surface::INBOX_ACTION_APPROVE_REQUEST)
        .and_then(|rest| rest.strip_prefix(':'))
    {
        return approve_custody_request(
            state,
            launch,
            request_id,
            action.step_up_token.as_deref(),
            action.step_up_request.as_ref(),
        )
        .await;
    }
    if let Some(request_id) = action_id
        .strip_prefix(crate::custody_surface::INBOX_ACTION_DECLINE_REQUEST)
        .and_then(|rest| rest.strip_prefix(':'))
    {
        return decline_custody_request(state, context, request_id).await;
    }
    // META-PUBLIC A4: consent and "Stop sharing metadata".
    if action_id == crate::custody_surface::INBOX_ACTION_PUBLIC_METADATA_ENABLE {
        return super::gateway_public_ipfs::public_metadata_enable(
            state,
            launch,
            action.step_up_token.as_deref(),
            action.step_up_request.as_ref(),
        )
        .await;
    }
    if action_id == crate::custody_surface::INBOX_ACTION_PUBLIC_METADATA_STOP {
        return super::gateway_public_ipfs::public_metadata_stop(state, launch).await;
    }
    if let Some(request_id) = action_id.strip_prefix("capability-approve-request:") {
        return approve_runtime_capability_request(data_dir, request_id).await;
    }
    if let Some(request_id) = action_id.strip_prefix("capability-deny-request:") {
        return deny_runtime_capability_request(data_dir, request_id).await;
    }
    if let Some(request_id) = action_id.strip_prefix("service-approve-request:") {
        let discovery_service = state.collaboration_discovery_service.clone();
        let provider_registry = state.provider_registry.clone();
        let data_dir = data_dir.clone();
        let context = context.clone();
        let request_id = request_id.to_string();
        return tokio::task::spawn_blocking(move || {
            approve_home_service_access_request(
                &data_dir,
                &context,
                provider_registry.as_deref(),
                discovery_service.as_ref(),
                &request_id,
            )
        })
        .await
        .map_err(|err| anyhow::anyhow!(err))?;
    }
    if let Some(request_id) = action_id.strip_prefix("service-deny-request:") {
        return super::deny_model_grant_and_settle(
            state.provider_registry.clone(),
            data_dir,
            context,
            state.collaboration_discovery_service.as_ref(),
            request_id,
        )
        .await;
    }
    if let Some(request_id) = action_id.strip_prefix("inspect-approve-request:") {
        let Some(step_up_token) = action.step_up_token.as_deref() else {
            anyhow::bail!("fresh passkey verification is required to approve an Inspector action");
        };
        return approve_inspect_action_request(state, launch, context, request_id, step_up_token)
            .await;
    }
    if let Some(request_id) = action_id.strip_prefix("inspect-deny-request:") {
        return deny_inspect_action_request(state, context, request_id);
    }
    if action_id == WALLET_PRICE_HTTP_APPROVE_ACTION_ID {
        ensure_admin_context(data_dir, context)?;
        let approved_at = now_ts();
        store_wallet_price_http_policy(data_dir, &context.principal_id, approved_at)?;
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        append_wallet_price_policy_audit(
            data_dir,
            &context.principal_id,
            &context.session_id,
            "approved",
            "Approved Wallet market-price HTTP source through Inbox",
        )?;
        return Ok("Approved Wallet market-price source.".to_string());
    }
    if action_id == CREATOR_CHANNELS_HTTP_APPROVE_ACTION_ID {
        ensure_admin_context(data_dir, context)?;
        let approved_at = now_ts();
        store_creator_channels_http_policy(data_dir, &context.principal_id, approved_at)?;
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        append_creator_channels_policy_audit(
            data_dir,
            &context.principal_id,
            &context.session_id,
            "approved",
            "Approved Creator channel directory HTTP source through Inbox",
        )?;
        return Ok("Approved Creator channel directory.".to_string());
    }
    if action_id == MARKETPLACE_DIRECTORY_HTTP_APPROVE_ACTION_ID {
        ensure_admin_context(data_dir, context)?;
        let approved_at = now_ts();
        MARKET_DIRECTORY.store_policy(data_dir, &context.principal_id, approved_at)?;
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        MARKET_DIRECTORY.append_policy_audit(
            data_dir,
            &context.principal_id,
            &context.session_id,
            "approved",
            "Approved Marketplace directory HTTP source through Inbox",
        )?;
        return Ok("Approved Marketplace directory.".to_string());
    }
    if MARKET_DIRECTORY.is_deny_action(action_id) {
        let _ = crate::notifications::dismiss_external_http_request(
            data_dir,
            MARKETPLACE_DIRECTORY_HTTP_REQUEST_ID,
        );
        MARKET_DIRECTORY.append_policy_audit(
            data_dir,
            &context.principal_id,
            &context.session_id,
            "rejected",
            "Rejected Marketplace directory HTTP source through Inbox",
        )?;
        return Ok("Rejected Marketplace directory.".to_string());
    }
    if CREATOR_CHANNEL_DIRECTORY.is_deny_action(action_id) {
        let _ = crate::notifications::dismiss_external_http_request(
            data_dir,
            CREATOR_CHANNELS_HTTP_REQUEST_ID,
        );
        append_creator_channels_policy_audit(
            data_dir,
            &context.principal_id,
            &context.session_id,
            "rejected",
            "Rejected Creator channel directory HTTP source through Inbox",
        )?;
        return Ok("Rejected Creator channel directory.".to_string());
    }
    if action_id.strip_prefix(WALLET_PRICE_HTTP_DENY_ACTION_PREFIX) == Some("coingecko") {
        let _ = crate::notifications::dismiss_external_http_request(
            data_dir,
            WALLET_PRICE_HTTP_REQUEST_ID,
        );
        append_wallet_price_policy_audit(
            data_dir,
            &context.principal_id,
            &context.session_id,
            "rejected",
            "Rejected Wallet market-price HTTP source through Inbox",
        )?;
        return Ok("Rejected Wallet market-price source.".to_string());
    }
    #[cfg(unix)]
    if let Some(request_id) =
        action_id.strip_prefix(crate::api::model_provider_egress_decision::END_PREFIX)
    {
        ensure_admin_context(data_dir, context)?;
        let proof = context
            .proof_binding_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("admin passkey required"))?;
        let _decision = crate::api::model_provider_egress_decision::transition_gate(data_dir)
            .lock_owned()
            .await;
        ensure_admin_context(data_dir, context)?;
        let offer_id = crate::api::model_provider_egress_decision::endable_decision_offer_id(
            data_dir, request_id, proof,
        )?;
        crate::api::model_provider_egress_decision::end_decision(data_dir, request_id, proof)?;
        // After durable End succeeds, stop admitted sends and drain their admission.
        let _end = crate::api::hosted_egress_admission::begin_hosted_end(data_dir, &offer_id).await;
        let _ = crate::notifications::dismiss_external_http_request(data_dir, request_id);
        return Ok(
            "Ended this hosted access. A later request needs a new Inbox decision.".to_string(),
        );
    }
    #[cfg(unix)]
    if let Some(request_id) =
        action_id.strip_prefix(crate::api::model_provider_egress_decision::APPROVE_PREFIX)
    {
        ensure_admin_context(data_dir, context)?;
        let proof = context
            .proof_binding_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("admin passkey required"))?;
        let _decision = crate::api::model_provider_egress_decision::transition_gate(data_dir)
            .lock_owned()
            .await;
        let proof = _approving_passkey.as_deref().unwrap_or(proof);
        crate::api::model_provider_egress_decision::approve(data_dir, request_id, proof)?;
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        return Ok(
            "Approved this hosted access. End it in Inbox when it is no longer needed.".to_string(),
        );
    }
    #[cfg(unix)]
    if let Some(request_id) =
        action_id.strip_prefix(crate::api::model_provider_egress_decision::DENY_PREFIX)
    {
        ensure_admin_context(data_dir, context)?;
        let proof = context
            .proof_binding_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("admin passkey required"))?;
        let _decision = crate::api::model_provider_egress_decision::transition_gate(data_dir)
            .lock_owned()
            .await;
        crate::api::model_provider_egress_decision::deny(data_dir, request_id, proof)?;
        let _ = crate::notifications::dismiss_external_http_request(data_dir, request_id);
        return Ok("Denied this hosted access.".to_string());
    }
    if let Some(request_id) =
        action_id.strip_prefix(crate::jev_approval_lens::HOSTED_HTTP_APPROVE_PREFIX)
    {
        ensure_admin_context(data_dir, context)?;
        crate::jev_approval_lens::record_human_decision(data_dir, request_id, "approve")?;
        let _ = crate::notifications::mark_acted_for_action(data_dir, None, action_id);
        return Ok(
            "Recorded your approval. Runtime still asks in Inbox before anything is sent."
                .to_string(),
        );
    }
    if let Some(request_id) =
        action_id.strip_prefix(crate::jev_approval_lens::HOSTED_HTTP_DENY_PREFIX)
    {
        ensure_admin_context(data_dir, context)?;
        crate::jev_approval_lens::record_human_decision(data_dir, request_id, "deny")?;
        let _ = crate::notifications::dismiss_external_http_request(data_dir, request_id);
        return Ok("Denied this hosted connection.".to_string());
    }
    anyhow::bail!("unknown inbox action");
}

async fn decide_contact_request(
    state: &GatewayState,
    context: &HomeLaunchTokenContext,
    request_hash: &str,
    decision: crate::collaboration_discovery::CollaborationContactDecision,
) -> anyhow::Result<String> {
    let request_hash = request_hash.trim();
    if request_hash.is_empty() {
        anyhow::bail!("contact request is missing");
    }
    let service = state
        .collaboration_discovery_service
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("contact decisions are not available on this Home"))?;
    let authority = super::gateway_home_system::load_configured_contact_authority_for_context(
        &state.data_dir,
        context,
        Some(service),
    )?
    .ok_or_else(|| anyhow::anyhow!("save your Profile before deciding contact requests"))?;
    super::gateway_home_system::register_configured_contact_sync_for_context(
        service,
        context,
        &authority,
        now_ts(),
    )?;
    service
        .submit_contact_decision(
            authority.store.as_ref(),
            &authority.profile,
            request_hash,
            decision,
            now_ts(),
        )
        .await?;
    service.wake_registered_sync(authority.store.as_ref(), &authority.profile, now_ts())?;
    Ok(match decision {
        crate::collaboration_discovery::CollaborationContactDecision::Accepted => {
            "Contact added.".to_string()
        }
        crate::collaboration_discovery::CollaborationContactDecision::Declined => {
            "Request declined.".to_string()
        }
    })
}

pub(super) async fn approve_runtime_capability_request(
    data_dir: &std::path::Path,
    request_id: &str,
) -> anyhow::Result<String> {
    let coords = load_live_runtime_coords(data_dir)
        .await
        .ok_or_else(|| anyhow::anyhow!("local runtime is not running"))?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    let shell_token = home_attach_shell(&client, &coords.api_url, &coords.attach_secret).await?;
    client
        .post(format!("{}/api/capability/grant", coords.api_url))
        .header(AUTHORIZATION, format!("Bearer {shell_token}"))
        .json(&serde_json::json!({
            "request_id": request_id,
            "duration": "session",
            "rationale": "Approved in Inbox",
        }))
        .send()
        .await?
        .error_for_status()?;
    Ok("Approved capsule request.".to_string())
}

pub(super) async fn deny_runtime_capability_request(
    data_dir: &std::path::Path,
    request_id: &str,
) -> anyhow::Result<String> {
    let coords = load_live_runtime_coords(data_dir)
        .await
        .ok_or_else(|| anyhow::anyhow!("local runtime is not running"))?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    let shell_token = home_attach_shell(&client, &coords.api_url, &coords.attach_secret).await?;
    client
        .post(format!("{}/api/capability/deny", coords.api_url))
        .header(AUTHORIZATION, format!("Bearer {shell_token}"))
        .json(&serde_json::json!({
            "request_id": request_id,
            "reason": "Denied in Inbox",
        }))
        .send()
        .await?
        .error_for_status()?;
    Ok("Denied capsule request.".to_string())
}

#[cfg(test)]
mod wallet_approval_title_tests {
    use super::*;

    #[test]
    fn distinguishes_spending_limit_purchase_publish_and_playback_titles() {
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_purchase_approval"),
            ),
            "Spending limit"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_purchase_buy"),
            ),
            "Purchase payment"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_creator_mint"),
            ),
            "Publish release"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_channel_create"),
            ),
            "Create channel"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_earnings_withdraw"),
            ),
            "Withdraw earnings"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_resale_approval"),
            ),
            "Resale approval"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_resale_list"),
            ),
            "List for resale"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                Some("protected_content_resale_cancel"),
            ),
            "Cancel resale listing"
        );
        assert_eq!(
            wallet_approval_display_title(
                elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_INTENT,
                elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_RESOURCE,
                None,
            ),
            "Playback access"
        );
        assert_eq!(
            wallet_approval_display_title(
                "transaction_intent",
                "elastos://wallet/transaction",
                None,
            ),
            "Send transaction"
        );
        assert_eq!(
            wallet_approval_title("transaction_intent"),
            "Send transaction"
        );
    }

    #[test]
    fn playback_history_uses_verified_item_title_when_available() {
        let base = SystemWalletApprovalSummary {
            wallet_outcome: None,
            effect_outcome: None,
            approval_decision: None,
            decision_status: None,
            history_outcome: None,
            product_operation: None,
            playback_item_title: Some("RC5 UX Audit Feature".to_string()),
            requesting_app_name: Some("Runtime".to_string()),
            requesting_origin: None,
            request_id: "req-titled".to_string(),
            status: "approved".to_string(),
            intent: elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_INTENT.to_string(),
            capsule_id: crate::protected_content_runtime::RUNTIME_PROVIDER_ID.to_string(),
            resource: elastos_wallet_contract::PROTECTED_CONTENT_RIGHTS_SIGNATURE_RESOURCE
                .to_string(),
            reason: "Open protected content".to_string(),
            account_id: "wallet:test".to_string(),
            chain_namespace: "eip155:8453".to_string(),
            address: "0xabc".to_string(),
            proof_type: "managed_evm".to_string(),
            connector_id: None,
            review: None,
            created_at: 1,
            expires_at: 2,
            completed_at: Some(3),
            approved_at: Some(3),
            transaction_hash: None,
            client_intent_id: None,
            send_to: None,
            send_value_hex: None,
            send_network: None,
            resume_send_available: None,
        };
        let mut fallback = base.clone();
        fallback.request_id = "req-fallback".to_string();
        fallback.playback_item_title = None;
        assert_eq!(
            wallet_approval_history_reason(&base),
            "Open \"RC5 UX Audit Feature\""
        );
        assert_eq!(
            wallet_approval_history_reason(&fallback),
            "Open protected content"
        );
    }
}
