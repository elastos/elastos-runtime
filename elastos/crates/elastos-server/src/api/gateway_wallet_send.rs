//! Wallet-owned native send flow and chain-provider broadcast helpers.

use super::*;

pub(in crate::api::gateway) async fn wallet_app_send_transaction(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<WalletSendTransactionRequest>,
) -> Response {
    let launch =
        match require_home_launch_token_binding(&state.data_dir, &headers, &[WALLET_CAPSULE_ID]) {
            Ok(launch) => launch,
            Err(err) => return system_error_response(err),
        };
    let authority = match runtime_wallet_authority(&launch) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    if let Err((status, raw)) = validate_wallet_send_request_inputs(&input) {
        let reason_code = classify_wallet_send_error_code(status, &raw);
        tracing::warn!(
            status = %status,
            reason_code = reason_code,
            "wallet send input rejected"
        );
        return (status, public_wallet_send_error_message(status, &raw)).into_response();
    }
    let client_intent_id = match validate_client_intent_id(input.client_intent_id.as_deref()) {
        Ok(id) => id,
        Err((status, message)) => return (status, message).into_response(),
    };
    let context = launch.context.clone();
    let mut step_up_request = serde_json::json!({
        "account_id": input.account_id,
        "chain_namespace": input.chain_namespace,
        "to": input.to,
        "amount": input.amount,
    });
    if let Some(intent_id) = client_intent_id {
        step_up_request["client_intent_id"] = serde_json::Value::String(intent_id.to_string());
    }
    let step_up = match consume_or_recover_passkey_step_up_effect(
        &state.data_dir,
        &input.step_up_token,
        &launch,
        180,
        "wallet.send",
        &step_up_request,
    ) {
        Ok(step_up) => step_up,
        Err(err) => {
            tracing::warn!(
                reason_code = "step_up_failed",
                "wallet send passkey step-up failed"
            );
            return system_error_response(err);
        }
    };
    let effect_id = match client_intent_id {
        Some(intent_id) => {
            match native_send_intent_effect_id(
                authority.verified_context().principal_id(),
                intent_id,
            ) {
                Ok(effect_id) => effect_id,
                Err(err) => return system_error_response(err),
            }
        }
        None => match runtime_transaction_effect_id(
            NATIVE_TRANSACTION_SOURCE,
            &authority,
            &serde_json::json!({
                "step_up_id": step_up.step_up_id,
                "request_sha256": step_up.request_sha256,
            }),
        ) {
            Ok(effect_id) => effect_id,
            Err(err) => return system_error_response(err),
        },
    };
    match wallet_send_transaction(&state, &context, &authority, &input, &effect_id, &step_up).await
    {
        Ok(payload) => Json(payload).into_response(),
        Err((status, message)) => {
            let reason_code = classify_wallet_send_error_code(status, &message);
            tracing::warn!(
                status = %status,
                reason_code = reason_code,
                "wallet send rejected"
            );
            (status, public_wallet_send_error_message(status, &message)).into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api::gateway) struct WalletSendReconcileRequest {
    client_intent_id: String,
}

pub(in crate::api::gateway) fn wallet_send_and_token_routes() -> Router<GatewayState> {
    Router::new()
        .route(
            "/api/apps/wallet/wallet/send",
            post(wallet_app_send_transaction),
        )
        .route(
            "/api/apps/wallet/wallet/send/reconcile",
            post(wallet_app_reconcile_send),
        )
        .route(
            "/api/apps/wallet/wallet/send/resume",
            post(wallet_app_resume_send),
        )
        .route(
            "/api/apps/wallet/wallet/token-balance",
            post(wallet_app_token_balance),
        )
}

pub(in crate::api::gateway) async fn wallet_app_reconcile_send(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<WalletSendReconcileRequest>,
) -> Response {
    let launch =
        match require_home_launch_token_binding(&state.data_dir, &headers, &[WALLET_CAPSULE_ID]) {
            Ok(launch) => launch,
            Err(err) => return system_error_response(err),
        };
    let authority = match runtime_wallet_authority(&launch) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    let Some(client_intent_id) = (match validate_client_intent_id(Some(&input.client_intent_id)) {
        Ok(id) => id,
        Err((status, message)) => return (status, message).into_response(),
    }) else {
        return (StatusCode::BAD_REQUEST, "Invalid send intent identifier.").into_response();
    };
    let effect_id = match native_send_intent_effect_id(
        authority.verified_context().principal_id(),
        client_intent_id,
    ) {
        Ok(effect_id) => effect_id,
        Err(err) => return system_error_response(err),
    };
    match observe_native_send_transaction_effect(
        &state,
        &authority,
        RuntimeTransactionLookup::NativeSendIntentEffectId(&effect_id),
    )
    .await
    {
        Ok(completion) => Json(wallet_send_completion_payload(&completion)).into_response(),
        Err((status, message)) => {
            let reason_code = classify_wallet_send_error_code(status, &message);
            tracing::warn!(
                status = %status,
                reason_code = reason_code,
                "wallet send reconcile rejected"
            );
            (status, public_wallet_send_error_message(status, &message)).into_response()
        }
    }
}

pub(in crate::api::gateway) async fn wallet_app_resume_send(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<WalletSendReconcileRequest>,
) -> Response {
    let launch =
        match require_home_launch_token_binding(&state.data_dir, &headers, &[WALLET_CAPSULE_ID]) {
            Ok(launch) => launch,
            Err(err) => return system_error_response(err),
        };
    let authority = match runtime_wallet_authority(&launch) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    let Some(client_intent_id) = (match validate_client_intent_id(Some(&input.client_intent_id)) {
        Ok(id) => id,
        Err((status, message)) => return (status, message).into_response(),
    }) else {
        return (StatusCode::BAD_REQUEST, "Invalid send intent identifier.").into_response();
    };
    let effect_id = match native_send_intent_effect_id(
        authority.verified_context().principal_id(),
        client_intent_id,
    ) {
        Ok(effect_id) => effect_id,
        Err(err) => return system_error_response(err),
    };
    match resume_signed_native_send_transaction_effect(
        &state,
        &authority,
        RuntimeTransactionLookup::NativeSendIntentEffectId(&effect_id),
    )
    .await
    {
        Ok(completion) => Json(wallet_send_completion_payload(&completion)).into_response(),
        Err((status, message)) => {
            let reason_code = classify_wallet_send_error_code(status, &message);
            tracing::warn!(
                status = %status,
                reason_code = reason_code,
                "wallet send resume rejected"
            );
            (status, public_wallet_send_error_message(status, &message)).into_response()
        }
    }
}

fn wallet_send_completion_payload(completion: &RuntimeTransactionCompletion) -> serde_json::Value {
    let send_outcome = wallet_send_outcome(completion);
    let public_completion_error = completion
        .completion_error
        .as_deref()
        .map(|err| public_wallet_send_error_message(StatusCode::BAD_REQUEST, err));
    serde_json::json!({
        "schema": "elastos.wallet.send-transaction-result/v1",
        "request_id": completion.approval_request_id,
        "transaction_hash": completion.transaction_hash,
        "approval_request": completion.approval_request,
        "signed_result": completion.signed_result,
        "receipt": completion.receipt,
        "send_outcome": send_outcome,
        "completion_status": if completion.completion_pending { "pending" } else { "complete" },
        "completion_error": public_completion_error,
        "resume_send_available": completion.resume_send_available,
        "send_to": completion.send_to,
        "send_value_hex": completion.send_value_hex,
        "network": completion.network,
        "chain_namespace": completion.chain_namespace,
    })
}

fn validate_client_intent_id(
    raw: Option<&str>,
) -> Result<Option<&str>, (StatusCode, &'static str)> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if (16..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(Some(value))
    } else {
        Err((StatusCode::BAD_REQUEST, "Invalid send intent identifier."))
    }
}

pub(in crate::api::gateway) fn wallet_send_outcome(
    completion: &RuntimeTransactionCompletion,
) -> &'static str {
    let receipt_status = completion
        .receipt
        .as_ref()
        .and_then(|r| r.pointer("/receipt/status").or_else(|| r.get("status")))
        .and_then(serde_json::Value::as_str);
    if receipt_status == Some("0x0") {
        return "reverted";
    }
    if !completion.completion_pending && receipt_status == Some("0x1") {
        return "confirmed";
    }
    if completion.completion_error.as_deref().is_some_and(|err| {
        let lower = err.to_ascii_lowercase();
        lower.contains("indeterminate")
            || lower.contains("reconciliation was unavailable")
            || lower.contains("could not independently determine")
    }) {
        return "unknown";
    }
    if completion.indeterminate {
        return "unknown";
    }
    if completion.awaiting_broadcast {
        return "approved";
    }
    if !completion.transaction_hash.trim().is_empty() {
        return "submitted";
    }
    "approved"
}

fn validate_wallet_send_request_inputs(
    input: &WalletSendTransactionRequest,
) -> Result<(&'static str, String), (StatusCode, String)> {
    let Some(network) = wallet_chain_namespace_network(&input.chain_namespace) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Wallet send currently supports EVM accounts on ESC and Base".to_string(),
        ));
    };
    validate_wallet_evm_address(&input.to, "to")?;
    let value = native_amount_to_hex_quantity(&input.amount, 18)?;
    Ok((network, value))
}

fn public_wallet_send_error_message(status: StatusCode, raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if status == StatusCode::NOT_FOUND && lower.contains("no durable runtime effect") {
        return "Step-up recovery found no durable Runtime effect.";
    }
    if lower.contains("outoffunds") || lower.contains("insufficient") {
        return "Not enough funds to cover this amount plus network gas.";
    }
    if lower.contains("nonce too low")
        || lower.contains("already known")
        || lower.contains("replacement transaction underpriced")
        || lower.contains("replacement underpriced")
    {
        return "A pending transaction is already in progress. Wait a moment and try again.";
    }
    if lower.contains("gas required exceeds allowance")
        || lower.contains("underpriced")
        || lower.contains("max fee per gas")
    {
        return "Network fee estimate failed. Try a smaller amount or try again.";
    }
    if lower.contains("supports evm accounts") {
        return "Wallet send currently supports EVM accounts on ESC and Base.";
    }
    if lower.contains("address must start with 0x") || lower.contains("20-byte evm address") {
        return "Enter a valid destination address.";
    }
    if lower.contains("amount is too large") {
        return "Amount is too large.";
    }
    if lower.contains("amount supports") {
        return "Amount supports at most 18 decimal places.";
    }
    if lower.contains("amount must be")
        || lower.contains("too precise")
        || lower.contains("precision is unsupported")
    {
        return "Enter a valid amount greater than zero.";
    }
    if status == StatusCode::CONFLICT && lower.contains("transaction delivery is uncertain") {
        return "Transaction delivery is uncertain. Check status before trying again.";
    }
    if status == StatusCode::CONFLICT && lower.contains("intent identifier was reused") {
        return "This send request does not match an earlier send with the same intent.";
    }
    if lower.contains("not linked") {
        return "Selected wallet address is not linked on this Home.";
    }
    if lower.contains("passkey-managed") {
        return "This address requires passkey signing on this device.";
    }
    if status == StatusCode::SERVICE_UNAVAILABLE || lower.contains("unavailable") {
        return "Wallet network service is temporarily unavailable.";
    }
    "Wallet action could not be completed."
}

fn classify_wallet_send_error_code(status: StatusCode, message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("outoffunds") || lower.contains("insufficient") {
        "insufficient_funds"
    } else if lower.contains("supports evm accounts") {
        "unsupported_network"
    } else if lower.contains("address") {
        "invalid_recipient"
    } else if lower.contains("amount") {
        "invalid_amount"
    } else if lower.contains("not linked") || lower.contains("passkey-managed") {
        "account_unavailable"
    } else if status == StatusCode::SERVICE_UNAVAILABLE || lower.contains("unavailable") {
        "rpc_unavailable"
    } else {
        "send_rejected"
    }
}

pub(in crate::api::gateway) async fn wallet_send_transaction(
    state: &GatewayState,
    context: &HomeLaunchTokenContext,
    authority: &RuntimeWalletAuthority,
    input: &WalletSendTransactionRequest,
    effect_id: &str,
    step_up: &PasskeyStepUpEffectIdentity,
) -> Result<serde_json::Value, (StatusCode, String)> {
    let (network, value) = validate_wallet_send_request_inputs(input)?;
    let existing_intent = if input.client_intent_id.is_some() {
        find_matching_native_send_intent(
            state,
            authority.verified_context().principal_id(),
            effect_id,
            &input.account_id,
            &input.chain_namespace,
            network,
            &input.to,
            &value,
        )?
    } else {
        None
    };
    let approval_effect_id = if let Some(existing_id) = existing_intent {
        // Reconcile the existing send effect on retry/lost-response/restart
        // without creating a second approval or broadcasting again.
        existing_id
    } else if step_up.recovered {
        resume_runtime_native_transaction_approval(
            state,
            authority,
            effect_id,
            &step_up.step_up_id,
            &step_up.request_sha256,
        )
        .await?
        .effect_id
    } else {
        let accounts = system_wallet_accounts_summary(state, authority).await;
        let Some(account) = accounts.accounts.iter().find(|account| {
            account.account_id == input.account_id
                && account.chain_namespace.starts_with("eip155:")
                && input.chain_namespace.starts_with("eip155:")
        }) else {
            return Err((
                StatusCode::BAD_REQUEST,
                "Wallet send account is not linked to this Runtime principal".to_string(),
            ));
        };
        if !account.signing_available || !is_managed_wallet_proof_type(&account.proof_type) {
            return Err((
                StatusCode::BAD_REQUEST,
                "Wallet send currently requires a passkey-managed EVM account".to_string(),
            ));
        }
        validate_wallet_evm_address(&account.address, "from")?;

        ensure_runtime_transaction_approval(
            state,
            authority,
            RuntimeTransactionRequest {
                source: NATIVE_TRANSACTION_SOURCE,
                effect_id: effect_id.to_string(),
                request_sha256: step_up.request_sha256.clone(),
                account_id: account.account_id.clone(),
                address: account.address.clone(),
                chain_namespace: input.chain_namespace.clone(),
                network: network.to_string(),
                to: input.to.clone(),
                value,
                data: "0x".to_string(),
                approval_reason: format!(
                    "Wallet sends {} native units on {}",
                    input.amount, network
                ),
                metadata: match input
                    .client_intent_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(intent_id) => serde_json::json!({ "client_intent_id": intent_id }),
                    None => serde_json::json!({}),
                },
            },
        )
        .await?
        .effect_id
    };
    let lookup = if input.client_intent_id.is_some() {
        RuntimeTransactionLookup::NativeSendIntentEffectId(&approval_effect_id)
    } else {
        RuntimeTransactionLookup::EffectId(&approval_effect_id)
    };
    let completion = complete_runtime_transaction_effect(
        state,
        authority,
        lookup,
        None,
        Some(RuntimeManagedTransactionApproval {
            context,
            reason: "Approved in Wallet send flow",
            capsule_id: WALLET_CAPSULE_ID,
        }),
    )
    .await?;
    Ok(wallet_send_completion_payload(&completion))
}

pub(in crate::api::gateway) fn wallet_chain_namespace_network(
    chain_namespace: &str,
) -> Option<&'static str> {
    match chain_namespace {
        "eip155:20" => Some("esc-mainnet"),
        "eip155:8453" => Some("base-mainnet"),
        _ => None,
    }
}

pub(in crate::api::gateway) fn validate_wallet_evm_address(
    address: &str,
    label: &str,
) -> Result<(), (StatusCode, String)> {
    let raw = address.strip_prefix("0x").ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("{label} address must start with 0x"),
        )
    })?;
    if raw.len() != 40 || !raw.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{label} address must be a 20-byte EVM address"),
        ));
    }
    Ok(())
}

pub(in crate::api::gateway) fn native_amount_to_hex_quantity(
    amount: &str,
    decimals: u32,
) -> Result<String, (StatusCode, String)> {
    let value = amount.trim();
    if value.is_empty() || value.starts_with('-') || value.starts_with('+') {
        return Err((
            StatusCode::BAD_REQUEST,
            "amount must be a positive decimal value".to_string(),
        ));
    }
    let parts = value.split('.').collect::<Vec<_>>();
    if parts.len() > 2 {
        return Err((
            StatusCode::BAD_REQUEST,
            "amount must be a decimal value".to_string(),
        ));
    }
    let whole = parts[0];
    let fraction = parts.get(1).copied().unwrap_or("");
    if (whole.is_empty() && fraction.is_empty())
        || !whole.chars().all(|ch| ch.is_ascii_digit())
        || !fraction.chars().all(|ch| ch.is_ascii_digit())
        || fraction.len() > decimals as usize
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("amount supports at most {decimals} decimal places"),
        ));
    }
    let scale = 10_u128.checked_pow(decimals).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "amount precision is unsupported".to_string(),
        )
    })?;
    let whole_value = if whole.is_empty() {
        0
    } else {
        whole
            .parse::<u128>()
            .map_err(|_| (StatusCode::BAD_REQUEST, "amount is too large".to_string()))?
    };
    let fraction_padded = format!("{fraction:0<width$}", width = decimals as usize);
    let fraction_value = if fraction_padded.is_empty() {
        0
    } else {
        fraction_padded
            .parse::<u128>()
            .map_err(|_| (StatusCode::BAD_REQUEST, "amount is too precise".to_string()))?
    };
    let raw = whole_value
        .checked_mul(scale)
        .and_then(|value| value.checked_add(fraction_value))
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "amount is too large".to_string()))?;
    if raw == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "amount must be greater than zero".to_string(),
        ));
    }
    Ok(format!("0x{raw:x}"))
}

pub(in crate::api::gateway) enum WalletChainProviderFailure {
    Unavailable(String),
    Admission { code: String, message: String },
}

pub(in crate::api::gateway) async fn wallet_chain_provider_call(
    state: &GatewayState,
    request: serde_json::Value,
) -> Result<serde_json::Value, WalletChainProviderFailure> {
    let registry = state.provider_registry.as_ref().ok_or_else(|| {
        WalletChainProviderFailure::Unavailable("chain provider unavailable".into())
    })?;
    let response = registry.send_raw("chain", &request).await.map_err(|err| {
        WalletChainProviderFailure::Unavailable(format!("chain provider unavailable: {err}"))
    })?;
    if let Some((code, message)) = gateway_browser::provider_response_admission_error(&response) {
        return Err(WalletChainProviderFailure::Admission { code, message });
    }
    gateway_browser::provider_response_data(&response).ok_or_else(|| {
        WalletChainProviderFailure::Unavailable("chain provider returned malformed response".into())
    })
}

pub(in crate::api::gateway) fn wallet_chain_provider_failure_http(
    failure: WalletChainProviderFailure,
) -> (StatusCode, String) {
    match failure {
        WalletChainProviderFailure::Unavailable(message) => {
            (StatusCode::SERVICE_UNAVAILABLE, message)
        }
        WalletChainProviderFailure::Admission { code, message } => {
            (StatusCode::BAD_REQUEST, format!("{code}: {message}"))
        }
    }
}

/// Carry the absolute expiry across the serialized bridge. Starting a fresh
/// relative timeout after queueing would let expired cards occupy the pipe.
pub(in crate::api::gateway) async fn market_chain_provider_data(
    state: &GatewayState,
    mut request: serde_json::Value,
) -> Result<serde_json::Value, (StatusCode, String)> {
    if let Some(deadline) = elastos_runtime::provider::dispatch::DispatchFence::current()
        .and_then(|fence| fence.deadline())
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        request["market_deadline_unix_ms"] = serde_json::json!((now + remaining).as_millis());
    }
    wallet_chain_provider_data(state, request).await
}

pub(in crate::api::gateway) async fn wallet_chain_provider_data(
    state: &GatewayState,
    request: serde_json::Value,
) -> Result<serde_json::Value, (StatusCode, String)> {
    wallet_chain_provider_call(state, request)
        .await
        .map_err(wallet_chain_provider_failure_http)
}

pub(crate) fn is_managed_wallet_proof_type(proof_type: &str) -> bool {
    matches!(proof_type, "managed_evm" | "managed_btc_p2wpkh")
}
