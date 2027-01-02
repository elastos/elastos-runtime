//! Owner-initiated revocation of Marketplace resale operator permission
//! (`setApprovalForAll(authorityGateway, false)`).

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};

use super::super::super::gateway_marketplace_directory::is_evm_address_lowercase;
use super::super::super::gateway_provider_proxy::{
    complete_runtime_custody_purchase_stage, resolve_runtime_custody_creator_mint_source,
    resolve_runtime_custody_wallet_default_account, RuntimeCustodyPurchaseStageOutcome,
};
use super::super::super::gateway_wallet_send::wallet_chain_provider_call;
use super::super::super::*;
use super::super::resolve_canonical_market_item_title;
use super::store::*;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api::gateway) struct MarketplaceResaleRevokeRequest {
    pub(super) ledger: String,
    pub(super) token_id: String,
    /// Accepted for wire compatibility; ignored in favor of canonical Runtime records.
    #[serde(default)]
    #[allow(dead_code)]
    pub(super) title: Option<String>,
}

pub(in crate::api::gateway) async fn marketplace_resale_revoke(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::super::super::gateway_custody::custody_refusal_response(
            "protected_content_off",
            None,
        );
    }
    let body: MarketplaceResaleRevokeRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return resale_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_resale_request",
                &err.to_string(),
            );
        }
    };
    let launch = match require_home_launch_token_binding(
        &state.data_dir,
        &headers,
        &[
            MARKETPLACE_CAPSULE_ID,
            LIBRARY_CAPSULE_ID,
            CREATOR_CAPSULE_ID,
        ],
    ) {
        Ok(launch) => launch,
        Err(err) => return system_error_response(err),
    };
    let authority = match runtime_wallet_authority(&launch) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    let ledger = body.ledger.trim().to_ascii_lowercase();
    let Some(token_id) = normalize_hex_quantity(&body.token_id) else {
        return resale_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_token_id",
            "Invalid token ID.",
        );
    };
    if !is_evm_address_lowercase(&ledger) {
        return resale_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_ledger",
            "Invalid channel address.",
        );
    }
    let principal_id = launch.context.principal_id.clone();
    let lock = resale_lock(&state.data_dir, &principal_id, &ledger, &token_id).await;
    let _guard = lock.lock().await;

    let source = match resolve_runtime_custody_creator_mint_source(&state).await {
        Ok(source) => source,
        Err(err) => {
            return resale_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "resale_source_unavailable",
                &err.to_string(),
            );
        }
    };
    let account = match resolve_runtime_custody_wallet_default_account(
        &state,
        &authority,
        &source.chain_namespace,
        "Set a default transaction wallet in Wallet before revoking transfer permission.",
    )
    .await
    {
        Ok(account) => account,
        Err(err) => {
            let reason = err
                .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyWalletDefaultUnusable>()
                .map(|u| u.reason().wire_value())
                .unwrap_or("wallet_missing");
            return resale_error_response(
                StatusCode::BAD_REQUEST,
                reason,
                "Set a default transaction wallet in Wallet before revoking transfer permission.",
            );
        }
    };

    let mut active = match load_resale_attempt(
        &state.data_dir,
        &principal_id,
        &source.chain_namespace,
        &ledger,
        &token_id,
    ) {
        Ok(opt) => opt,
        Err(err) => {
            return resale_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "resale_store_error",
                &err.to_string(),
            );
        }
    };
    if let Some(mut existing) = active.clone() {
        let same_revoke = existing.kind == "revoke"
            && existing.account_id == account.account_id
            && existing.address.eq_ignore_ascii_case(&account.address)
            && existing.network == source.network
            && existing.chain_namespace == source.chain_namespace
            && existing.ledger.eq_ignore_ascii_case(&ledger)
            && existing.token_id == token_id;
        if !same_revoke {
            match observe_resale_attempt(&state, &authority, &mut existing).await {
                None => active = None,
                Some(pending) => {
                    return (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "status": "error",
                            "code": "attempt_in_progress",
                            "message": "Another resale action for this item is still in progress.",
                            "pending_attempt": pending,
                        })),
                    )
                        .into_response();
                }
            }
        }
    }

    let record = match active {
        Some(existing) => existing,
        None => {
            let prepared = match wallet_chain_provider_call(
                &state,
                json!({
                    "op": "resolve_protected_content_resale_revoke",
                    "network": source.network,
                    "account": account.address,
                    "ledger": ledger,
                    "token_id": token_id,
                }),
            )
            .await
            {
                Ok(data) => data,
                Err(err) => return map_chain_resale_failure(err),
            };
            let (Some(operative), Some(gateway), Some(to), Some(value), Some(data)) = (
                prepared
                    .get("operative")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase),
                prepared
                    .get("authority_gateway")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase),
                prepared
                    .pointer("/tx/to")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase),
                prepared
                    .pointer("/tx/value")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                prepared
                    .pointer("/tx/data")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            ) else {
                return resale_error_response(
                    StatusCode::BAD_GATEWAY,
                    "resale_prepare_invalid",
                    "Malformed revoke transaction.",
                );
            };
            if !is_evm_address_lowercase(&operative)
                || !is_evm_address_lowercase(&gateway)
                || to != operative
            {
                return resale_error_response(
                    StatusCode::BAD_GATEWAY,
                    "resale_prepare_invalid",
                    "Could not verify the resale operator and contract.",
                );
            }
            let verified_title = resolve_canonical_market_item_title(
                &state,
                &principal_id,
                &operative,
                Some(&ledger),
                Some(&token_id),
            );
            let title_label = verified_title.as_deref().unwrap_or("protected item");
            // Both full addresses fit within Wallet's 160-byte UTF-8 reason limit (128 bytes).
            let reason =
                format!("Revoke {gateway} transfer permission on {operative}. Gas applies");
            let attempt_id = random_attempt_id();
            let meta = json!({
                "product_operation": PRODUCT_OP_RESALE_REVOKE,
                "item_title": title_label,
                "operative": operative,
                "ledger": ledger,
                "token_id": token_id,
            });
            let action_stage = match build_resale_stage(
                "elastos.protected-content.resale-revoke/v1",
                &attempt_id,
                &principal_id,
                &account.account_id,
                &account.address,
                &source.chain_namespace,
                &source.network,
                "revoke_approval",
                PRODUCT_OP_RESALE_REVOKE,
                &to,
                &value,
                &data,
                reason,
                meta,
            ) {
                Ok(stage) => stage,
                Err(err) => {
                    return resale_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "resale_prepare_failed",
                        &err.to_string(),
                    );
                }
            };
            let ts = now_ts();
            let new_record = MarketResaleAttemptRecord {
                schema: MARKET_RESALE_ATTEMPT_SCHEMA.to_string(),
                attempt_id,
                kind: "revoke".to_string(),
                principal_id: principal_id.clone(),
                account_id: account.account_id.clone(),
                address: account.address.clone(),
                network: source.network.clone(),
                chain_namespace: source.chain_namespace.clone(),
                ledger: ledger.clone(),
                token_id: token_id.clone(),
                operative,
                title: verified_title,
                quantity: "0x0".to_string(),
                price: None,
                pay_token: None,
                symbol: None,
                decimals: None,
                reseller_cut: 0,
                royalty_cut: 0,
                updating_existing: false,
                operator_approval_stage: None,
                action_stage,
                created_at: ts,
                updated_at: ts,
            };
            if let Err(err) = save_resale_attempt(&state.data_dir, &new_record) {
                return resale_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "resale_store_error",
                    &err.to_string(),
                );
            }
            new_record
        }
    };

    let tx_req = stage_to_tx_request(&record, &record.action_stage);
    match complete_runtime_custody_purchase_stage(&state, &authority, &tx_req).await {
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingApproval) => Json(json!({
            "status": "awaiting_approval",
            "stage": "revoke_approval",
            "step": 1,
            "total_steps": 1,
            "attempt_id": record.attempt_id,
            "effect_id": record.action_stage.effect_id,
            "approval_request_id": record.action_stage.approval_request_id,
            "approval_summary": record.action_stage.approval_reason,
            "external_signer": account.external_signer,
            "connector_id": account.connector_id,
        }))
        .into_response(),
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingChainSettlement(fee_replacement)) => {
            Json(json!({
                "status": "awaiting_chain_settlement",
                "stage": "revoke_approval",
                "attempt_id": record.attempt_id,
                "effect_id": record.action_stage.effect_id,
                "approval_request_id": record.action_stage.approval_request_id,
                "fee_replacement_effect_id": fee_replacement,
            }))
            .into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult) => Json(json!({
            "status": "awaiting_external_wallet_result",
            "stage": "revoke_approval",
            "attempt_id": record.attempt_id,
            "effect_id": record.action_stage.effect_id,
            "approval_request_id": record.action_stage.approval_request_id,
        }))
        .into_response(),
        Ok(RuntimeCustodyPurchaseStageOutcome::Declined) => {
            remove_resale_attempt(
                &state.data_dir,
                &principal_id,
                &record.chain_namespace,
                &ledger,
                &token_id,
            );
            Json(json!({ "status": "declined", "stage": "revoke_approval", "effect_id": record.action_stage.effect_id })).into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::Expired) => {
            remove_resale_attempt(
                &state.data_dir,
                &principal_id,
                &record.chain_namespace,
                &ledger,
                &token_id,
            );
            Json(json!({ "status": "expired", "stage": "revoke_approval", "effect_id": record.action_stage.effect_id })).into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::CannotLand) => {
            remove_resale_attempt(
                &state.data_dir,
                &principal_id,
                &record.chain_namespace,
                &ledger,
                &token_id,
            );
            resale_error_response(
                StatusCode::CONFLICT,
                "transaction_cannot_land",
                "Revoke transaction cannot land because its wallet nonce was already used.",
            )
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::Confirmed(completion)) => {
            let reverted = check_receipt_reverted(
                &state,
                &record.network,
                &completion.transaction_hash,
                completion.receipt.as_ref(),
            )
            .await;
            remove_resale_attempt(
                &state.data_dir,
                &principal_id,
                &record.chain_namespace,
                &ledger,
                &token_id,
            );
            if reverted {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "status": "reverted",
                        "code": "transaction_reverted",
                        "stage": "revoke_approval",
                        "tx_hash": completion.transaction_hash,
                        "effect_id": record.action_stage.effect_id,
                        "message": "Revoke transaction reverted on chain. You can try again.",
                    })),
                )
                    .into_response();
            }
            let approved_for_all: Option<bool> = match read_terms_payload(
                &state,
                &record.network,
                &record.address,
                &record.ledger,
                &record.token_id,
            )
            .await
            {
                Ok(live_terms) => live_terms.get("approved_for_all").and_then(Value::as_bool),
                Err(err) => {
                    let (reason, message) = match err {
                        super::super::super::gateway_wallet_send::WalletChainProviderFailure::Unavailable(msg) => {
                            ("unavailable".to_string(), msg)
                        }
                        super::super::super::gateway_wallet_send::WalletChainProviderFailure::Admission {
                            code,
                            message,
                        } => (code, message),
                    };
                    tracing::warn!(
                        ledger = %record.ledger,
                        token_id = %record.token_id,
                        reason = %reason,
                        error = %message,
                        "marketplace resale revoke: could not re-read live transfer permission after confirm"
                    );
                    None
                }
            };
            Json(json!({
                "status": "confirmed",
                "tx_hash": completion.transaction_hash,
                "effect_id": record.action_stage.effect_id,
                "operative": record.operative,
                "ledger": record.ledger,
                "token_id": record.token_id,
                "approved_for_all": approved_for_all,
            }))
            .into_response()
        }
        Err(err) => {
            retire_unraised_resale_attempt(&state, &record, &record.action_stage);
            tracing::warn!(
                ledger = %record.ledger,
                token_id = %record.token_id,
                error = %format!("{err:#}"),
                "marketplace resale revoke stage failed"
            );
            resale_stage_error_response("resale_revoke_failed", err)
        }
    }
}
