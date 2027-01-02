//! Authoritative owner-initiated access-token resale terms, listing, update,
//! and cancellation (`setApprovalForAll`, `sellAccess`, `withdrawListing`).

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};

use super::super::gateway_marketplace_directory::is_evm_address_lowercase;
use super::super::gateway_provider_proxy::{
    complete_runtime_custody_purchase_stage, resolve_runtime_custody_creator_mint_source,
    resolve_runtime_custody_wallet_default_account, RuntimeCustodyPurchaseStageOutcome,
};
use super::super::gateway_wallet_send::wallet_chain_provider_call;
use super::super::*;
use super::{
    format_amount_with_unit, market_approval_reason, network_display_label,
    normalize_pay_token_infos, pay_token_info_json, record_principal_earnings_operative,
    resolve_canonical_market_item_title, resolve_pay_token_meta,
};

#[path = "gateway_marketplace_resale/revoke.rs"]
mod revoke;
#[path = "gateway_marketplace_resale/store.rs"]
mod store;
pub(super) use revoke::marketplace_resale_revoke;
use store::*;
#[cfg(test)]
pub(in crate::api::gateway) use store::{resale_lock, resale_stage_error_response};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MarketplaceResaleTermsRequest {
    pub(super) ledger: String,
    pub(super) token_id: String,
    /// Accepted for wire compatibility; ignored in favor of canonical Runtime records.
    #[serde(default)]
    #[allow(dead_code)]
    pub(super) title: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MarketplaceResaleListRequest {
    pub(super) ledger: String,
    pub(super) token_id: String,
    pub(super) quantity: String,
    pub(super) price: String,
    pub(super) pay_token: String,
    /// Accepted for wire compatibility; ignored in favor of canonical Runtime records.
    #[serde(default)]
    #[allow(dead_code)]
    pub(super) title: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MarketplaceResaleCancelRequest {
    pub(super) ledger: String,
    pub(super) token_id: String,
    #[serde(default)]
    pub(super) quantity: Option<String>,
    /// Accepted for wire compatibility; ignored in favor of canonical Runtime records.
    #[serde(default)]
    #[allow(dead_code)]
    pub(super) title: Option<String>,
}

pub(in crate::api::gateway) async fn marketplace_resale_terms(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let body: MarketplaceResaleTermsRequest = match serde_json::from_slice(&body) {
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
    let pay_tokens = normalize_pay_token_infos(&source.chain_namespace, &source.pay_tokens);
    let pay_tokens_json: Vec<Value> = pay_tokens.iter().map(pay_token_info_json).collect();
    let account = match resolve_runtime_custody_wallet_default_account(
        &state,
        &authority,
        &source.chain_namespace,
        "Set a default transaction wallet in Wallet to manage resale.",
    )
    .await
    {
        Ok(account) => account,
        Err(err) => {
            let wallet_reason = err
                .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyWalletDefaultUnusable>()
                .map(|u| u.reason().wire_value())
                .unwrap_or("wallet_unavailable");
            return Json(json!({
                "schema": MARKETPLACE_RESALE_TERMS_SCHEMA_V1,
                "status": "wallet_missing",
                "wallet_reason": wallet_reason,
                "ledger": ledger,
                "token_id": token_id,
                "pay_tokens": pay_tokens_json,
                "pending_attempt": null,
            }))
            .into_response();
        }
    };
    let terms = match read_terms_payload(
        &state,
        &source.network,
        &account.address,
        &ledger,
        &token_id,
    )
    .await
    {
        Ok(terms) => terms,
        Err(err) => return map_chain_resale_failure(err),
    };
    let operative = terms
        .get("operative")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let op_type = terms.get("op_type").and_then(Value::as_u64).unwrap_or(0);
    let is_owner = terms
        .get("is_owner")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reseller_cut = terms
        .get("reseller_cut")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let royalty_cut = terms
        .get("royalty_cut")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| 1000u64.saturating_sub(reseller_cut));
    let access_balance = terms
        .get("access_balance")
        .and_then(Value::as_str)
        .unwrap_or("0x0")
        .to_ascii_lowercase();
    let approved_for_all = terms
        .get("approved_for_all")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let active_listing = format_active_listing_json(
        terms.get("active_listing"),
        &pay_tokens,
        &source.chain_namespace,
    );
    if !operative.is_empty() && (access_balance != "0x0" || !active_listing.is_null() || is_owner) {
        let role_hint = if is_owner { "creator" } else { "reseller" };
        let canonical_title = resolve_canonical_market_item_title(
            &state,
            &launch.context.principal_id,
            &operative,
            Some(&ledger),
            Some(&token_id),
        );
        let _ = record_principal_earnings_operative(
            &state.data_dir,
            &launch.context.principal_id,
            &operative,
            Some(&ledger),
            Some(&token_id),
            canonical_title.as_deref(),
            role_hint,
        );
    }

    // Reconciliation can retire the attempt or save an operator approval.
    // Serialize it with listing and cancellation, after the chain read.
    let lock = resale_lock(
        &state.data_dir,
        &launch.context.principal_id,
        &ledger,
        &token_id,
    )
    .await;
    let _guard = lock.lock().await;
    let pending_attempt = if let Ok(Some(mut existing)) = load_resale_attempt(
        &state.data_dir,
        &launch.context.principal_id,
        &source.chain_namespace,
        &ledger,
        &token_id,
    ) {
        observe_resale_attempt(&state, &authority, &mut existing)
            .await
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    Json(json!({
        "schema": MARKETPLACE_RESALE_TERMS_SCHEMA_V1,
        "status": "ready",
        "network": source.network,
        "chain_namespace": source.chain_namespace,
        "account": account.address,
        "ledger": ledger,
        "token_id": token_id,
        "operative": operative,
        "authority_gateway": terms.get("authority_gateway"),
        "op_type": op_type,
        "resellable": op_type == 2,
        "is_owner": is_owner,
        "reseller_cut": reseller_cut,
        "royalty_cut": royalty_cut,
        "reseller_percent_display": deci_percent_display(reseller_cut),
        "royalty_percent_display": deci_percent_display(royalty_cut),
        "settlement_mode": "earnings_claim",
        "access_balance": access_balance,
        "approved_for_all": approved_for_all,
        "active_listing": active_listing,
        "pay_tokens": pay_tokens_json,
        "pending_attempt": pending_attempt,
    }))
    .into_response()
}

pub(in crate::api::gateway) async fn marketplace_resale_list(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let body: MarketplaceResaleListRequest = match serde_json::from_slice(&body) {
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
    let pay_token = body.pay_token.trim().to_ascii_lowercase();
    let (Some(token_id), Some(quantity), Some(price)) = (
        normalize_hex_quantity(&body.token_id),
        normalize_hex_quantity(&body.quantity),
        normalize_hex_quantity(&body.price),
    ) else {
        return resale_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_resale_request",
            "Invalid quantity, price, or token ID.",
        );
    };
    if !is_evm_address_lowercase(&ledger) || !is_evm_address_lowercase(&pay_token) {
        return resale_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_resale_request",
            "Invalid channel or payment token address.",
        );
    }
    if quantity == "0x0" || price == "0x0" {
        return resale_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_resale_request",
            "Price and quantity must be greater than zero.",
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
    let pay_tokens = normalize_pay_token_infos(&source.chain_namespace, &source.pay_tokens);
    if !pay_tokens.iter().any(|t| t.address == pay_token) {
        return resale_error_response(
            StatusCode::BAD_REQUEST,
            "unsupported_pay_token",
            "Choose a supported payment currency.",
        );
    }
    let account = match resolve_runtime_custody_wallet_default_account(
        &state,
        &authority,
        &source.chain_namespace,
        "Set a default transaction wallet in Wallet before listing for resale.",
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
                "Set a default transaction wallet in Wallet before listing for resale.",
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
        let same_list = existing.kind == "list"
            && existing.account_id == account.account_id
            && existing.address.eq_ignore_ascii_case(&account.address)
            && existing.quantity == quantity
            && existing.price.as_deref() == Some(price.as_str())
            && existing.pay_token.as_deref() == Some(pay_token.as_str());
        if !same_list {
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

    let mut record = match active {
        Some(existing) => existing,
        None => {
            let prepared = match wallet_chain_provider_call(
                &state,
                json!({
                    "op": "resolve_protected_content_resale_list",
                    "network": source.network,
                    "account": account.address,
                    "ledger": ledger,
                    "token_id": token_id,
                    "quantity": quantity,
                    "price": price,
                    "pay_token": pay_token,
                }),
            )
            .await
            {
                Ok(data) => data,
                Err(err) => return map_chain_resale_failure(err),
            };
            let Some(operative) = prepared
                .get("operative")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase)
            else {
                return resale_error_response(
                    StatusCode::BAD_GATEWAY,
                    "resale_prepare_invalid",
                    "Missing operative contract.",
                );
            };
            let Some(steps) = prepared.get("steps").and_then(Value::as_array) else {
                return resale_error_response(
                    StatusCode::BAD_GATEWAY,
                    "resale_prepare_invalid",
                    "Missing resale transaction steps.",
                );
            };
            let reseller_cut = prepared
                .get("reseller_cut")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let royalty_cut = prepared
                .get("royalty_cut")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| 1000u64.saturating_sub(reseller_cut));
            let updating_existing = prepared
                .get("updating_existing")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (symbol, decimals) =
                resolve_pay_token_meta(&pay_tokens, &source.chain_namespace, &pay_token);
            let verified_title = resolve_canonical_market_item_title(
                &state,
                &principal_id,
                &operative,
                Some(&ledger),
                Some(&token_id),
            );
            let title_label = verified_title.as_deref().unwrap_or("protected item");
            let price_display = format_amount_with_unit(&price, decimals, &symbol);
            let rates = resale_rate_summary(&price, reseller_cut, royalty_cut);
            let attempt_id = random_attempt_id();

            let mut approval_stage = None;
            let mut list_stage = None;
            for step in steps {
                let (Some(stage), Some(to), Some(value), Some(data)) = (
                    step.get("stage").and_then(Value::as_str),
                    step.get("to")
                        .and_then(Value::as_str)
                        .map(str::to_ascii_lowercase),
                    step.get("value")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    step.get("data").and_then(Value::as_str).map(str::to_string),
                ) else {
                    return resale_error_response(
                        StatusCode::BAD_GATEWAY,
                        "resale_prepare_invalid",
                        "Malformed resale step.",
                    );
                };
                if stage == "operator_approval" {
                    let gateway = prepared["authority_gateway"].as_str().unwrap_or_default();
                    if !is_evm_address_lowercase(gateway)
                        || !is_evm_address_lowercase(&operative)
                        || to != operative
                    {
                        return resale_error_response(
                            StatusCode::BAD_GATEWAY,
                            "resale_prepare_invalid",
                            "Could not verify the resale operator and contract.",
                        );
                    }
                    // setApprovalForAll is independent of this listing's quantity,
                    // price and lifetime. Both addresses fit without shortening.
                    let reason = format!(
                        "Let {gateway} transfer all your tokens on {operative} until you revoke permission. Gas applies"
                    );
                    let meta = json!({
                        "product_operation": PRODUCT_OP_RESALE_APPROVAL,
                        "item_title": title_label,
                        "operative": operative,
                        "ledger": ledger,
                        "token_id": token_id,
                    });
                    match build_resale_stage(
                        "elastos.protected-content.resale-list/v1",
                        &attempt_id,
                        &principal_id,
                        &account.account_id,
                        &account.address,
                        &source.chain_namespace,
                        &source.network,
                        stage,
                        PRODUCT_OP_RESALE_APPROVAL,
                        &to,
                        &value,
                        &data,
                        reason,
                        meta,
                    ) {
                        Ok(built) => approval_stage = Some(built),
                        Err(err) => {
                            return resale_error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "resale_prepare_failed",
                                &err.to_string(),
                            );
                        }
                    }
                } else if stage == "list_resale" {
                    let verb = if updating_existing {
                        "Update listing for"
                    } else {
                        "List"
                    };
                    let Some(reason) = market_approval_reason(
                        &format!("{verb} {} of", copy_noun(&quantity)),
                        verified_title.as_deref(),
                        &operative,
                        &format!(" at {price_display} each. {rates} Gas applies"),
                    ) else {
                        return resale_error_response(
                            StatusCode::BAD_REQUEST,
                            "resale_summary_too_long",
                            "Wallet cannot display the full terms. Reduce the quantity or price.",
                        );
                    };
                    let meta = json!({
                        "product_operation": PRODUCT_OP_RESALE_LIST,
                        "item_title": title_label,
                        "operative": operative,
                        "ledger": ledger,
                        "token_id": token_id,
                        "quantity": quantity,
                        "price": price,
                        "pay_token": pay_token,
                        "price_display": price_display,
                    });
                    match build_resale_stage(
                        "elastos.protected-content.resale-list/v1",
                        &attempt_id,
                        &principal_id,
                        &account.account_id,
                        &account.address,
                        &source.chain_namespace,
                        &source.network,
                        stage,
                        PRODUCT_OP_RESALE_LIST,
                        &to,
                        &value,
                        &data,
                        reason,
                        meta,
                    ) {
                        Ok(built) => list_stage = Some(built),
                        Err(err) => {
                            return resale_error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "resale_prepare_failed",
                                &err.to_string(),
                            );
                        }
                    }
                }
            }
            let Some(action_stage) = list_stage else {
                return resale_error_response(
                    StatusCode::BAD_GATEWAY,
                    "resale_prepare_invalid",
                    "Missing list_resale step.",
                );
            };
            let ts = now_ts();
            let new_record = MarketResaleAttemptRecord {
                schema: MARKET_RESALE_ATTEMPT_SCHEMA.to_string(),
                attempt_id,
                kind: "list".to_string(),
                principal_id: principal_id.clone(),
                account_id: account.account_id.clone(),
                address: account.address.clone(),
                network: source.network.clone(),
                chain_namespace: source.chain_namespace.clone(),
                ledger: ledger.clone(),
                token_id: token_id.clone(),
                operative,
                title: verified_title,
                quantity,
                price: Some(price),
                pay_token: Some(pay_token),
                symbol: Some(symbol),
                decimals: Some(decimals),
                reseller_cut,
                royalty_cut,
                updating_existing,
                operator_approval_stage: approval_stage,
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

    let had_approval = record.operator_approval_stage.is_some();
    if let Some(approval_stage) = record.operator_approval_stage.clone() {
        if approval_stage.confirmed_tx_hash.is_none() {
            let tx_req = stage_to_tx_request(&record, &approval_stage);
            match complete_runtime_custody_purchase_stage(&state, &authority, &tx_req).await {
                Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingApproval) => {
                    return Json(json!({
                        "status": "awaiting_approval",
                        "stage": "operator_approval",
                        "step": 1,
                        "total_steps": 2,
                        "attempt_id": record.attempt_id,
                        "effect_id": approval_stage.effect_id,
                        "approval_request_id": approval_stage.approval_request_id,
                        "approval_summary": approval_stage.approval_reason,
                        "external_signer": account.external_signer,
                        "connector_id": account.connector_id,
                    }))
                    .into_response();
                }
                Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingChainSettlement(
                    fee_replacement,
                )) => {
                    return Json(json!({
                        "status": "awaiting_chain_settlement",
                        "stage": "operator_approval",
                        "step": 1,
                        "total_steps": 2,
                        "attempt_id": record.attempt_id,
                        "effect_id": approval_stage.effect_id,
                        "approval_request_id": approval_stage.approval_request_id,
                        "fee_replacement_effect_id": fee_replacement,
                    }))
                    .into_response();
                }
                Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult) => {
                    return Json(json!({
                        "status": "awaiting_external_wallet_result",
                        "stage": "operator_approval",
                        "step": 1,
                        "total_steps": 2,
                        "attempt_id": record.attempt_id,
                        "effect_id": approval_stage.effect_id,
                        "approval_request_id": approval_stage.approval_request_id,
                    }))
                    .into_response();
                }
                Ok(RuntimeCustodyPurchaseStageOutcome::Declined) => {
                    remove_resale_attempt(
                        &state.data_dir,
                        &principal_id,
                        &record.chain_namespace,
                        &ledger,
                        &token_id,
                    );
                    return Json(json!({ "status": "declined", "stage": "operator_approval", "effect_id": approval_stage.effect_id })).into_response();
                }
                Ok(RuntimeCustodyPurchaseStageOutcome::Expired) => {
                    remove_resale_attempt(
                        &state.data_dir,
                        &principal_id,
                        &record.chain_namespace,
                        &ledger,
                        &token_id,
                    );
                    return Json(json!({ "status": "expired", "stage": "operator_approval", "effect_id": approval_stage.effect_id })).into_response();
                }
                Ok(RuntimeCustodyPurchaseStageOutcome::CannotLand) => {
                    remove_resale_attempt(
                        &state.data_dir,
                        &principal_id,
                        &record.chain_namespace,
                        &ledger,
                        &token_id,
                    );
                    return resale_error_response(StatusCode::CONFLICT, "transaction_cannot_land", "Resale approval transaction cannot land because its wallet nonce was already used.");
                }
                Ok(RuntimeCustodyPurchaseStageOutcome::Confirmed(completion)) => {
                    if check_receipt_reverted(
                        &state,
                        &record.network,
                        &completion.transaction_hash,
                        completion.receipt.as_ref(),
                    )
                    .await
                    {
                        remove_resale_attempt(
                            &state.data_dir,
                            &principal_id,
                            &record.chain_namespace,
                            &ledger,
                            &token_id,
                        );
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({
                                "status": "reverted",
                                "code": "transaction_reverted",
                                "stage": "operator_approval",
                                "tx_hash": completion.transaction_hash,
                                "effect_id": approval_stage.effect_id,
                                "message": "Resale approval reverted on chain. You can try again.",
                            })),
                        )
                            .into_response();
                    }
                    if let Some(slot) = record.operator_approval_stage.as_mut() {
                        slot.confirmed_tx_hash = Some(completion.transaction_hash);
                    }
                    record.updated_at = now_ts();
                    let _ = save_resale_attempt(&state.data_dir, &record);
                }
                Err(err) => {
                    retire_unraised_resale_attempt(&state, &record, &approval_stage);
                    tracing::warn!(
                        ledger = %record.ledger,
                        token_id = %record.token_id,
                        error = %format!("{err:#}"),
                        "marketplace resale approval stage failed"
                    );
                    return resale_stage_error_response("resale_approval_failed", err);
                }
            }
        }
    }

    let step_num = if had_approval { 2 } else { 1 };
    let total_steps = if had_approval { 2 } else { 1 };
    let operator_approval_tx_hash = record
        .operator_approval_stage
        .as_ref()
        .and_then(|s| s.confirmed_tx_hash.clone());
    let tx_req = stage_to_tx_request(&record, &record.action_stage);
    match complete_runtime_custody_purchase_stage(&state, &authority, &tx_req).await {
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingApproval) => Json(json!({
            "status": "awaiting_approval",
            "stage": "list_resale",
            "step": step_num,
            "total_steps": total_steps,
            "operator_approval_tx_hash": operator_approval_tx_hash,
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
                "stage": "list_resale",
                "step": step_num,
                "total_steps": total_steps,
                "operator_approval_tx_hash": operator_approval_tx_hash,
                "attempt_id": record.attempt_id,
                "effect_id": record.action_stage.effect_id,
                "approval_request_id": record.action_stage.approval_request_id,
                "fee_replacement_effect_id": fee_replacement,
            }))
            .into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult) => Json(json!({
            "status": "awaiting_external_wallet_result",
            "stage": "list_resale",
            "step": step_num,
            "total_steps": total_steps,
            "operator_approval_tx_hash": operator_approval_tx_hash,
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
            Json(json!({ "status": "declined", "stage": "list_resale", "effect_id": record.action_stage.effect_id })).into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::Expired) => {
            remove_resale_attempt(
                &state.data_dir,
                &principal_id,
                &record.chain_namespace,
                &ledger,
                &token_id,
            );
            Json(json!({ "status": "expired", "stage": "list_resale", "effect_id": record.action_stage.effect_id })).into_response()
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
                "Resale listing transaction cannot land because its wallet nonce was already used.",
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
                        "stage": "list_resale",
                        "tx_hash": completion.transaction_hash,
                        "effect_id": record.action_stage.effect_id,
                        "message": "Resale listing reverted on chain. You can try again.",
                    })),
                )
                    .into_response();
            }
            let _ = record_principal_earnings_operative(
                &state.data_dir,
                &principal_id,
                &record.operative,
                Some(&record.ledger),
                Some(&record.token_id),
                record.title.as_deref(),
                "reseller",
            );
            let live_terms = read_terms_payload(
                &state,
                &record.network,
                &record.address,
                &record.ledger,
                &record.token_id,
            )
            .await
            .ok();
            let active_listing = format_active_listing_json(
                live_terms.as_ref().and_then(|t| t.get("active_listing")),
                &pay_tokens,
                &record.chain_namespace,
            );
            Json(json!({
                "status": "confirmed",
                "tx_hash": completion.transaction_hash,
                "operator_approval_tx_hash": operator_approval_tx_hash,
                "effect_id": record.action_stage.effect_id,
                "operative": record.operative,
                "ledger": record.ledger,
                "token_id": record.token_id,
                "updating_existing": record.updating_existing,
                "active_listing": active_listing,
                "reseller_cut": record.reseller_cut,
                "royalty_cut": record.royalty_cut,
            }))
            .into_response()
        }
        Err(err) => {
            retire_unraised_resale_attempt(&state, &record, &record.action_stage);
            tracing::warn!(
                ledger = %record.ledger,
                token_id = %record.token_id,
                error = %format!("{err:#}"),
                "marketplace resale list stage failed"
            );
            resale_stage_error_response("resale_list_failed", err)
        }
    }
}

pub(in crate::api::gateway) async fn marketplace_resale_cancel(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let body: MarketplaceResaleCancelRequest = match serde_json::from_slice(&body) {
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
    let requested_qty = match body.quantity.as_deref() {
        Some(raw) => match normalize_hex_quantity(raw) {
            Some(q) if q != "0x0" => Some(q),
            _ => {
                return resale_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_resale_request",
                    "Cancel quantity must be greater than zero.",
                );
            }
        },
        None => None,
    };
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
    let pay_tokens = normalize_pay_token_infos(&source.chain_namespace, &source.pay_tokens);
    let account = match resolve_runtime_custody_wallet_default_account(
        &state,
        &authority,
        &source.chain_namespace,
        "Set a default transaction wallet in Wallet before cancelling a listing.",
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
                "Set a default transaction wallet in Wallet before cancelling a listing.",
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
        let same_cancel = existing.kind == "cancel"
            && existing.account_id == account.account_id
            && existing.address.eq_ignore_ascii_case(&account.address)
            && (requested_qty.is_none()
                || requested_qty.as_deref() == Some(existing.quantity.as_str()));
        if !same_cancel {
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
            let mut req = json!({
                "op": "resolve_protected_content_resale_cancel",
                "network": source.network,
                "account": account.address,
                "ledger": ledger,
                "token_id": token_id,
            });
            if let Some(qty) = requested_qty {
                req["quantity"] = json!(qty);
            }
            let prepared = match wallet_chain_provider_call(&state, req).await {
                Ok(data) => data,
                Err(err) => return map_chain_resale_failure(err),
            };
            let (Some(operative), Some(cancel_qty), Some(to), Some(value), Some(data)) = (
                prepared
                    .get("operative")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase),
                prepared
                    .get("cancel_quantity")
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
                    "Malformed cancel transaction.",
                );
            };
            let verified_title = resolve_canonical_market_item_title(
                &state,
                &principal_id,
                &operative,
                Some(&ledger),
                Some(&token_id),
            );
            let title_label = verified_title.as_deref().unwrap_or("protected item");
            let net_label = network_display_label(&source.chain_namespace, &source.network);
            let Some(reason) = market_approval_reason(
                &format!("Cancel listing for {} of", copy_noun(&cancel_qty)),
                verified_title.as_deref(),
                &operative,
                &format!(" on {net_label}. Transfer permission stays unchanged. Gas applies"),
            ) else {
                return resale_error_response(
                    StatusCode::BAD_REQUEST,
                    "resale_summary_too_long",
                    "Wallet cannot display the full cancellation terms. No request was sent.",
                );
            };
            let attempt_id = random_attempt_id();
            let meta = json!({
                "product_operation": PRODUCT_OP_RESALE_CANCEL,
                "item_title": title_label,
                "operative": operative,
                "ledger": ledger,
                "token_id": token_id,
                "quantity": cancel_qty,
            });
            let action_stage = match build_resale_stage(
                "elastos.protected-content.resale-cancel/v1",
                &attempt_id,
                &principal_id,
                &account.account_id,
                &account.address,
                &source.chain_namespace,
                &source.network,
                "cancel_resale",
                PRODUCT_OP_RESALE_CANCEL,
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
                kind: "cancel".to_string(),
                principal_id: principal_id.clone(),
                account_id: account.account_id.clone(),
                address: account.address.clone(),
                network: source.network.clone(),
                chain_namespace: source.chain_namespace.clone(),
                ledger: ledger.clone(),
                token_id: token_id.clone(),
                operative,
                title: verified_title,
                quantity: cancel_qty,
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
            "stage": "cancel_resale",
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
                "stage": "cancel_resale",
                "attempt_id": record.attempt_id,
                "effect_id": record.action_stage.effect_id,
                "approval_request_id": record.action_stage.approval_request_id,
                "fee_replacement_effect_id": fee_replacement,
            }))
            .into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult) => Json(json!({
            "status": "awaiting_external_wallet_result",
            "stage": "cancel_resale",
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
            Json(json!({ "status": "declined", "stage": "cancel_resale", "effect_id": record.action_stage.effect_id })).into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::Expired) => {
            remove_resale_attempt(
                &state.data_dir,
                &principal_id,
                &record.chain_namespace,
                &ledger,
                &token_id,
            );
            Json(json!({ "status": "expired", "stage": "cancel_resale", "effect_id": record.action_stage.effect_id })).into_response()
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
                "Cancel transaction cannot land because its wallet nonce was already used.",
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
                        "stage": "cancel_resale",
                        "tx_hash": completion.transaction_hash,
                        "effect_id": record.action_stage.effect_id,
                        "message": "Cancel transaction reverted on chain. You can try again.",
                    })),
                )
                    .into_response();
            }
            let live_terms = read_terms_payload(
                &state,
                &record.network,
                &record.address,
                &record.ledger,
                &record.token_id,
            )
            .await
            .ok();
            let active_listing = format_active_listing_json(
                live_terms.as_ref().and_then(|t| t.get("active_listing")),
                &pay_tokens,
                &record.chain_namespace,
            );
            Json(json!({
                "status": "confirmed",
                "tx_hash": completion.transaction_hash,
                "effect_id": record.action_stage.effect_id,
                "operative": record.operative,
                "ledger": record.ledger,
                "token_id": record.token_id,
                "active_listing": active_listing,
            }))
            .into_response()
        }
        Err(err) => {
            retire_unraised_resale_attempt(&state, &record, &record.action_stage);
            tracing::warn!(
                ledger = %record.ledger,
                token_id = %record.token_id,
                error = %format!("{err:#}"),
                "marketplace resale cancel stage failed"
            );
            resale_stage_error_response("resale_cancel_failed", err)
        }
    }
}
