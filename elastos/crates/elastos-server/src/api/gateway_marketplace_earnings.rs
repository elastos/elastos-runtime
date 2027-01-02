//! Authoritative creator, royalty, and reseller earnings reads (`rewardsOf`,
//! `balanceOf`) and durable withdrawal execution (`withdrawRewards`).

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};

use super::gateway_marketplace_directory::is_evm_address_lowercase;
use super::gateway_provider_proxy::{
    complete_runtime_custody_purchase_stage, resolve_runtime_custody_creator_mint_source,
    resolve_runtime_custody_wallet_default_account, RuntimeCustodyPurchaseStageOutcome,
};
use super::gateway_transaction_effects::{
    exact_runtime_transaction_effect_id, runtime_transaction_effect_snapshot,
    runtime_transaction_request_sha256, transaction_request_binding,
    RuntimeTransactionEffectProgress, RuntimeTransactionRequest, NATIVE_TRANSACTION_SOURCE,
};
use super::gateway_wallet_send::{
    wallet_chain_provider_call, wallet_chain_provider_data, WalletChainProviderFailure,
};
use super::*;

#[path = "gateway_marketplace_resale.rs"]
mod gateway_marketplace_resale;
#[cfg(test)]
pub(in crate::api::gateway) use gateway_marketplace_resale::resale_stage_error_response;
#[path = "gateway_marketplace_earnings/store.rs"]
mod store;
#[cfg(test)]
pub(in crate::api::gateway) use gateway_marketplace_resale::resale_lock;
use store::*;
pub(in crate::api::gateway) use store::{
    classify_effect_progress_label, format_amount_with_unit, network_display_label,
    normalize_pay_token_infos, pay_token_info_json, record_principal_earnings_operative,
    resolve_canonical_market_item_title, resolve_pay_token_meta, EarningsPayTokenInfo,
};
#[cfg(test)]
pub(in crate::api::gateway) use store::{remove_withdraw_attempt, withdraw_lock};

#[derive(Debug, Deserialize)]
pub(super) struct MarketplaceEarningsQuery {
    #[serde(default)]
    pub(super) operative: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MarketplaceEarningsWithdrawRequest {
    pub(super) operative: String,
    pub(super) pay_token: String,
    pub(super) expected_account: String,
    /// Accepted for wire compatibility; ignored in favor of canonical Runtime records.
    #[serde(default)]
    #[allow(dead_code)]
    pub(super) title: Option<String>,
}

pub(in crate::api::gateway) fn routes() -> Router<GatewayState> {
    Router::new()
        .route("/api/apps/marketplace/earnings", get(marketplace_earnings))
        .route(
            "/api/apps/marketplace/earnings/withdraw",
            post(marketplace_earnings_withdraw),
        )
        .route(
            "/api/apps/marketplace/resale/terms",
            post(gateway_marketplace_resale::marketplace_resale_terms),
        )
        .route(
            "/api/apps/marketplace/resale/list",
            post(gateway_marketplace_resale::marketplace_resale_list),
        )
        .route(
            "/api/apps/marketplace/resale/cancel",
            post(gateway_marketplace_resale::marketplace_resale_cancel),
        )
        .route(
            "/api/apps/marketplace/resale/revoke",
            post(gateway_marketplace_resale::marketplace_resale_revoke),
        )
}

pub(in crate::api::gateway) async fn marketplace_earnings(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Query(query): Query<MarketplaceEarningsQuery>,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let launch = match require_home_launch_token_binding(
        &state.data_dir,
        &headers,
        &[
            MARKETPLACE_CAPSULE_ID,
            CREATOR_CAPSULE_ID,
            LIBRARY_CAPSULE_ID,
        ],
    ) {
        Ok(launch) => launch,
        Err(err) => return system_error_response(err),
    };
    let authority = match runtime_wallet_authority(&launch) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    let explicit_operative = match query
        .operative
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => {
            let lower = raw.to_ascii_lowercase();
            if !is_evm_address_lowercase(&lower) || lower == ZERO_ADDRESS {
                return earnings_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_operative",
                    "Operative contract must be a valid non-zero address.",
                );
            }
            Some(lower)
        }
        None => None,
    };
    let source = match resolve_runtime_custody_creator_mint_source(&state).await {
        Ok(source) => source,
        Err(err) => {
            return earnings_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "earnings_source_unavailable",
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
        "Set a default transaction wallet in Wallet to view earnings.",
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
                "schema": MARKETPLACE_EARNINGS_SCHEMA_V1,
                "status": "wallet_missing",
                "wallet_reason": wallet_reason,
                "network": source.network,
                "chain_namespace": source.chain_namespace,
                "pay_tokens": pay_tokens_json,
                "totals": [],
                "positions": [],
                "pending_attempts": [],
            }))
            .into_response();
        }
    };

    let principal_id = launch.context.principal_id.clone();
    // Refresh local records without starting or broadcasting a transaction.
    let mut active_attempts: BTreeMap<(String, String), Value> = BTreeMap::new();
    let mut pending_attempts_list: Vec<Value> = Vec::new();
    for listed in list_withdraw_attempts(&state.data_dir, &principal_id) {
        // A retry can replace the record after enumeration. Read the current
        // attempt under the writer's lock and keep it through terminal cleanup.
        let lock = withdraw_lock(
            &state.data_dir,
            &principal_id,
            &listed.operative,
            &listed.pay_token,
        )
        .await;
        let _guard = lock.lock().await;
        let attempt = match load_withdraw_attempt(
            &state.data_dir,
            &principal_id,
            &listed.operative,
            &listed.pay_token,
        ) {
            Ok(Some(current)) => current,
            Ok(None) => continue,
            Err(_) => {
                return earnings_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "earnings_store_error",
                    "Could not check the withdrawal. Refresh Earnings to try again.",
                );
            }
        };
        if let Ok(snapshot) =
            runtime_transaction_effect_snapshot(&state, &authority, &attempt.effect_id).await
        {
            match classify_effect_progress_label(&snapshot) {
                Some(label) => {
                    let info = pending_withdraw_json(&attempt, label, snapshot.tx_hash.as_deref());
                    active_attempts.insert(
                        (attempt.operative.clone(), attempt.pay_token.clone()),
                        info.clone(),
                    );
                    pending_attempts_list.push(info);
                }
                None => {
                    remove_withdraw_attempt(
                        &state.data_dir,
                        &principal_id,
                        &attempt.operative,
                        &attempt.pay_token,
                    );
                }
            }
        } else {
            let info = pending_withdraw_json(&attempt, "outcome_unknown", None);
            active_attempts.insert(
                (attempt.operative.clone(), attempt.pay_token.clone()),
                info.clone(),
            );
            pending_attempts_list.push(info);
        }
    }

    let candidates = discover_candidate_operatives(
        &state.data_dir,
        &principal_id,
        explicit_operative.as_deref(),
    );
    let mut positions_json = Vec::new();
    let mut totals_map: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    if !candidates.is_empty() {
        let op_addrs: Vec<String> = candidates.keys().cloned().collect();
        let token_addrs: Vec<String> = pay_tokens.iter().map(|t| t.address.clone()).collect();
        let read = match wallet_chain_provider_data(
            &state,
            json!({
                "op": "read_protected_content_earnings",
                "network": source.network,
                "account": account.address,
                "operatives": op_addrs,
                "pay_tokens": token_addrs,
            }),
        )
        .await
        {
            Ok(data) => data,
            Err((status, msg)) => {
                return earnings_error_response(status, "earnings_read_failed", &msg);
            }
        };
        if let Some(raw_positions) = read.get("positions").and_then(Value::as_array) {
            for pos in raw_positions {
                let Some(operative) = pos
                    .get("operative")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase)
                else {
                    continue;
                };
                let royalty_units = pos
                    .get("royalty_units")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let meta = candidates.get(&operative);
                let mut rewards_json = Vec::new();
                let mut has_claimable = false;
                if let Some(raw_rewards) = pos.get("rewards").and_then(Value::as_array) {
                    for reward in raw_rewards {
                        let Some(pay_token) = reward
                            .get("pay_token")
                            .and_then(Value::as_str)
                            .map(str::to_ascii_lowercase)
                        else {
                            continue;
                        };
                        let amount_hex = reward
                            .get("amount")
                            .and_then(Value::as_str)
                            .unwrap_or("0x0")
                            .to_ascii_lowercase();
                        let (symbol, decimals) = resolve_pay_token_meta(
                            &pay_tokens,
                            &source.chain_namespace,
                            &pay_token,
                        );
                        let claimable = amount_hex != "0x0";
                        if claimable {
                            has_claimable = true;
                            if let Some(val) = parse_hex_uint256_be(&amount_hex) {
                                let entry =
                                    totals_map.entry(pay_token.clone()).or_insert([0u8; 32]);
                                *entry = add_be_uint256(*entry, val);
                            }
                        }
                        let pending = active_attempts
                            .get(&(operative.clone(), pay_token.clone()))
                            .cloned();
                        rewards_json.push(json!({
                            "pay_token": pay_token,
                            "symbol": symbol,
                            "decimals": decimals,
                            "amount": amount_hex,
                            "amount_display": format_amount_with_unit(&amount_hex, decimals, &symbol),
                            "claimable": claimable,
                            "pending_attempt": pending,
                        }));
                    }
                }
                let empty_hints = BTreeSet::new();
                let hints = meta.map(|m| &m.role_hints).unwrap_or(&empty_hints);
                let has_pending = active_attempts.keys().any(|(op, _)| op == &operative);
                // Show positions that have royalty units, claimable rewards, a
                // pending withdrawal, or an explicit user/creator/reseller link.
                if royalty_units == 0
                    && !has_claimable
                    && !has_pending
                    && hints.is_empty()
                    && explicit_operative.as_deref() != Some(operative.as_str())
                {
                    continue;
                }
                let role = position_role_label(hints, royalty_units, has_claimable);
                let royalty_percent_display = {
                    let whole = royalty_units / 10;
                    let frac = royalty_units % 10;
                    if frac == 0 {
                        format!("{whole}%")
                    } else {
                        format!("{whole}.{frac}%")
                    }
                };
                positions_json.push(json!({
                    "operative": operative,
                    "ledger": meta.and_then(|m| m.ledger.clone()),
                    "token_id": meta.and_then(|m| m.token_id.clone()),
                    "title": meta
                        .and_then(|m| m.title.as_deref())
                        .map(strip_raw_filename_extension)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("Asset {}", short_hex_address(&operative))),
                    "role": role,
                    "royalty_units": royalty_units,
                    "royalty_percent_display": royalty_percent_display,
                    "has_claimable": has_claimable,
                    "rewards": rewards_json,
                }));
            }
        }
    }

    let totals_json: Vec<Value> = totals_map
        .into_iter()
        .map(|(pay_token, amount_be)| {
            let amount_hex = format_be_uint256_hex(&amount_be);
            let (symbol, decimals) =
                resolve_pay_token_meta(&pay_tokens, &source.chain_namespace, &pay_token);
            json!({
                "pay_token": pay_token,
                "symbol": symbol,
                "decimals": decimals,
                "amount": amount_hex,
                "amount_display": format_amount_with_unit(&amount_hex, decimals, &symbol),
            })
        })
        .collect();

    Json(json!({
        "schema": MARKETPLACE_EARNINGS_SCHEMA_V1,
        "status": "ready",
        "network": source.network,
        "chain_namespace": source.chain_namespace,
        "account": account.address,
        "pay_tokens": pay_tokens_json,
        "totals": totals_json,
        "positions": positions_json,
        "pending_attempts": pending_attempts_list,
    }))
    .into_response()
}

pub(in crate::api::gateway) async fn marketplace_earnings_withdraw(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let body: MarketplaceEarningsWithdrawRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return earnings_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_withdraw_request",
                &err.to_string(),
            );
        }
    };
    let launch = match require_home_launch_token_binding(
        &state.data_dir,
        &headers,
        &[
            MARKETPLACE_CAPSULE_ID,
            CREATOR_CAPSULE_ID,
            LIBRARY_CAPSULE_ID,
        ],
    ) {
        Ok(launch) => launch,
        Err(err) => return system_error_response(err),
    };
    let authority = match runtime_wallet_authority(&launch) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    let operative = body.operative.trim().to_ascii_lowercase();
    let pay_token = body.pay_token.trim().to_ascii_lowercase();
    if !is_evm_address_lowercase(&operative) || operative == ZERO_ADDRESS {
        return earnings_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_operative",
            "Operative contract must be a valid non-zero address.",
        );
    }
    if !is_evm_address_lowercase(&pay_token) {
        return earnings_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_pay_token",
            "Payment token must be a valid address.",
        );
    }
    let expected_account = body.expected_account.to_ascii_lowercase();
    if !is_evm_address_lowercase(&expected_account) || expected_account == ZERO_ADDRESS {
        return earnings_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_withdraw_request",
            "Refresh Earnings to check the wallet account.",
        );
    }
    let principal_id = launch.context.principal_id.clone();
    let lock = withdraw_lock(&state.data_dir, &principal_id, &operative, &pay_token).await;
    let _guard = lock.lock().await;

    let source = match resolve_runtime_custody_creator_mint_source(&state).await {
        Ok(source) => source,
        Err(err) => {
            return earnings_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "earnings_source_unavailable",
                &err.to_string(),
            );
        }
    };
    let pay_tokens = normalize_pay_token_infos(&source.chain_namespace, &source.pay_tokens);
    let account = match resolve_runtime_custody_wallet_default_account(
        &state,
        &authority,
        &source.chain_namespace,
        "Set a default transaction wallet in Wallet before withdrawing earnings.",
    )
    .await
    {
        Ok(account) => account,
        Err(err) => {
            let reason = err
                .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyWalletDefaultUnusable>()
                .map(|u| u.reason().wire_value())
                .unwrap_or("wallet_missing");
            return earnings_error_response(
                StatusCode::BAD_REQUEST,
                reason,
                "Set a default transaction wallet in Wallet before withdrawing earnings.",
            );
        }
    };

    // The displayed account is a precondition. Runtime selects the wallet.
    if !expected_account.eq_ignore_ascii_case(&account.address) {
        return earnings_error_response(
            StatusCode::CONFLICT,
            "earnings_account_changed",
            "Your wallet account changed. Check the balance before withdrawing.",
        );
    }

    let mut active =
        match load_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token) {
            Ok(existing) => existing,
            Err(err) => {
                return earnings_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "earnings_store_error",
                    &err.to_string(),
                );
            }
        };

    if let Some(existing) = active.clone() {
        if let Ok(snapshot) =
            runtime_transaction_effect_snapshot(&state, &authority, &existing.effect_id).await
        {
            match snapshot.progress {
                RuntimeTransactionEffectProgress::ClosedWithoutSignature
                | RuntimeTransactionEffectProgress::StaleNonceRetired
                | RuntimeTransactionEffectProgress::FinalizedCreatorRevert => {
                    remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
                    active = None;
                }
                RuntimeTransactionEffectProgress::Mined
                    if snapshot.mined_status.as_deref() == Some("0x0") =>
                {
                    remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
                    active = None;
                }
                RuntimeTransactionEffectProgress::Mined
                    if snapshot.mined_status.as_deref() == Some("0x1") =>
                {
                    remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
                    return confirmed_withdrawal(&state, &existing, snapshot.tx_hash.as_deref())
                        .await;
                }
                _ => {}
            }
        }
    }

    let attempt = match active {
        // The account must also match when Wallet cannot report progress.
        Some(existing)
            if existing.account_id != account.account_id
                || !existing.address.eq_ignore_ascii_case(&account.address) =>
        {
            return earnings_error_response(
                StatusCode::CONFLICT,
                "attempt_in_progress",
                "A withdrawal for this balance is already in progress on another wallet account.",
            );
        }
        Some(existing) => existing,
        None => {
            let prepared = match wallet_chain_provider_call(
                &state,
                json!({
                    "op": "resolve_protected_content_withdraw_rewards",
                    "network": source.network,
                    "account": account.address,
                    "operative": operative,
                    "pay_token": pay_token,
                }),
            )
            .await
            {
                Ok(data) => data,
                Err(WalletChainProviderFailure::Admission { code, message })
                    if code == "zero_claimable_rewards" =>
                {
                    return earnings_error_response(StatusCode::CONFLICT, &code, &message);
                }
                Err(WalletChainProviderFailure::Admission { code, message }) => {
                    return earnings_error_response(StatusCode::BAD_REQUEST, &code, &message);
                }
                Err(WalletChainProviderFailure::Unavailable(message)) => {
                    return earnings_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "withdraw_prepare_failed",
                        &message,
                    );
                }
            };
            let (Some(amount_hex), Some(to), Some(value), Some(data)) = (
                prepared
                    .get("amount")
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
                return earnings_error_response(
                    StatusCode::BAD_GATEWAY,
                    "withdraw_prepare_invalid",
                    "Chain provider returned an incomplete withdrawal transaction.",
                );
            };
            let (symbol, decimals) =
                resolve_pay_token_meta(&pay_tokens, &source.chain_namespace, &pay_token);
            let verified_title =
                resolve_canonical_market_item_title(&state, &principal_id, &operative, None, None);
            let amount_display = format_amount_with_unit(&amount_hex, decimals, &symbol);
            let net_label = network_display_label(&source.chain_namespace, &source.network);
            let Some(approval_reason) = market_approval_reason(
                &format!("Withdraw all (estimated {amount_display}) from"),
                verified_title.as_deref(),
                &operative,
                &format!(" to {} on {net_label}. Gas applies", account.address),
            ) else {
                return earnings_error_response(
                    StatusCode::BAD_REQUEST,
                    "withdraw_summary_too_long",
                    "Wallet cannot display the full withdrawal terms. No request was sent.",
                );
            };
            let attempt_id = random_attempt_id();
            let stable_request = json!({
                "domain": "elastos.protected-content.earnings-withdraw/v1",
                "attempt_id": attempt_id,
                "wallet_account_id": account.account_id,
                "address": account.address,
                "chain_namespace": source.chain_namespace,
                "network": source.network,
                "operative": operative,
                "pay_token": pay_token,
                "amount": amount_hex,
                "to": to,
                "value": value,
                "data": data,
            });
            let request_sha256 = match runtime_transaction_request_sha256(&stable_request) {
                Ok(hash) => hash,
                Err(err) => {
                    return earnings_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "withdraw_prepare_failed",
                        &err.to_string(),
                    );
                }
            };
            let mut tx_request = RuntimeTransactionRequest {
                source: NATIVE_TRANSACTION_SOURCE,
                effect_id: String::new(),
                request_sha256: request_sha256.clone(),
                account_id: account.account_id.clone(),
                address: account.address.clone(),
                chain_namespace: source.chain_namespace.clone(),
                network: source.network.clone(),
                to: to.clone(),
                value: value.clone(),
                data: data.clone(),
                approval_reason: approval_reason.clone(),
                metadata: json!({
                    "product_operation": PRODUCT_OP_EARNINGS_WITHDRAW,
                    "item_title": verified_title.clone().unwrap_or_else(|| "Protected item".to_string()),
                    "operative": operative,
                    "pay_token": pay_token,
                    "token_symbol": symbol,
                    "amount": amount_hex,
                    "amount_display": amount_display,
                }),
            };
            let binding = transaction_request_binding(&tx_request);
            tx_request.effect_id = match exact_runtime_transaction_effect_id(
                NATIVE_TRANSACTION_SOURCE,
                &principal_id,
                &tx_request.request_sha256,
                &binding,
            ) {
                Ok(id) => id,
                Err(err) => {
                    return earnings_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "withdraw_prepare_failed",
                        &err.to_string(),
                    );
                }
            };
            let ts = now_ts();
            let record = EarningsWithdrawAttemptRecord {
                schema: EARNINGS_WITHDRAW_ATTEMPT_SCHEMA.to_string(),
                attempt_id,
                principal_id: principal_id.clone(),
                account_id: account.account_id.clone(),
                address: account.address.clone(),
                network: source.network.clone(),
                chain_namespace: source.chain_namespace.clone(),
                operative: operative.clone(),
                pay_token: pay_token.clone(),
                symbol,
                decimals,
                amount_hex,
                title: verified_title,
                effect_id: tx_request.effect_id.clone(),
                approval_request_id: super::gateway_transaction_effects::wallet_request_id(
                    &tx_request.effect_id,
                    "approval",
                ),
                request_sha256,
                to,
                value,
                data,
                approval_reason,
                created_at: ts,
                updated_at: ts,
            };
            if let Err(err) = save_withdraw_attempt(&state.data_dir, &record) {
                return earnings_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "earnings_store_error",
                    &err.to_string(),
                );
            }
            record
        }
    };

    let tx_request = attempt_tx_request(&attempt);
    let amount_display =
        format_amount_with_unit(&attempt.amount_hex, attempt.decimals, &attempt.symbol);
    match complete_runtime_custody_purchase_stage(&state, &authority, &tx_request).await {
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingApproval) => Json(json!({
            "status": "awaiting_approval",
            "attempt_id": attempt.attempt_id,
            "effect_id": attempt.effect_id,
            "approval_request_id": attempt.approval_request_id,
            "operative": attempt.operative,
            "pay_token": attempt.pay_token,
            "symbol": attempt.symbol,
            "amount": attempt.amount_hex,
            "amount_display": amount_display,
            "account": attempt.address,
            "approval_summary": attempt.approval_reason,
            "external_signer": account.external_signer,
            "connector_id": account.connector_id,
        }))
        .into_response(),
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingChainSettlement(fee_replacement)) => {
            Json(json!({
                "status": "awaiting_chain_settlement",
                "attempt_id": attempt.attempt_id,
                "effect_id": attempt.effect_id,
                "approval_request_id": attempt.approval_request_id,
                "fee_replacement_effect_id": fee_replacement,
                "operative": attempt.operative,
                "pay_token": attempt.pay_token,
                "symbol": attempt.symbol,
                "amount": attempt.amount_hex,
                "amount_display": amount_display,
            }))
            .into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult) => Json(json!({
            "status": "awaiting_external_wallet_result",
            "attempt_id": attempt.attempt_id,
            "effect_id": attempt.effect_id,
            "approval_request_id": attempt.approval_request_id,
            "operative": attempt.operative,
            "pay_token": attempt.pay_token,
            "symbol": attempt.symbol,
            "amount": attempt.amount_hex,
            "amount_display": amount_display,
        }))
        .into_response(),
        Ok(RuntimeCustodyPurchaseStageOutcome::Declined) => {
            remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
            Json(json!({
                "status": "declined",
                "effect_id": attempt.effect_id,
            }))
            .into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::Expired) => {
            remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
            Json(json!({
                "status": "expired",
                "effect_id": attempt.effect_id,
            }))
            .into_response()
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::CannotLand) => {
            remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
            earnings_error_response(
                StatusCode::CONFLICT,
                "transaction_cannot_land",
                "Withdrawal transaction cannot land because its wallet nonce was already used.",
            )
        }
        Ok(RuntimeCustodyPurchaseStageOutcome::Confirmed(completion)) => {
            let mined_status = completion
                .receipt
                .as_ref()
                .and_then(|r| r.pointer("/receipt/status").or_else(|| r.get("status")))
                .and_then(Value::as_str);
            let reverted = mined_status == Some("0x0")
                || (mined_status.is_none()
                    && super::gateway_marketplace_buy_reconcile::runtime_market_buy_mined_reverted(
                        &state,
                        &attempt.network,
                        &completion.transaction_hash,
                    )
                    .await);
            remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
            if reverted {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "status": "reverted",
                        "code": "transaction_reverted",
                        "tx_hash": completion.transaction_hash,
                        "effect_id": attempt.effect_id,
                        "message": "Withdrawal transaction reverted on chain. You can try again.",
                    })),
                )
                    .into_response();
            }
            let _ = record_principal_earnings_operative(
                &state.data_dir,
                &principal_id,
                &attempt.operative,
                None,
                None,
                attempt.title.as_deref(),
                "",
            );
            confirmed_withdrawal(&state, &attempt, Some(&completion.transaction_hash)).await
        }
        Err(err) => {
            if !super::gateway_transaction_effects::runtime_transaction_approval_raised(
                &state,
                &principal_id,
                &attempt.approval_request_id,
            ) {
                remove_withdraw_attempt(&state.data_dir, &principal_id, &operative, &pay_token);
            }
            tracing::warn!(
                operative = %attempt.operative,
                pay_token = %attempt.pay_token,
                error = %format!("{err:#}"),
                "marketplace earnings withdrawal stage failed"
            );
            let msg = err.to_string();
            if msg == super::gateway_transaction_effects::TRANSACTION_APPROVAL_NOT_VISIBLE {
                return earnings_error_response(StatusCode::CONFLICT, "approval_not_visible", &msg);
            }
            let code = if msg.to_ascii_lowercase().contains("insufficient") {
                "insufficient_funds"
            } else {
                "withdraw_failed"
            };
            let public_msg = if msg
                == crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE
            {
                "Could not complete earnings withdrawal right now."
            } else {
                msg.as_str()
            };
            earnings_error_response(StatusCode::BAD_REQUEST, code, public_msg)
        }
    }
}

// withdrawRewards takes only a token. New sales can change the balance
// between the quote and mining. Neither success nor a later balance read
// establishes the amount transferred by this transaction.
async fn confirmed_withdrawal(
    state: &GatewayState,
    attempt: &EarningsWithdrawAttemptRecord,
    tx_hash: Option<&str>,
) -> Response {
    let remaining = read_single_reward(
        state,
        &attempt.network,
        &attempt.address,
        &attempt.operative,
        &attempt.pay_token,
    )
    .await;
    Json(json!({
        "status": "confirmed",
        "tx_hash": tx_hash,
        "effect_id": attempt.effect_id,
        "operative": attempt.operative,
        "pay_token": attempt.pay_token,
        "symbol": attempt.symbol,
        "estimated_amount": attempt.amount_hex,
        "estimated_display": format_amount_with_unit(&attempt.amount_hex, attempt.decimals, &attempt.symbol),
        "withdrawn_amount": null,
        "withdrawn_display": null,
        "remaining_amount": remaining,
        "account": attempt.address,
    }))
    .into_response()
}

async fn read_single_reward(
    state: &GatewayState,
    network: &str,
    account: &str,
    operative: &str,
    pay_token: &str,
) -> Option<String> {
    let data = wallet_chain_provider_data(
        state,
        json!({
            "op": "read_protected_content_earnings",
            "network": network,
            "account": account,
            "operatives": [operative],
            "pay_tokens": [pay_token],
        }),
    )
    .await
    .ok()?;
    data.pointer("/positions/0/rewards/0/amount")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
}
