use axum::http::StatusCode;
use serde_json::{json, Value};

use super::super::*;
use super::replacement::observe_external_transaction;
use super::store::{
    bad_gateway_error, save_transaction_effect_store, ExternalFeeRecovery,
    RuntimeTransactionEffectStore, TransactionAuthorityBinding, TransactionEffectState,
    NONCE_SPENT_RESPONSE_SCHEMA,
};
use super::{
    transaction_chain_data, TRANSACTION_APPROVAL_EXPIRED, TRANSACTION_APPROVAL_HANDOFF_EXPIRED,
    TRANSACTION_APPROVAL_REJECTED, TRANSACTION_EFFECT_CANNOT_LAND,
};

pub(in crate::api::gateway) enum ScopedTransactionChainError {
    BrowserInternetForbidden,
    Provider(crate::api::gateway::gateway_wallet::gateway_wallet_send::WalletChainProviderFailure),
}

pub(super) async fn scoped_transaction_chain_provider_call(
    state: &GatewayState,
    authority: &TransactionAuthorityBinding,
    request: Value,
) -> Result<Value, ScopedTransactionChainError> {
    if authority.actor != BROWSER_CAPSULE_ID {
        return crate::api::gateway::gateway_wallet::gateway_wallet_send::wallet_chain_provider_call(state, request)
            .await
            .map_err(ScopedTransactionChainError::Provider);
    }
    let context = HomeLaunchTokenContext {
        principal_id: authority.principal_id.clone(),
        session_id: authority.session_id.clone(),
        proof_binding_id: authority.proof_binding_id.clone(),
        grant_id: authority.grant_id.clone(),
    };
    let internet = gateway_browser_internet::effect(
        state,
        &context,
        &authority.actor,
        &authority.launch_id,
        false,
    )
    .await
    .map_err(|_| ScopedTransactionChainError::BrowserInternetForbidden)?;
    internet
        .fence
        .scope(
            crate::api::gateway::gateway_wallet::gateway_wallet_send::wallet_chain_provider_call(
                state, request,
            ),
        )
        .await
        .map_err(ScopedTransactionChainError::Provider)
}

async fn check_managed_nonce_spent(
    state: &GatewayState,
    authority: &TransactionAuthorityBinding,
    network: &str,
    from: &str,
    nonce: &str,
    hash: &str,
) -> bool {
    let Ok(answer) = scoped_transaction_chain_provider_call(
        state,
        authority,
        json!({
            "op": "check_protected_content_nonce_spent",
            "network": network,
            "from": from,
            "nonce": nonce,
            "hash": hash,
        }),
    )
    .await
    else {
        return false;
    };
    answer.get("schema").and_then(Value::as_str) == Some(NONCE_SPENT_RESPONSE_SCHEMA)
        && answer.get("network").and_then(Value::as_str) == Some(network)
        && answer
            .get("from")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case(from))
        && answer
            .get("nonce")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case(nonce))
        && answer
            .get("hash")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case(hash))
        && answer.get("spent").and_then(Value::as_bool) == Some(true)
}

/// Keep the transaction's sender evidence when a mined receipt becomes available.
pub(super) async fn refresh_external_chain_observation(
    state: &GatewayState,
    effect: &mut super::store::RuntimeTransactionEffect,
) -> Result<(), (StatusCode, String)> {
    if !effect.externally_completed() || effect.has_fee_replacement() {
        return Ok(());
    }
    let Some(stored) = effect.receipt.as_ref() else {
        return Ok(());
    };
    let hash = effect
        .required_wallet_hash()
        .map_err(super::store::internal_error)?;
    // A previous release could save just the receipt, or an incomplete transaction.
    // Repair Runtime evidence even when Wallet has already accepted its projection.
    let mut repaired = None;
    if effect.allows_external_fee_recovery()
        && effect
            .validate_external_transaction_intent(&stored["transaction"], hash)
            .is_err()
    {
        let pending = || {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Chain could not independently determine the prior broadcast outcome".to_string(),
            )
        };
        let answer = transaction_chain_data(
            state,
            &effect.authority,
            json!({ "op": "transaction", "network": effect.network, "hash": hash }),
        )
        .await
        .map_err(|_| pending())?;
        super::store::validate_chain_result(
            &answer,
            &effect.network,
            hash,
            false,
            effect.external_originating_address(),
        )
        .map_err(|_| pending())?;
        effect
            .validate_external_transaction_intent(&answer["transaction"], hash)
            .map_err(|_| pending())?;
        let mut combined = stored.clone();
        combined["transaction"] = answer["transaction"].clone();
        repaired = Some(combined);
    }
    let observation = repaired.as_ref().unwrap_or(stored);
    if observation["receipt"].is_null() {
        if let Ok(answer) = transaction_chain_data(
            state,
            &effect.authority,
            json!({ "op": "receipt", "network": effect.network, "hash": hash }),
        )
        .await
        {
            if managed_receipt_looks_mined(&answer, hash)
                && super::store::validate_chain_result(
                    &answer,
                    &effect.network,
                    hash,
                    false,
                    effect.external_originating_address(),
                )
                .is_ok()
            {
                repaired.get_or_insert_with(|| stored.clone())["receipt"] =
                    answer["receipt"].clone();
            }
        }
    }
    if let Some(combined) = repaired {
        super::store::validate_chain_result(
            &combined,
            &effect.network,
            hash,
            false,
            effect.external_originating_address(),
        )
        .map_err(bad_gateway_error)?;
        effect.receipt = Some(combined);
    }
    Ok(())
}

pub(super) fn managed_receipt_looks_mined(result: &Value, expected_hash: &str) -> bool {
    let Some(receipt) = result.get("receipt").filter(|v| v.is_object()) else {
        return false;
    };
    receipt
        .get("transactionHash")
        .and_then(Value::as_str)
        .is_some_and(|h| h.eq_ignore_ascii_case(expected_hash))
        && receipt.get("blockNumber").and_then(Value::as_str).is_some()
        && matches!(
            receipt.get("status").and_then(Value::as_str),
            Some("0x0" | "0x1")
        )
}

/// Reconcile an unresolved broadcast or indeterminate effect against Chain.
///
/// - For `ExternalConnector`, checks `transaction`: if seen on chain, saves the
///   observation and promotes to `ReceiptConfirmed`. Never rebroadcasts.
/// - For `ManagedSigned`, checks `receipt` then `transaction`. If mined receipt
///   found -> promotes to `ReceiptConfirmed` and clears `signed_transaction`.
///   If absent from chain and `allow_exact_resend`, checks whether the signed
///   nonce was already consumed on finalized chain (`stale_nonce_retired`);
///   otherwise resends the exact persisted `signed_transaction`.
pub(super) async fn reconcile_transaction_effect(
    state: &GatewayState,
    store: &mut RuntimeTransactionEffectStore,
    effect_index: usize,
    allow_exact_resend: bool,
) -> Result<(), (StatusCode, String)> {
    if store.effects[effect_index].stale_nonce_retired {
        return Err((
            StatusCode::CONFLICT,
            TRANSACTION_EFFECT_CANNOT_LAND.to_string(),
        ));
    }
    let legacy_ack = store.effects[effect_index].legacy_protected_content_acknowledgement();
    let keep_projection = store.effects[effect_index].has_confirmed_chain_outcome() && !legacy_ack;
    let network = store.effects[effect_index].network.clone();
    let expected_hash = store.effects[effect_index]
        .required_wallet_hash()
        .map_err(super::store::internal_error)?
        .to_string();
    tracing::debug!(
        effect_id = %store.effects[effect_index].effect_id,
        state = ?store.effects[effect_index].state,
        transaction_hash = %expected_hash,
        "transaction effect: reconciling against the Chain"
    );
    let external_originating_address = store.effects[effect_index]
        .external_originating_address()
        .map(ToString::to_string);
    let is_native_managed = store.effects[effect_index].source == NATIVE_TRANSACTION_SOURCE
        && external_originating_address.is_none();
    let retry = store.effects[effect_index]
        .exact_protected_content_retry()
        .map_err(bad_gateway_error)?;
    let lookup_operations: &[&str] = if external_originating_address.is_some() {
        &["transaction"]
    } else {
        &["receipt", "transaction"]
    };
    let mut lookup_errors = Vec::new();
    let mut seen_unmined = false;
    let mut observed_unmined_result: Option<Value> = None;
    for op in lookup_operations {
        match transaction_chain_data(
            state,
            &store.effects[effect_index].authority,
            json!({
                "op": op,
                "network": network,
                "hash": expected_hash,
            }),
        )
        .await
        {
            Ok(result) => {
                if let Err(err) = super::store::validate_chain_result(
                    &result,
                    &network,
                    &expected_hash,
                    false,
                    external_originating_address.as_deref(),
                ) {
                    if *op == "transaction"
                        && store.effects[effect_index].allows_external_fee_recovery()
                    {
                        continue;
                    }
                    tracing::warn!(
                        effect_id = %store.effects[effect_index].effect_id,
                        op = *op,
                        error = %err,
                        "transaction effect: Chain reconciliation result failed exact validation"
                    );
                    if !keep_projection {
                        let effect = &mut store.effects[effect_index];
                        effect.state = TransactionEffectState::Indeterminate;
                        effect.completion_error = Some(err.to_string());
                        effect.updated_at = now_ts();
                        save_transaction_effect_store(state, store)?;
                    }
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        format!("Chain reconciliation result failed exact validation: {err}"),
                    ));
                }
                let found = match *op {
                    "receipt" => result.get("receipt").is_some_and(|value| !value.is_null()),
                    _ => result
                        .get("transaction")
                        .is_some_and(|value| !value.is_null()),
                };
                if found {
                    let effect = &store.effects[effect_index];
                    if *op == "transaction"
                        && effect.allows_external_fee_recovery()
                        && effect
                            .validate_external_transaction_intent(
                                &result["transaction"],
                                &expected_hash,
                            )
                            .is_err()
                    {
                        continue;
                    }
                    if *op == "receipt"
                        && is_native_managed
                        && !managed_receipt_looks_mined(&result, &expected_hash)
                    {
                        seen_unmined = true;
                        observed_unmined_result.get_or_insert_with(|| result.clone());
                        continue;
                    }
                    if *op == "transaction" && (retry.is_some() || legacy_ack || is_native_managed)
                    {
                        seen_unmined = true;
                        observed_unmined_result.get_or_insert_with(|| result.clone());
                        continue;
                    }
                    if !keep_projection {
                        let effect = &store.effects[effect_index];
                        let original = if effect.allows_external_fee_recovery()
                            && effect.external_fee_recovery.is_none()
                        {
                            observe_external_transaction(state, effect).await.ok()
                        } else {
                            None
                        };
                        let effect = &mut store.effects[effect_index];
                        if let Some(original) = original {
                            effect.external_fee_recovery = Some(ExternalFeeRecovery {
                                original: Some(original),
                                replacement: None,
                            });
                        }
                        effect.receipt = Some(result);
                        effect.signed_transaction = None;
                        effect.state = TransactionEffectState::ReceiptConfirmed;
                        effect.completion_error = None;
                        effect.updated_at = now_ts();
                        save_transaction_effect_store(state, store)?;
                    }
                    return Ok(());
                }
            }
            Err((_, err)) => lookup_errors.push(format!("{op}: {err}")),
        }
    }

    // Check stale nonce for ManagedSigned when absent from chain/mempool: if
    // finalized account nonce > signed tx nonce and receipt is null, the
    // transaction can never land — retire cleanly so Start over is unblocked.
    if external_originating_address.is_none() && !seen_unmined && lookup_errors.is_empty() {
        let from = store.effects[effect_index].address.clone();
        let intent_nonce = store.effects[effect_index]
            .intent
            .get("nonce")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let authority_binding = store.effects[effect_index].authority.clone();
        if let Some(nonce) = intent_nonce {
            if check_managed_nonce_spent(
                state,
                &authority_binding,
                &network,
                &from,
                &nonce,
                &expected_hash,
            )
            .await
            {
                let effect = &mut store.effects[effect_index];
                effect.stale_nonce_retired = true;
                effect.signed_transaction = None;
                effect.state = TransactionEffectState::Indeterminate;
                effect.completion_error = Some(TRANSACTION_EFFECT_CANNOT_LAND.to_string());
                effect.updated_at = now_ts();
                save_transaction_effect_store(state, store)?;
                return Err((
                    StatusCode::CONFLICT,
                    TRANSACTION_EFFECT_CANNOT_LAND.to_string(),
                ));
            }
        }
    }

    // Exact managed resend when the transaction was never accepted or dropped
    // from the mempool and its nonce is still unspent.
    if let Some(signed_transaction) = retry
        .as_ref()
        .filter(|_| allow_exact_resend && !seen_unmined && lookup_errors.is_empty())
    {
        match transaction_chain_data(
            state,
            &store.effects[effect_index].authority,
            json!({
                "op": "broadcast_transaction",
                "network": network,
                "signed_transaction": signed_transaction,
            }),
        )
        .await
        {
            Ok(result) => {
                super::store::validate_chain_result(&result, &network, &expected_hash, true, None)
                    .map_err(bad_gateway_error)?;
            }
            Err((_, error)) => {
                tracing::warn!(
                    transaction_hash = %expected_hash,
                    %error,
                    "Chain did not acknowledge the exact managed transaction on retry"
                );
            }
        }
    }

    if is_native_managed
        && retry.is_none()
        && (seen_unmined
            || (store.effects[effect_index].has_verified_broadcast_submission()
                && lookup_errors.is_empty()))
    {
        let effect = &mut store.effects[effect_index];
        if seen_unmined && effect.receipt.is_none() {
            effect.receipt = observed_unmined_result;
        }
        effect.state = TransactionEffectState::BroadcastInFlight;
        effect.completion_error = None;
        effect.updated_at = now_ts();
        save_transaction_effect_store(state, store)?;
        return Ok(());
    }

    let message = if lookup_errors.is_empty() {
        "Chain could not independently determine the prior broadcast outcome".to_string()
    } else {
        format!(
            "Chain reconciliation was unavailable: {}",
            lookup_errors.join("; ")
        )
    };
    if !keep_projection {
        let effect = &mut store.effects[effect_index];
        effect.state = TransactionEffectState::Indeterminate;
        effect.completion_error = Some(message.clone());
        effect.updated_at = now_ts();
        save_transaction_effect_store(state, store)?;
    }
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        if external_originating_address.is_some() {
            format!("{message}; Runtime never rebroadcasts connector transactions")
        } else if retry.is_some() {
            format!("{message}; Resume to check transaction {expected_hash} again. Check the sending account for sufficient network fees")
        } else {
            format!("{message}; Runtime will not rebroadcast this transaction")
        },
    ))
}

pub(in crate::api::gateway) async fn reconcile_legacy_protected_content_purchase(
    state: &GatewayState,
    principal_id: &str,
    effect_id: &str,
) {
    let lock = super::store::transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let Ok(mut store) = super::store::load_transaction_effect_store(state, principal_id) else {
        return;
    };
    if let Some(index) = store.effects.iter().position(|effect| {
        effect.effect_id == effect_id && effect.legacy_protected_content_acknowledgement()
    }) {
        let _ = reconcile_transaction_effect(state, &mut store, index, true).await;
    }
}

pub(super) fn map_approval_closed_message(
    approval: &Value,
    effect: &super::RuntimeTransactionEffect,
) -> (StatusCode, String) {
    let status = approval
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let message = match status {
        "rejected"
            if approval["connector_id"].is_string()
                && !approval["approved_at"].is_null()
                && approval["wallet_outcome"] != "declined"
                && matches!(
                    effect.protected_content_operation(),
                    Some(
                        "protected_content_purchase_approval"
                            | "protected_content_purchase_buy"
                            | "marketplace_subscription_approval"
                            | "marketplace_subscription_subscribe"
                    )
                ) =>
        {
            super::TRANSACTION_PURCHASE_OUTCOME_UNKNOWN.to_string()
        }
        "rejected" => TRANSACTION_APPROVAL_REJECTED.to_string(),
        "expired" if super::expired_connector_handoff(approval) => {
            TRANSACTION_APPROVAL_HANDOFF_EXPIRED.to_string()
        }
        "expired" => TRANSACTION_APPROVAL_EXPIRED.to_string(),
        _ => "transaction approval is not completed".to_string(),
    };
    (StatusCode::BAD_REQUEST, message)
}
