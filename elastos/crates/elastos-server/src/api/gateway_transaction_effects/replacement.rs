use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use super::super::*;
use super::reconcile::{scoped_transaction_chain_provider_call, ScopedTransactionChainError};
use super::store::{
    load_transaction_effect_store, save_transaction_effect_store, transaction_effect_lock,
    valid_effect_id, validate_transaction_hash, ExternalFeeRecovery, RuntimeTransactionEffect,
    TransactionEffectState,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api::gateway) struct ExternalFeeReplacementRequest {
    effect_id: String,
    replacement_hash: String,
}

fn fee_replacement_plain_error(
    status: StatusCode,
    message: impl Into<String>,
) -> (StatusCode, Value) {
    (
        status,
        json!({
            "status": "unavailable",
            "message": message.into(),
        }),
    )
}

fn external_fee_replacement_admission_public_status(code: &str) -> (&'static str, &'static str) {
    match code {
        "protected_content_transaction_evidence_pending" => (
            "awaiting_confirmation",
            "Home is still waiting to confirm this replacement. Check again shortly.",
        ),
        "invalid_protected_content_fee_replacement" => (
            "rejected_candidate",
            "This transaction does not match a valid replacement for the original payment.",
        ),
        _ => (
            "unavailable",
            "Runtime could not verify this replacement right now. Try again in a moment.",
        ),
    }
}

fn external_fee_replacement_chain_response(
    failure: crate::api::gateway::gateway_wallet::gateway_wallet_send::WalletChainProviderFailure,
) -> (StatusCode, Value) {
    match failure {
        crate::api::gateway::gateway_wallet::gateway_wallet_send::WalletChainProviderFailure::Admission {
            code,
            message: _,
        } => {
            let (status, message) = external_fee_replacement_admission_public_status(&code);
            let http = match status {
                "awaiting_confirmation" => StatusCode::CONFLICT,
                "rejected_candidate" => StatusCode::BAD_REQUEST,
                _ => StatusCode::BAD_GATEWAY,
            };
            (http, json!({ "status": status, "message": message }))
        }
        crate::api::gateway::gateway_wallet::gateway_wallet_send::WalletChainProviderFailure::Unavailable(_) => {
            fee_replacement_plain_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Runtime could not verify this replacement right now. Try again in a moment.",
            )
        }
    }
}

pub(super) async fn observe_external_transaction(
    state: &GatewayState,
    effect: &RuntimeTransactionEffect,
) -> Result<Value, (StatusCode, String)> {
    let hash = effect
        .required_wallet_hash()
        .map_err(super::store::internal_error)?;
    let observed = scoped_transaction_chain_provider_call(
        state,
        &effect.authority,
        json!({
            "op": "observe_protected_content_transaction",
            "network": effect.network,
            "hash": hash,
        }),
    )
    .await
    .map_err(|error| match error {
        ScopedTransactionChainError::BrowserInternetForbidden => (
            StatusCode::FORBIDDEN,
            "Browser internet permission is required.".to_string(),
        ),
        ScopedTransactionChainError::Provider(failure) => {
            crate::api::gateway::gateway_wallet::gateway_wallet_send::wallet_chain_provider_failure_http(failure)
        }
    })?;
    effect
        .validate_external_fee_recovery(&ExternalFeeRecovery {
            original: Some(observed.clone()),
            replacement: None,
        })
        .map_err(super::store::bad_gateway_error)?;
    Ok(observed)
}

fn expected_intent_for_replacement(
    effect: &RuntimeTransactionEffect,
    original_hash: &str,
) -> anyhow::Result<Value> {
    let to = effect
        .intent
        .get("to")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("effect intent is missing destination"))?;
    let value = effect
        .intent
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("effect intent is missing value"))?;
    let input = effect
        .intent
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("effect intent is missing calldata"))?;
    let nonce = effect.intent.get("nonce").and_then(Value::as_str);
    Ok(json!({
        "original_hash": original_hash,
        "from": effect.address,
        "to": to,
        "value": value,
        "input": input,
        "nonce": nonce,
        "min_block_timestamp": effect.created_at.saturating_sub(60),
    }))
}

pub(in crate::api::gateway) async fn protected_content_fee_replacement(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<ExternalFeeReplacementRequest>,
) -> Response {
    let authority = match require_app_runtime_wallet_authority(
        &state.data_dir,
        &headers,
        &[CREATOR_CAPSULE_ID, MARKETPLACE_CAPSULE_ID],
    ) {
        Ok(authority) => authority,
        Err(error) => return system_error_response(error),
    };
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::super::gateway_custody::custody_refusal_response(
            "protected_content_off",
            None,
        );
    }
    match record_external_fee_replacement(&state, &authority, input).await {
        Ok(()) => Json(json!({ "status": "verified" })).into_response(),
        Err((status, body)) => (status, Json(body)).into_response(),
    }
}

pub(in crate::api::gateway) fn runtime_fee_replacement_effect_id(
    state: &GatewayState,
    principal_id: &str,
    effect_id: &str,
) -> Option<String> {
    load_transaction_effect_store(state, principal_id)
        .ok()?
        .effects
        .into_iter()
        .find(|effect| {
            effect.effect_id == effect_id
                && effect.allows_external_fee_recovery()
                && !effect.has_fee_replacement()
                && !effect.finalized_creator_revert
                && !effect.stale_nonce_retired
        })
        .map(|effect| effect.effect_id)
}

pub(in crate::api::gateway) struct SettledExternalFeeReplacement {
    pub(in crate::api::gateway) transaction_hash: String,
    pub(in crate::api::gateway) binding: elastos_wallet_contract::ValidatedChainOutcomeBindingV1,
    pub(in crate::api::gateway) chain_observation: Value,
    pub(in crate::api::gateway) confirmed_at: u64,
}

pub(in crate::api::gateway) fn settled_external_fee_replacement(
    state: &GatewayState,
    principal_id: &str,
    effect_id: &str,
) -> Option<SettledExternalFeeReplacement> {
    let store = load_transaction_effect_store(state, principal_id).ok()?;
    let effect = store
        .effects
        .iter()
        .find(|effect| effect.effect_id == effect_id && effect.has_fee_replacement())?;
    let outcome = super::store::product_chain_outcome(effect).ok()?;
    Some(SettledExternalFeeReplacement {
        transaction_hash: outcome.transaction_hash,
        binding: outcome.binding,
        chain_observation: outcome.chain_observation,
        confirmed_at: outcome.confirmed_at,
    })
}

async fn record_external_fee_replacement(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    input: ExternalFeeReplacementRequest,
) -> Result<(), (StatusCode, Value)> {
    let replacement_hash = input.replacement_hash.trim().to_ascii_lowercase();
    if !valid_effect_id(&input.effect_id) || validate_transaction_hash(&replacement_hash).is_err() {
        return Err(fee_replacement_plain_error(
            StatusCode::BAD_REQUEST,
            "Enter a valid replacement transaction hash.",
        ));
    }
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let mut store = load_transaction_effect_store(state, principal_id)
        .map_err(|(status, message)| fee_replacement_plain_error(status, message))?;
    let index = store
        .effects
        .iter()
        .position(|effect| effect.effect_id == input.effect_id)
        .ok_or_else(|| {
            fee_replacement_plain_error(
                StatusCode::NOT_FOUND,
                "This Wallet transaction attempt was not found.",
            )
        })?;
    super::store_validation::require_effect_principal_and_actor(&store.effects[index], authority)
        .map_err(|(status, message)| fee_replacement_plain_error(status, message))?;
    if store.hash_used_by_other_effect(&replacement_hash, &input.effect_id) {
        return Err(fee_replacement_plain_error(
            StatusCode::BAD_REQUEST,
            "This transaction hash belongs to another Wallet attempt.",
        ));
    }
    let effect = &store.effects[index];
    if !effect.allows_external_fee_recovery() {
        return Err(fee_replacement_plain_error(
            StatusCode::CONFLICT,
            "Fee replacement is only available for external connector attempts.",
        ));
    }
    if let Some(recorded) = effect
        .external_fee_recovery
        .as_ref()
        .and_then(|recovery| recovery.replacement.as_ref())
    {
        return if recorded
            .pointer("/replacement/hash")
            .and_then(Value::as_str)
            .is_some_and(|h| h.eq_ignore_ascii_case(&replacement_hash))
        {
            Ok(())
        } else {
            Err(fee_replacement_plain_error(
                StatusCode::CONFLICT,
                "This attempt already has a verified replacement.",
            ))
        };
    }
    let old_hash = effect
        .required_wallet_hash()
        .map_err(|err| {
            fee_replacement_plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                gateway_error_text("transaction", &err),
            )
        })?
        .to_string();
    if effect.finalized_creator_revert
        || effect.stale_nonce_retired
        || replacement_hash.eq_ignore_ascii_case(&old_hash)
    {
        return Err(fee_replacement_plain_error(
            StatusCode::CONFLICT,
            "The replacement must be a new transaction for this attempt.",
        ));
    }

    // Try observing the original transaction if not saved yet. If RPCs never saw
    // it (dropped before 2 sources saw it), fall back cleanly to verifying the
    // finalized candidate against the approved intent + confirming old_hash never mined.
    let mut recorded_original = effect
        .external_fee_recovery
        .as_ref()
        .and_then(|recovery| recovery.original.clone());
    if recorded_original.is_none() {
        if let Ok(observed) = observe_external_transaction(state, effect).await {
            recorded_original = Some(observed.clone());
            store.effects[index].external_fee_recovery = Some(ExternalFeeRecovery {
                original: Some(observed),
                replacement: None,
            });
            save_transaction_effect_store(state, &store)
                .map_err(|(status, message)| fee_replacement_plain_error(status, message))?;
        }
    }

    let effect = &mut store.effects[index];
    let chain_request = if let Some(original) = recorded_original.as_ref() {
        json!({
            "op": "verify_protected_content_fee_replacement",
            "network": effect.network,
            "original": original,
            "replacement_hash": replacement_hash,
        })
    } else {
        let expected_intent =
            expected_intent_for_replacement(effect, &old_hash).map_err(|err| {
                fee_replacement_plain_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
            })?;
        json!({
            "op": "verify_protected_content_fee_replacement",
            "network": effect.network,
            "expected_intent": expected_intent,
            "replacement_hash": replacement_hash,
        })
    };

    let replacement =
        scoped_transaction_chain_provider_call(state, &effect.authority, chain_request)
            .await
            .map_err(|error| match error {
                ScopedTransactionChainError::BrowserInternetForbidden => {
                    fee_replacement_plain_error(
                        StatusCode::FORBIDDEN,
                        "Browser internet permission is required.",
                    )
                }
                ScopedTransactionChainError::Provider(failure) => {
                    external_fee_replacement_chain_response(failure)
                }
            })?;
    let recovery = ExternalFeeRecovery {
        original: recorded_original,
        replacement: Some(replacement.clone()),
    };
    effect
        .validate_external_fee_recovery(&recovery)
        .map_err(|_| {
            fee_replacement_plain_error(
                StatusCode::BAD_GATEWAY,
                "Runtime could not verify this replacement right now. Try again in a moment.",
            )
        })?;
    let _ = old_hash;
    effect.external_fee_recovery = Some(recovery);
    if !matches!(
        effect.state,
        TransactionEffectState::Complete | TransactionEffectState::CompletionPending
    ) {
        effect.state = TransactionEffectState::ReceiptConfirmed;
    }
    effect.updated_at = now_ts();
    save_transaction_effect_store(state, &store)
        .map_err(|(status, message)| fee_replacement_plain_error(status, message))
}
