use axum::http::StatusCode;
use elastos_wallet_contract::{
    ValidatedChainOutcomeV1, VerifiedWalletInvocationContext, WalletProviderOperationV2,
    WalletProviderRequestV2,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;

#[path = "gateway_transaction_effects/reconcile.rs"]
mod reconcile;
#[path = "gateway_transaction_effects/replacement.rs"]
mod replacement;
#[path = "gateway_transaction_effects/store.rs"]
mod store;
#[path = "gateway_transaction_effects/store_validation.rs"]
mod store_validation;

use reconcile::{
    map_approval_closed_message, reconcile_transaction_effect, refresh_external_chain_observation,
};
use store::{
    append_transaction_effect_audit, bad_gateway_error, canonical_json, conflict_error,
    find_effect_index, internal_error, product_chain_outcome, require_effect_authority,
    require_effect_principal, transaction_authority, transaction_effect_lock, valid_bounded_text,
    valid_effect_id, valid_sha256, validate_authority_binding, validate_bounded_object,
    validate_chain_result, validate_signed_evm_transaction_authority, validate_transaction_hash,
    validated_chain_outcome, MAX_TRANSACTION_INTENT_BYTES, MAX_TRANSACTION_RECEIPT_BYTES,
};
#[cfg(not(test))]
use store::{
    load_transaction_effect_store, save_transaction_effect_store, RuntimeTransactionEffect,
    RuntimeTransactionEffectStore, RuntimeTransactionWalletBinding, TransactionAuthorityBinding,
    TRANSACTION_EFFECT_SCHEMA,
};
#[cfg(test)]
pub(in crate::api::gateway) use store::{
    load_transaction_effect_store, save_transaction_effect_store, RuntimeTransactionEffect,
    RuntimeTransactionEffectStore, RuntimeTransactionWalletBinding, TransactionAuthorityBinding,
    TRANSACTION_EFFECT_SCHEMA, TRANSACTION_EFFECT_STORE_SCHEMA,
};

pub(in crate::api::gateway) use reconcile::reconcile_legacy_protected_content_purchase;
pub(in crate::api::gateway) use replacement::{
    protected_content_fee_replacement, runtime_fee_replacement_effect_id,
    settled_external_fee_replacement,
};
pub(in crate::api::gateway) use store::{
    principal_root_protected_object_inventory, TransactionEffectState,
};
pub(in crate::api::gateway) use store_validation::{exact_payload_bytes, exact_payload_quantity};
#[cfg(test)]
pub(in crate::api::gateway) use store_validation::{rlp_encode_bytes, rlp_encode_list};

pub(in crate::api::gateway) fn effect_outcome_for_state(
    state: TransactionEffectState,
    reverted: bool,
    stale_nonce_retired: bool,
) -> Option<(&'static str, &'static str)> {
    if reverted {
        return Some(("failed", "Transaction reverted"));
    }
    if stale_nonce_retired {
        return Some(("expired", "Superseded — no transaction executed"));
    }
    match state {
        TransactionEffectState::Complete => Some(("completed", "Transaction confirmed")),
        TransactionEffectState::ReceiptConfirmed | TransactionEffectState::CompletionPending => {
            Some(("approved", "Confirmed on chain — completing"))
        }
        TransactionEffectState::BroadcastInFlight => {
            Some(("approved", "Approved — awaiting network confirmation"))
        }
        TransactionEffectState::Signed => Some(("approved", "Signed — awaiting broadcast")),
        TransactionEffectState::Indeterminate => {
            Some(("unknown", "Outcome unknown — check network status"))
        }
        TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending => None,
    }
}

fn effect_display_state_and_reverted(
    effect: &RuntimeTransactionEffect,
) -> (TransactionEffectState, bool) {
    let reverted = effect.finalized_creator_revert
        || effect.mined_receipt_status() == Some("0x0")
        || effect
            .receipt
            .as_ref()
            .and_then(|r| r.pointer("/receipt/status").or_else(|| r.get("status")))
            .and_then(Value::as_str)
            == Some("0x0");
    let effective_state = if !reverted && effect.external_awaiting_mined_receipt() {
        TransactionEffectState::BroadcastInFlight
    } else if !reverted
        && effect.state == TransactionEffectState::BroadcastInFlight
        && !effect.has_verified_broadcast_submission()
    {
        TransactionEffectState::Indeterminate
    } else {
        effect.state
    };
    (effective_state, reverted)
}

#[cfg(test)]
pub(in crate::api::gateway) fn effect_display_state_and_reverted_for_test(
    effect: &RuntimeTransactionEffect,
) -> (TransactionEffectState, bool) {
    effect_display_state_and_reverted(effect)
}

pub(in crate::api::gateway) fn approval_effect_outcomes(
    state: &GatewayState,
    principal_id: &str,
) -> std::collections::HashMap<String, (&'static str, &'static str)> {
    load_transaction_effect_store(state, principal_id)
        .ok()
        .map(|store| {
            store
                .effects
                .into_iter()
                .filter_map(|effect| {
                    let (effective_state, reverted) = effect_display_state_and_reverted(&effect);
                    effect_outcome_for_state(effective_state, reverted, effect.stale_nonce_retired)
                        .map(|outcome| (effect.approval_request_id, outcome))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(in crate::api::gateway) fn wallet_activity_outcome_for_effect(
    state: TransactionEffectState,
    reverted: bool,
    stale_nonce_retired: bool,
) -> Option<&'static str> {
    if reverted {
        return Some("reverted");
    }
    if stale_nonce_retired {
        return Some("expired");
    }
    match state {
        TransactionEffectState::Complete => Some("confirmed"),
        TransactionEffectState::Indeterminate => Some("unknown"),
        TransactionEffectState::ReceiptConfirmed
        | TransactionEffectState::CompletionPending
        | TransactionEffectState::BroadcastInFlight => Some("submitted"),
        TransactionEffectState::Signed => Some("approved"),
        TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending => None,
    }
}

pub(in crate::api::gateway) fn approval_wallet_activity_outcomes(
    state: &GatewayState,
    principal_id: &str,
) -> std::collections::HashMap<String, &'static str> {
    load_transaction_effect_store(state, principal_id)
        .ok()
        .map(|store| {
            store
                .effects
                .into_iter()
                .filter_map(|effect| {
                    let (effective_state, reverted) = effect_display_state_and_reverted(&effect);
                    wallet_activity_outcome_for_effect(
                        effective_state,
                        reverted,
                        effect.stale_nonce_retired,
                    )
                    .map(|outcome| (effect.approval_request_id, outcome))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(in crate::api::gateway) fn approval_transaction_hashes(
    state: &GatewayState,
    principal_id: &str,
) -> std::collections::HashMap<String, String> {
    load_transaction_effect_store(state, principal_id)
        .ok()
        .map(|store| {
            store
                .effects
                .into_iter()
                .filter_map(|effect| {
                    effect
                        .wallet_transaction_hash
                        .filter(|h| !h.trim().is_empty())
                        .map(|h| (effect.approval_request_id, h))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(in crate::api::gateway) struct NativeSendIntentMeta {
    pub(in crate::api::gateway) client_intent_id: String,
    pub(in crate::api::gateway) to: Option<String>,
    pub(in crate::api::gateway) value_hex: Option<String>,
    pub(in crate::api::gateway) network: String,
    pub(in crate::api::gateway) resume_send_available: bool,
}

pub(in crate::api::gateway) fn approval_native_send_intents(
    state: &GatewayState,
    principal_id: &str,
) -> std::collections::HashMap<String, NativeSendIntentMeta> {
    load_transaction_effect_store(state, principal_id)
        .ok()
        .map(|store| {
            store
                .effects
                .into_iter()
                .filter_map(|effect| {
                    if effect.source != NATIVE_TRANSACTION_SOURCE
                        || effect.stale_nonce_retired
                        || !matches!(
                            effect.state,
                            TransactionEffectState::Signed
                                | TransactionEffectState::BroadcastInFlight
                                | TransactionEffectState::Indeterminate
                                | TransactionEffectState::CompletionPending
                        )
                    {
                        return None;
                    }
                    let client_intent_id = effect
                        .request_binding
                        .pointer("/metadata/client_intent_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())?
                        .to_string();
                    let to = effect
                        .intent
                        .get("to")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    let value_hex = effect
                        .intent
                        .get("value")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    let resume_send_available = effect.state == TransactionEffectState::Signed
                        && effect.signed_transaction.is_some();
                    Some((
                        effect.approval_request_id,
                        NativeSendIntentMeta {
                            client_intent_id,
                            to,
                            value_hex,
                            network: effect.network,
                            resume_send_available,
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(in crate::api::gateway) fn approval_product_operations(
    state: &GatewayState,
    principal_id: &str,
) -> std::collections::HashMap<String, String> {
    load_transaction_effect_store(state, principal_id)
        .ok()
        .map(|store| {
            store
                .effects
                .into_iter()
                .filter_map(|effect| {
                    effect
                        .request_binding
                        .pointer("/metadata/product_operation")
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .map(|value| (effect.approval_request_id, value.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn reconstruct_creator_channel_request(
    effect: &RuntimeTransactionEffect,
) -> Option<RuntimeTransactionRequest> {
    let to = effect.intent.get("to").and_then(Value::as_str)?.to_string();
    let value = effect
        .intent
        .get("value")
        .and_then(Value::as_str)?
        .to_string();
    let data = effect
        .intent
        .get("data")
        .and_then(Value::as_str)?
        .to_string();
    let metadata = effect
        .request_binding
        .get("metadata")
        .cloned()
        .unwrap_or_else(|| json!({}));
    Some(RuntimeTransactionRequest {
        source: NATIVE_TRANSACTION_SOURCE,
        effect_id: effect.effect_id.clone(),
        request_sha256: effect.request_sha256.clone(),
        account_id: effect.account_id.clone(),
        address: effect.address.clone(),
        chain_namespace: effect.chain_namespace.clone(),
        network: effect.network.clone(),
        to,
        value,
        data,
        approval_reason: effect.approval_reason.clone(),
        metadata,
    })
}

/// Reconcile an in-flight or matching pending channel-creation effect across
/// opaque-sandbox iframe reloads (where the client `request_id` changes) and
/// upgrades.
///
/// - Committed or in-flight effects (`Signed`, `BroadcastInFlight`,
///   `ReceiptConfirmed`, `CompletionPending`, `Indeterminate`) and already
///   approved/completed Wallet requests are always reconciled so Runtime never
///   creates duplicate approvals or broadcasts.
/// - Still-pending approvals are reused only when both exact wei value and
///   disclosed `approval_reason` match the candidate terms. Changed or
///   undisclosed (pre-upgrade) fees return `Ok(None)` so Runtime requests fresh
///   consent bound to the newly disclosed terms.
pub(in crate::api::gateway) async fn find_reconcilable_creator_channel_request(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    candidate: &RuntimeTransactionRequest,
) -> Result<Option<RuntimeTransactionRequest>, (StatusCode, String)> {
    let principal_id = authority.verified_context().principal_id();
    let store = match load_transaction_effect_store(state, principal_id) {
        Ok(store) => store,
        Err((StatusCode::NOT_FOUND, _)) => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut matches = store
        .effects
        .into_iter()
        .filter(|effect| {
            effect.source == NATIVE_TRANSACTION_SOURCE
                && effect
                    .request_binding
                    .pointer("/metadata/product_operation")
                    .and_then(Value::as_str)
                    == Some("protected_content_channel_create")
                && effect.account_id == candidate.account_id
                && effect.address.eq_ignore_ascii_case(&candidate.address)
                && effect.chain_namespace == candidate.chain_namespace
                && effect.network == candidate.network
                && effect
                    .intent
                    .get("to")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case(&candidate.to))
                && effect
                    .intent
                    .get("data")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case(&candidate.data))
                && !effect.stale_nonce_retired
                && effect.mined_receipt_status() != Some("0x0")
                && effect.state != TransactionEffectState::Complete
        })
        .collect::<Vec<_>>();
    if matches.is_empty() {
        return Ok(None);
    }
    matches.sort_by(|a, b| (b.updated_at, b.created_at).cmp(&(a.updated_at, a.created_at)));

    // Priority 1: committed or in-flight attempts always reconcile unchanged.
    if let Some(in_flight) = matches.iter().find(|effect| {
        matches!(
            effect.state,
            TransactionEffectState::Signed
                | TransactionEffectState::BroadcastInFlight
                | TransactionEffectState::ReceiptConfirmed
                | TransactionEffectState::CompletionPending
                | TransactionEffectState::Indeterminate
        )
    }) {
        return Ok(reconstruct_creator_channel_request(in_flight));
    }

    // Priority 2: Prepared / ApprovalPending checked against live Wallet status.
    let pending_effects = matches
        .iter()
        .filter(|effect| {
            matches!(
                effect.state,
                TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending
            )
        })
        .collect::<Vec<_>>();
    if pending_effects.is_empty() {
        return Ok(None);
    }
    let approvals = runtime_wallet_data(
        state,
        authority,
        WalletProviderOperationV2::ListApprovals {
            include_resolved: true,
        },
    )
    .await
    .map_err(wallet_unavailable)?;
    let approval_list = approvals
        .get("approval_requests")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Wallet approval store returned an invalid approvals list".to_string(),
            )
        })?;
    let candidate_wei = super::gateway_provider_proxy::format_hex_token_amount(&candidate.value, 0);
    let mut pending_match = None;
    for effect in pending_effects {
        let approval = approval_list.iter().find(|a| {
            a.get("request_id").and_then(Value::as_str) == Some(&effect.approval_request_id)
        });
        // A connector may still return a result after its window expires.
        // Reconcile it before considering any unanswered request after reload.
        if approval.is_some_and(expired_connector_handoff) {
            return Ok(reconstruct_creator_channel_request(effect));
        }
        let approval_status = approval.and_then(|a| a.get("status").and_then(Value::as_str));
        match approval_status {
            Some("rejected") | Some("declined") | Some("expired") => continue,
            Some("approved") | Some("completed") => {
                return Ok(reconstruct_creator_channel_request(effect));
            }
            Some("pending") | None => {
                if approval_status.is_none() && effect.state != TransactionEffectState::Prepared {
                    continue;
                }
                let stored_wei = effect
                    .intent
                    .get("value")
                    .and_then(Value::as_str)
                    .and_then(|v| super::gateway_provider_proxy::format_hex_token_amount(v, 0));
                if candidate_wei.is_some()
                    && stored_wei == candidate_wei
                    && effect.approval_reason == candidate.approval_reason
                {
                    pending_match.get_or_insert(effect);
                }
            }
            Some(_) => continue,
        }
    }
    Ok(pending_match.and_then(reconstruct_creator_channel_request))
}

/// A wallet approval that will never complete. Callers that poll for
/// completion match on these to stop waiting, so they are constants rather
/// than literals repeated at each end.
pub(in crate::api::gateway) const TRANSACTION_APPROVAL_REJECTED: &str =
    "transaction approval was rejected";
pub(in crate::api::gateway) const TRANSACTION_APPROVAL_EXPIRED: &str =
    "transaction approval expired";
pub(in crate::api::gateway) const TRANSACTION_APPROVAL_HANDOFF_EXPIRED: &str =
    crate::protected_content_runtime::RUNTIME_CUSTODY_APPROVAL_HANDOFF_EXPIRED_MESSAGE;
pub(in crate::api::gateway) const TRANSACTION_APPROVAL_NOT_VISIBLE: &str =
    "Wallet cannot confirm this request here. Check Wallet in the original session or check again after the approval window closes.";
pub(in crate::api::gateway) const TRANSACTION_PURCHASE_OUTCOME_UNKNOWN: &str =
    "the dispatched purchase request has no external wallet outcome";
pub(in crate::api::gateway) const TRANSACTION_EFFECT_CANNOT_LAND: &str =
    "signed transaction nonce was already consumed on chain; Runtime will not rebroadcast this transaction";

pub(super) fn expired_connector_handoff(approval: &Value) -> bool {
    approval.get("status").and_then(Value::as_str) == Some("expired")
        && approval
            .get("connector_id")
            .and_then(Value::as_str)
            .is_some()
        && approval
            .get("approved_at")
            .is_some_and(|value| !value.is_null())
}

pub(in crate::api::gateway) const NATIVE_TRANSACTION_SOURCE: &str = "native_wallet";
pub(in crate::api::gateway) const BROWSER_TRANSACTION_SOURCE: &str = "browser_wallet";

#[derive(Debug, Clone)]
pub(in crate::api::gateway) struct RuntimeTransactionRequest {
    pub(in crate::api::gateway) source: &'static str,
    pub(in crate::api::gateway) effect_id: String,
    pub(in crate::api::gateway) request_sha256: String,
    pub(in crate::api::gateway) account_id: String,
    pub(in crate::api::gateway) address: String,
    pub(in crate::api::gateway) chain_namespace: String,
    pub(in crate::api::gateway) network: String,
    pub(in crate::api::gateway) to: String,
    pub(in crate::api::gateway) value: String,
    pub(in crate::api::gateway) data: String,
    pub(in crate::api::gateway) approval_reason: String,
    pub(in crate::api::gateway) metadata: Value,
}

#[derive(Debug, Clone)]
pub(in crate::api::gateway) struct RuntimeTransactionApproval {
    pub(in crate::api::gateway) effect_id: String,
    pub(in crate::api::gateway) approval_request: Value,
}

pub(in crate::api::gateway) struct RuntimeManagedTransactionApproval<'a> {
    pub(in crate::api::gateway) context: &'a HomeLaunchTokenContext,
    pub(in crate::api::gateway) reason: &'a str,
    pub(in crate::api::gateway) capsule_id: &'static str,
}

#[allow(clippy::enum_variant_names)]
pub(in crate::api::gateway) enum RuntimeTransactionLookup<'a> {
    EffectId(&'a str),
    NativeSendIntentEffectId(&'a str),
    ApprovalId(&'a str),
}

#[derive(Debug, Clone)]
pub(in crate::api::gateway) struct RuntimeTransactionCompletion {
    pub(in crate::api::gateway) effect_id: String,
    pub(in crate::api::gateway) approval_request_id: String,
    pub(in crate::api::gateway) transaction_hash: String,
    pub(in crate::api::gateway) approval_request: Value,
    pub(in crate::api::gateway) validated_chain_outcome: Option<ValidatedChainOutcomeV1>,
    pub(in crate::api::gateway) signed_result: Option<Value>,
    pub(in crate::api::gateway) receipt: Option<Value>,
    pub(in crate::api::gateway) completion_pending: bool,
    pub(in crate::api::gateway) awaiting_broadcast: bool,
    pub(in crate::api::gateway) indeterminate: bool,
    pub(in crate::api::gateway) resume_send_available: bool,
    pub(in crate::api::gateway) send_to: Option<String>,
    pub(in crate::api::gateway) send_value_hex: Option<String>,
    pub(in crate::api::gateway) network: String,
    pub(in crate::api::gateway) chain_namespace: String,
    pub(in crate::api::gateway) completion_error: Option<String>,
    pub(in crate::api::gateway) already_confirmed: bool,
    pub(in crate::api::gateway) externally_completed: bool,
}

pub(in crate::api::gateway) fn runtime_transaction_request_sha256(
    value: &Value,
) -> anyhow::Result<String> {
    let canonical = canonical_json(value.clone());
    let bytes = serde_json::to_vec(&canonical)?;
    if bytes.len() > MAX_TRANSACTION_INTENT_BYTES {
        anyhow::bail!("transaction request exceeds its bounded size");
    }
    Ok(hex::encode(Sha256::digest(bytes)))
}

pub(in crate::api::gateway) fn runtime_transaction_effect_id(
    source: &str,
    authority: &RuntimeWalletAuthority,
    stable_binding: &Value,
) -> anyhow::Result<String> {
    if !matches!(
        source,
        NATIVE_TRANSACTION_SOURCE | BROWSER_TRANSACTION_SOURCE
    ) {
        anyhow::bail!("unsupported transaction effect source");
    }
    let authority = transaction_authority(authority);
    let digest = runtime_transaction_request_sha256(&json!({
        "domain": "elastos.runtime.transaction-effect/v1",
        "source": source,
        "authority": authority,
        "stable_binding": stable_binding,
    }))?;
    Ok(format!("transaction-effect:sha256:{digest}"))
}

pub(in crate::api::gateway) fn native_send_intent_effect_id(
    principal_id: &str,
    client_intent_id: &str,
) -> anyhow::Result<String> {
    if !valid_bounded_text(principal_id, 256) || !valid_bounded_text(client_intent_id, 64) {
        anyhow::bail!("invalid native send intent binding");
    }
    let digest = runtime_transaction_request_sha256(&json!({
        "domain": "elastos.wallet.native-send-intent/v1",
        "source": NATIVE_TRANSACTION_SOURCE,
        "principal_id": principal_id,
        "client_intent_id": client_intent_id,
    }))?;
    Ok(format!("transaction-effect:sha256:{digest}"))
}

#[allow(clippy::too_many_arguments)]
pub(in crate::api::gateway) fn find_matching_native_send_intent(
    state: &GatewayState,
    principal_id: &str,
    effect_id: &str,
    account_id: &str,
    chain_namespace: &str,
    network: &str,
    to: &str,
    value: &str,
) -> Result<Option<String>, (StatusCode, String)> {
    let store = load_transaction_effect_store(state, principal_id)?;
    let Some(existing) = store
        .effects
        .into_iter()
        .find(|effect| effect.effect_id == effect_id)
    else {
        return Ok(None);
    };
    let existing_to = existing.intent.get("to").and_then(Value::as_str);
    let existing_value = existing.intent.get("value").and_then(Value::as_str);
    let existing_data = existing.intent.get("data").and_then(Value::as_str);
    if existing.source != NATIVE_TRANSACTION_SOURCE
        || existing.account_id != account_id
        || existing.chain_namespace != chain_namespace
        || existing.network != network
        || !existing_to.is_some_and(|v| v.eq_ignore_ascii_case(to))
        || existing_value != Some(value)
        || existing_data != Some("0x")
    {
        return Err((
            StatusCode::CONFLICT,
            "Send intent identifier was reused with different transaction details".to_string(),
        ));
    }
    Ok(Some(existing.effect_id))
}

pub(in crate::api::gateway) fn exact_runtime_transaction_effect_id(
    source: &str,
    principal_id: &str,
    request_sha256: &str,
    request_binding: &Value,
) -> anyhow::Result<String> {
    if !matches!(
        source,
        NATIVE_TRANSACTION_SOURCE | BROWSER_TRANSACTION_SOURCE
    ) {
        anyhow::bail!("unsupported transaction effect source");
    }
    if !valid_bounded_text(principal_id, 256) || !valid_sha256(request_sha256) {
        anyhow::bail!("invalid exact transaction effect binding");
    }
    let digest = runtime_transaction_request_sha256(&json!({
        "domain": "elastos.runtime.exact-transaction-effect/v1",
        "source": source,
        "principal_id": principal_id,
        "request_sha256": request_sha256,
        "request_binding": request_binding,
    }))?;
    Ok(format!("transaction-effect:sha256:{digest}"))
}

fn bind_transaction_intent_runtime_context(
    intent: &mut Value,
    request: &RuntimeTransactionRequest,
    authority: &RuntimeWalletAuthority,
    include_metadata: bool,
) -> anyhow::Result<()> {
    let Some(intent_object) = intent.as_object_mut() else {
        anyhow::bail!("transaction intent must be a JSON object");
    };
    if include_metadata {
        if let Some(metadata) = request.metadata.as_object() {
            for (key, value) in metadata {
                intent_object.insert(key.clone(), value.clone());
            }
        }
    }
    intent_object.insert(
        "principal_id".to_string(),
        json!(authority.verified_context().principal_id()),
    );
    intent_object.insert(
        "session_id".to_string(),
        json!(authority.verified_context().session_id()),
    );
    intent_object.insert("effect_id".to_string(), json!(request.effect_id.as_str()));
    intent_object.insert("source".to_string(), json!(request.source));
    intent_object.insert(
        "request_sha256".to_string(),
        json!(request.request_sha256.as_str()),
    );
    intent_object.insert("account_id".to_string(), json!(request.account_id.as_str()));
    intent_object.insert(
        "chain_namespace".to_string(),
        json!(request.chain_namespace.as_str()),
    );
    intent_object.insert(
        "proof_binding_id".to_string(),
        json!(authority.verified_context().proof_binding_id()),
    );
    intent_object.insert(
        "grant_id".to_string(),
        json!(authority.verified_context().grant_id()),
    );
    intent_object.insert(
        "launch_id".to_string(),
        json!(authority.verified_context().launch_id()),
    );
    intent_object.insert(
        "requested_by_actor".to_string(),
        json!(authority.verified_context().actor()),
    );
    intent_object
        .entry("method".to_string())
        .or_insert_with(|| {
            json!(if request.source == NATIVE_TRANSACTION_SOURCE {
                "wallet_send"
            } else {
                "eth_sendTransaction"
            })
        });
    Ok(())
}

fn rebind_prepared_exact_effect(
    effect: &mut RuntimeTransactionEffect,
    authority: &RuntimeWalletAuthority,
    request: &RuntimeTransactionRequest,
) -> anyhow::Result<()> {
    effect.authority = transaction_authority(authority);
    bind_transaction_intent_runtime_context(&mut effect.intent, request, authority, false)?;
    effect.wallet_request_sha256 = wallet_operation_request_sha256(
        authority,
        &effect.approval_request_id,
        transaction_approval_operation(effect),
    )?;
    effect.updated_at = now_ts();
    effect.validate(authority.verified_context().principal_id())
}

async fn exact_wallet_approval_by_id(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    approval_request_id: &str,
) -> Result<Option<Value>, (StatusCode, String)> {
    let data = runtime_wallet_data(
        state,
        authority,
        WalletProviderOperationV2::ListApprovals {
            include_resolved: true,
        },
    )
    .await
    .map_err(wallet_unavailable)?;
    let approvals = data
        .get("approval_requests")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Wallet approval store returned an invalid approvals list".to_string(),
            )
        })?;
    let mut matched = None;
    for approval in approvals {
        if !approval.is_object() {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "Wallet approval store returned a malformed approval entry".to_string(),
            ));
        }
        if approval.get("request_id").and_then(Value::as_str) == Some(approval_request_id) {
            if matched.is_some() {
                return Err((
                    StatusCode::CONFLICT,
                    "Wallet approval store returned duplicate exact approval identities"
                        .to_string(),
                ));
            }
            matched = Some(approval.clone());
        }
    }
    Ok(matched)
}

/// What became of one raised transaction, for a caller deciding whether the
/// attempt behind it may be forgotten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::api::gateway) enum RuntimeTransactionEffectProgress {
    /// The Wallet approval is out and unanswered.
    AwaitingApproval,
    /// The approval expired or was declined, and nothing was signed.
    ClosedWithoutSignature,
    /// Local handoff authority ended; the external wallet may have sent it.
    HandoffExpired,
    /// Signed or sent, or approved in the Wallet; a transaction may exist.
    Signed,
    /// The transaction has a receipt.
    Mined,
    /// The exact creator mint reverted in a finalized block.
    FinalizedCreatorRevert,
    /// The signed managed nonce was already spent on finalized chain without landing this tx.
    StaleNonceRetired,
    /// Not completed, and the approval went to this external connector, which
    /// signs and broadcasts outside the Wallet: nothing the Wallet says about
    /// it proves nothing was sent.
    InConnector(String),
    /// The store or the Wallet holds no record of it. Never read as closed.
    Unknown,
}

/// Read what the effect store and the Wallet say about one effect.
///
/// A closed approval requires a store with no signature and a Wallet that
/// reports expiry or decline. A finalized revert or stale-nonce retirement
/// uses its own recorded verdict. Everything uncertain may still land.
pub(in crate::api::gateway) async fn runtime_transaction_effect_progress(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    effect_id: &str,
) -> Result<RuntimeTransactionEffectProgress, (StatusCode, String)> {
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let store = load_transaction_effect_store(state, principal_id)?;
    let Some(effect) = store
        .effects
        .iter()
        .find(|effect| effect.effect_id == effect_id)
    else {
        return Ok(RuntimeTransactionEffectProgress::Unknown);
    };
    if effect.finalized_creator_revert {
        return Ok(RuntimeTransactionEffectProgress::FinalizedCreatorRevert);
    }
    if effect.stale_nonce_retired {
        return Ok(RuntimeTransactionEffectProgress::StaleNonceRetired);
    }
    if effect.has_fee_replacement()
        || effect.receipt.as_ref().is_some_and(|receipt| {
            !effect.allows_external_fee_recovery()
                || effect
                    .product_transaction()
                    .is_ok_and(|(hash, _)| reconcile::managed_receipt_looks_mined(receipt, hash))
        })
    {
        return Ok(RuntimeTransactionEffectProgress::Mined);
    }
    if !effect.produced_nothing() {
        return Ok(RuntimeTransactionEffectProgress::Signed);
    }
    let approval =
        exact_wallet_approval_by_id(state, authority, &effect.approval_request_id).await?;
    if approval.as_ref().is_some_and(expired_connector_handoff) {
        return Ok(RuntimeTransactionEffectProgress::HandoffExpired);
    }
    let connector = approval
        .as_ref()
        .and_then(|approval| approval.get("connector_id"))
        .and_then(Value::as_str)
        .filter(|connector| !connector.is_empty());
    let status = approval
        .as_ref()
        .and_then(|approval| approval.get("status"))
        .and_then(Value::as_str);
    Ok(match (status, connector) {
        (Some("pending" | "approved" | "expired" | "rejected"), Some(connector)) => {
            RuntimeTransactionEffectProgress::InConnector(connector.to_string())
        }
        (Some("expired" | "rejected"), None) => {
            RuntimeTransactionEffectProgress::ClosedWithoutSignature
        }
        (Some("pending"), None) => RuntimeTransactionEffectProgress::AwaitingApproval,
        (Some(_), _) => RuntimeTransactionEffectProgress::Signed,
        (None, _) => RuntimeTransactionEffectProgress::Unknown,
    })
}

/// Strictly observational snapshot of one effect's state, recorded tx hash,
/// and mined receipt status (`"0x1"` or `"0x0"`). Never broadcasts or mutates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::api::gateway) struct RuntimeTransactionEffectSnapshot {
    pub(in crate::api::gateway) progress: RuntimeTransactionEffectProgress,
    pub(in crate::api::gateway) state: Option<TransactionEffectState>,
    pub(in crate::api::gateway) tx_hash: Option<String>,
    pub(in crate::api::gateway) mined_status: Option<String>,
    pub(in crate::api::gateway) has_verified_broadcast: bool,
}

pub(in crate::api::gateway) async fn runtime_transaction_effect_snapshot(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    effect_id: &str,
) -> Result<RuntimeTransactionEffectSnapshot, (StatusCode, String)> {
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let store = load_transaction_effect_store(state, principal_id)?;
    let Some(effect) = store
        .effects
        .iter()
        .find(|effect| effect.effect_id == effect_id)
    else {
        return Ok(RuntimeTransactionEffectSnapshot {
            progress: RuntimeTransactionEffectProgress::Unknown,
            state: None,
            tx_hash: None,
            mined_status: None,
            has_verified_broadcast: false,
        });
    };
    let tx_hash = effect
        .product_transaction()
        .ok()
        .map(|(h, _)| h.to_string())
        .or_else(|| effect.wallet_transaction_hash.clone());
    let mined_status = effect.mined_receipt_status().map(ToString::to_string);
    let has_verified_broadcast = effect.has_verified_broadcast_submission();
    let progress = if effect.finalized_creator_revert {
        RuntimeTransactionEffectProgress::FinalizedCreatorRevert
    } else if effect.stale_nonce_retired {
        RuntimeTransactionEffectProgress::StaleNonceRetired
    } else if effect.has_fee_replacement()
        || effect.receipt.as_ref().is_some_and(|receipt| {
            !effect.allows_external_fee_recovery()
                || effect
                    .product_transaction()
                    .is_ok_and(|(hash, _)| reconcile::managed_receipt_looks_mined(receipt, hash))
        })
    {
        RuntimeTransactionEffectProgress::Mined
    } else if !effect.produced_nothing() {
        RuntimeTransactionEffectProgress::Signed
    } else {
        let approval =
            exact_wallet_approval_by_id(state, authority, &effect.approval_request_id).await?;
        if approval.as_ref().is_some_and(expired_connector_handoff) {
            RuntimeTransactionEffectProgress::HandoffExpired
        } else {
            let connector = approval
                .as_ref()
                .and_then(|approval| approval.get("connector_id"))
                .and_then(Value::as_str)
                .filter(|connector| !connector.is_empty());
            let status = approval
                .as_ref()
                .and_then(|approval| approval.get("status"))
                .and_then(Value::as_str);
            match (status, connector) {
                (Some("pending" | "approved" | "expired" | "rejected"), Some(connector)) => {
                    RuntimeTransactionEffectProgress::InConnector(connector.to_string())
                }
                (Some("expired" | "rejected"), None) => {
                    RuntimeTransactionEffectProgress::ClosedWithoutSignature
                }
                (Some("pending"), None) => RuntimeTransactionEffectProgress::AwaitingApproval,
                (Some(_), _) => RuntimeTransactionEffectProgress::Signed,
                (None, _) => RuntimeTransactionEffectProgress::Unknown,
            }
        }
    };
    Ok(RuntimeTransactionEffectSnapshot {
        progress,
        state: Some(effect.state),
        tx_hash,
        mined_status,
        has_verified_broadcast,
    })
}

/// Record the chain provider's corroborated finality verdict for a reverted
/// creator mint so Start over unlocks cleanly while keeping audit/receipt history.
pub(in crate::api::gateway) async fn record_finalized_creator_revert(
    state: &GatewayState,
    principal_id: &str,
    effect_id: &str,
    hash: &str,
) -> anyhow::Result<()> {
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let mut store = load_transaction_effect_store(state, principal_id)
        .map_err(|(_, message)| anyhow::anyhow!(message))?;
    let effect = store
        .effects
        .iter_mut()
        .find(|effect| effect.effect_id == effect_id)
        .ok_or_else(|| anyhow::anyhow!("creator mint effect is unavailable"))?;
    anyhow::ensure!(
        effect.is_creator_mint()
            && effect.receipt.is_some()
            && effect.required_wallet_hash()?.eq_ignore_ascii_case(hash),
        "finalized revert does not match the original creator mint effect"
    );
    effect.finalized_creator_revert = true;
    save_transaction_effect_store(state, &store).map_err(|(_, message)| anyhow::anyhow!(message))
}

/// Close an exact managed purchase approval whose offer changed. Wallet
/// serializes rejection and signing, and commits the first operation before
/// responding. An unsigned managed request can also expire before rejection.
pub(in crate::api::gateway) async fn close_unsigned_market_purchase_approval(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    stage: &crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord,
) -> Result<bool, (StatusCode, String)> {
    let caller = authority.verified_context();
    let principal_id = caller.principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let store = load_transaction_effect_store(state, principal_id)?;
    let Some(effect) = store.effects.iter().find(|effect| {
        effect.effect_id == stage.effect_id
            && effect.approval_request_id == stage.approval_request_id
            && effect.request_sha256 == stage.request_sha256
    }) else {
        return Ok(false);
    };
    let operation = match stage.stage.as_str() {
        "approval" => "protected_content_purchase_approval",
        "buy" => "protected_content_purchase_buy",
        _ => return Ok(false),
    };
    if !effect.produced_nothing()
        || effect.authority.actor != caller.actor()
        || effect.authority.session_id != caller.session_id()
        || effect
            .request_binding
            .pointer("/metadata/product_operation")
            .and_then(Value::as_str)
            != Some(operation)
        || effect
            .request_binding
            .pointer("/metadata/asset_uri")
            .and_then(Value::as_str)
            .is_none()
    {
        return Ok(false);
    }
    let Some(approval) =
        exact_wallet_approval_by_id(state, authority, &effect.approval_request_id).await?
    else {
        return Ok(false);
    };
    let is_unsigned_managed = |approval: &Value| {
        approval.get("connector_id").is_none_or(Value::is_null)
            && approval.get("approved_at").is_none_or(Value::is_null)
            && approval.get("signed_result").is_none_or(Value::is_null)
            && approval.get("proof_type").and_then(Value::as_str) == Some("managed_evm")
    };
    validate_approval_snapshot(effect, authority, &approval)?;
    if !is_unsigned_managed(&approval) {
        return Ok(false);
    }
    match approval.get("status").and_then(Value::as_str) {
        Some("rejected" | "expired") => return Ok(true),
        Some("pending") => {}
        _ => return Ok(false),
    }
    let answer = runtime_wallet_data(
        state,
        authority,
        WalletProviderOperationV2::RejectApproval {
            request_id: effect.approval_request_id.clone(),
            reason: "The Marketplace offer changed before approval".to_string(),
        },
    )
    .await;
    let rejected = match answer {
        Ok(data) => data.get("approval_request").cloned(),
        Err(_) => {
            exact_wallet_approval_by_id(state, authority, &effect.approval_request_id).await?
        }
    };
    let Some(rejected) = rejected else {
        return Ok(false);
    };
    validate_approval_snapshot(effect, authority, &rejected)?;
    Ok(matches!(
        rejected.get("status").and_then(Value::as_str),
        Some("rejected" | "expired")
    ) && is_unsigned_managed(&rejected))
}

pub(in crate::api::gateway) async fn runtime_transaction_effect_approval_lapsed(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    effect_id: &str,
) -> Result<bool, (StatusCode, String)> {
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let store = load_transaction_effect_store(state, principal_id)?;
    let Some(effect) = store
        .effects
        .iter()
        .find(|effect| effect.effect_id == effect_id)
    else {
        return Ok(false);
    };
    if !effect.produced_nothing() {
        return Ok(false);
    }
    let approval =
        exact_wallet_approval_by_id(state, authority, &effect.approval_request_id).await?;
    Ok(approval
        .as_ref()
        .filter(|approval| !expired_connector_handoff(approval))
        .and_then(|approval| approval.get("status"))
        .and_then(Value::as_str)
        == Some("expired"))
}

pub(in crate::api::gateway) async fn ensure_exact_runtime_transaction_approval(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    request: RuntimeTransactionRequest,
) -> Result<RuntimeTransactionApproval, (StatusCode, String)> {
    validate_transaction_request(authority, &request)?;
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let mut store = load_transaction_effect_store(state, principal_id)?;
    let request_binding = transaction_request_binding(&request);
    let authority_binding = transaction_authority(authority);
    let expected_effect_id = exact_runtime_transaction_effect_id(
        request.source,
        principal_id,
        &request.request_sha256,
        &request_binding,
    )
    .map_err(internal_error)?;
    if request.effect_id != expected_effect_id {
        return Err((
            StatusCode::CONFLICT,
            "exact Runtime transaction effect identity does not match the verified principal and request binding".to_string(),
        ));
    }
    let expected_approval_request_id = wallet_request_id(&request.effect_id, "approval");
    let now = now_ts();

    let existing_effect = if let Some(index) = store
        .effects
        .iter()
        .position(|effect| effect.effect_id == request.effect_id)
    {
        let effect = &store.effects[index];
        if effect.approval_request_id != expected_approval_request_id
            || effect.source != request.source
            || effect.authority.principal_id != authority_binding.principal_id
            || effect.request_sha256 != request.request_sha256
            || effect.request_binding != request_binding
            || effect.account_id != request.account_id
            || !effect.address.eq_ignore_ascii_case(&request.address)
            || effect.chain_namespace != request.chain_namespace
            || effect.network != request.network
        {
            return Err((
                StatusCode::CONFLICT,
                "exact Runtime transaction effect identity was reused with substituted bindings"
                    .to_string(),
            ));
        }
        true
    } else {
        let mut intent = prepare_chain_transaction(state, &request, authority).await?;
        bind_transaction_intent_runtime_context(&mut intent, &request, authority, true)
            .map_err(internal_error)?;
        let mut effect = RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id: request.effect_id.clone(),
            source: request.source.to_string(),
            authority: authority_binding,
            request_sha256: request.request_sha256.clone(),
            request_binding,
            approval_request_id: expected_approval_request_id.clone(),
            wallet_request_sha256: String::new(),
            approval_expires_at: now.saturating_add(WALLET_APPROVAL_REQUEST_TTL_SECS),
            approval_reason: request.approval_reason.clone(),
            account_id: request.account_id.clone(),
            address: request.address.clone(),
            chain_namespace: request.chain_namespace.clone(),
            network: request.network.clone(),
            intent,
            state: TransactionEffectState::Prepared,
            approval_snapshot: None,
            signed_transaction: None,
            wallet_binding: None,
            wallet_transaction_hash: None,
            signed_result: None,
            receipt: None,
            external_fee_recovery: None,
            requested_audit_completed: false,
            projection_completed: false,
            completion_audit_completed: false,
            completion_error: None,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: now,
            updated_at: now,
        };
        effect.wallet_request_sha256 = wallet_operation_request_sha256(
            authority,
            &effect.approval_request_id,
            transaction_approval_operation(&effect),
        )
        .map_err(internal_error)?;
        effect.validate(principal_id).map_err(internal_error)?;
        store.prepare_capacity().map_err(conflict_error)?;
        if store
            .effects
            .iter()
            .any(|effect| effect.approval_request_id == expected_approval_request_id)
        {
            return Err((
                StatusCode::CONFLICT,
                "exact Runtime transaction approval identity was reused with substituted bindings"
                    .to_string(),
            ));
        }
        store.effects.push(effect);
        save_transaction_effect_store(state, &store)?;
        false
    };
    let effect_index = store
        .effects
        .iter()
        .position(|effect| effect.effect_id == request.effect_id)
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "exact Runtime transaction effect disappeared during approval recovery".to_string(),
            )
        })?;

    let approval = if existing_effect {
        ensure_requested_transaction_audit(state, &mut store, effect_index)?;
        match exact_wallet_approval_by_id(
            state,
            authority,
            &store.effects[effect_index].approval_request_id,
        )
        .await?
        {
            Some(approval) => {
                let effect = &store.effects[effect_index];
                validate_approval_snapshot(effect, authority, &approval)?;
                let lapsed = approval.get("status").and_then(Value::as_str) == Some("expired");
                if effect.produced_nothing() && expired_connector_handoff(&approval) {
                    return Err((
                        StatusCode::CONFLICT,
                        TRANSACTION_APPROVAL_HANDOFF_EXPIRED.to_string(),
                    ));
                }
                if lapsed && effect.produced_nothing() {
                    if transaction_authority(authority) != effect.authority {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            TRANSACTION_APPROVAL_EXPIRED.to_string(),
                        ));
                    }
                    let effect = &mut store.effects[effect_index];
                    effect.approval_expires_at =
                        now_ts().saturating_add(WALLET_APPROVAL_REQUEST_TTL_SECS);
                    effect.approval_snapshot = None;
                    effect.state = TransactionEffectState::Prepared;
                    rebind_prepared_exact_effect(effect, authority, &request)
                        .map_err(internal_error)?;
                    save_transaction_effect_store(state, &store)?;
                    ensure_effect_wallet_approval(state, authority, &mut store, effect_index)
                        .await?
                } else {
                    let effect = &mut store.effects[effect_index];
                    effect.approval_snapshot = Some(approval.clone());
                    if effect.state == TransactionEffectState::Prepared {
                        effect.state = TransactionEffectState::ApprovalPending;
                    }
                    effect.updated_at = now_ts();
                    save_transaction_effect_store(state, &store)?;
                    approval
                }
            }
            None => {
                let effect = &mut store.effects[effect_index];
                if effect.approval_snapshot.is_some() {
                    // Wallet hides pending approvals from other sessions. The
                    // original session may still approve. Only a matching Wallet
                    // response above can establish expiry.
                    if effect.produced_nothing()
                        && effect.authority.session_id != authority.verified_context().session_id()
                    {
                        return Err((
                            StatusCode::CONFLICT,
                            TRANSACTION_APPROVAL_NOT_VISIBLE.to_string(),
                        ));
                    }
                    return Err((
                        StatusCode::SERVICE_UNAVAILABLE,
                        "exact Runtime transaction approval is missing from the Wallet approval store"
                            .to_string(),
                    ));
                }
                if effect.state != TransactionEffectState::Prepared {
                    return Err((
                        StatusCode::CONFLICT,
                        "exact Runtime transaction approval cannot be recreated after durable progression beyond the prepared state"
                            .to_string(),
                    ));
                }
                if effect.approval_expires_at <= now_ts() {
                    return Err((
                        StatusCode::CONFLICT,
                        "exact Runtime transaction approval expired before durable recovery"
                            .to_string(),
                    ));
                }
                rebind_prepared_exact_effect(effect, authority, &request)
                    .map_err(internal_error)?;
                save_transaction_effect_store(state, &store)?;
                ensure_effect_wallet_approval(state, authority, &mut store, effect_index).await?
            }
        }
    } else {
        ensure_effect_wallet_approval(state, authority, &mut store, effect_index).await?
    };
    Ok(RuntimeTransactionApproval {
        effect_id: request.effect_id,
        approval_request: approval,
    })
}

pub(in crate::api::gateway) async fn ensure_runtime_transaction_approval(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    request: RuntimeTransactionRequest,
) -> Result<RuntimeTransactionApproval, (StatusCode, String)> {
    validate_transaction_request(authority, &request)?;
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let mut store = load_transaction_effect_store(state, principal_id)?;
    let request_binding = transaction_request_binding(&request);
    let authority_binding = transaction_authority(authority);
    let now = now_ts();

    let effect_index = if let Some(index) = store
        .effects
        .iter()
        .position(|effect| effect.effect_id == request.effect_id)
    {
        let effect = &store.effects[index];
        if effect.source != request.source
            || effect.authority != authority_binding
            || effect.request_sha256 != request.request_sha256
            || effect.request_binding != request_binding
            || effect.account_id != request.account_id
            || !effect.address.eq_ignore_ascii_case(&request.address)
            || effect.chain_namespace != request.chain_namespace
            || effect.network != request.network
        {
            return Err((
                StatusCode::CONFLICT,
                "transaction effect identity was reused with substituted bindings".to_string(),
            ));
        }
        index
    } else {
        let mut intent = prepare_chain_transaction(state, &request, authority).await?;
        bind_transaction_intent_runtime_context(&mut intent, &request, authority, true)
            .map_err(internal_error)?;
        let approval_request_id = wallet_request_id(&request.effect_id, "approval");
        let mut effect = RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id: request.effect_id.clone(),
            source: request.source.to_string(),
            authority: authority_binding,
            request_sha256: request.request_sha256.clone(),
            request_binding,
            approval_request_id,
            wallet_request_sha256: String::new(),
            approval_expires_at: now.saturating_add(WALLET_APPROVAL_REQUEST_TTL_SECS),
            approval_reason: request.approval_reason.clone(),
            account_id: request.account_id.clone(),
            address: request.address.clone(),
            chain_namespace: request.chain_namespace.clone(),
            network: request.network.clone(),
            intent,
            state: TransactionEffectState::Prepared,
            approval_snapshot: None,
            signed_transaction: None,
            wallet_binding: None,
            wallet_transaction_hash: None,
            signed_result: None,
            receipt: None,
            external_fee_recovery: None,
            requested_audit_completed: false,
            projection_completed: false,
            completion_audit_completed: false,
            completion_error: None,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: now,
            updated_at: now,
        };
        let approval_operation = transaction_approval_operation(&effect);
        effect.wallet_request_sha256 = wallet_operation_request_sha256(
            authority,
            &effect.approval_request_id,
            approval_operation,
        )
        .map_err(internal_error)?;
        effect.validate(principal_id).map_err(internal_error)?;
        store.prepare_capacity().map_err(conflict_error)?;
        store.effects.push(effect);
        save_transaction_effect_store(state, &store)?;
        store.effects.len() - 1
    };

    let approval =
        ensure_effect_wallet_approval(state, authority, &mut store, effect_index).await?;
    Ok(RuntimeTransactionApproval {
        effect_id: request.effect_id,
        approval_request: approval,
    })
}

pub(in crate::api::gateway) async fn resume_runtime_native_transaction_approval(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    effect_id: &str,
    step_up_id: &str,
    request_sha256: &str,
) -> Result<RuntimeTransactionApproval, (StatusCode, String)> {
    if !valid_bounded_text(step_up_id, 256) || !valid_sha256(request_sha256) {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid recovered transaction step-up identity".to_string(),
        ));
    }
    let stable_binding = json!({
        "step_up_id": step_up_id,
        "request_sha256": request_sha256,
    });
    let expected_effect_id =
        runtime_transaction_effect_id(NATIVE_TRANSACTION_SOURCE, authority, &stable_binding)
            .map_err(internal_error)?;
    if expected_effect_id != effect_id {
        return Err((
            StatusCode::CONFLICT,
            "recovered transaction step-up identity does not match its effect".to_string(),
        ));
    }

    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let mut store = load_transaction_effect_store(state, principal_id)?;
    let effect_index = store
        .effects
        .iter()
        .position(|effect| effect.effect_id == effect_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "recovered transaction step-up has no durable Runtime effect".to_string(),
            )
        })?;
    let effect = &store.effects[effect_index];
    if effect.source != NATIVE_TRANSACTION_SOURCE
        || effect.authority != transaction_authority(authority)
        || effect.request_sha256 != request_sha256
    {
        return Err((
            StatusCode::CONFLICT,
            "recovered transaction step-up does not match the durable Runtime effect".to_string(),
        ));
    }
    ensure_requested_transaction_audit(state, &mut store, effect_index)?;
    let approval = match store.effects[effect_index].approval_snapshot.clone() {
        Some(approval) => approval,
        None => ensure_effect_wallet_approval(state, authority, &mut store, effect_index).await?,
    };
    Ok(RuntimeTransactionApproval {
        effect_id: effect_id.to_string(),
        approval_request: approval,
    })
}

async fn ensure_effect_wallet_approval(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    store: &mut RuntimeTransactionEffectStore,
    effect_index: usize,
) -> Result<Value, (StatusCode, String)> {
    ensure_requested_transaction_audit(state, store, effect_index)?;
    let effect = store.effects[effect_index].clone();
    let approval_data = runtime_wallet_data_with_request_id(
        state,
        authority,
        effect.approval_request_id.clone(),
        transaction_approval_operation(&effect),
    )
    .await
    .map_err(wallet_unavailable)?;
    let approval = approval_data
        .get("approval_request")
        .filter(|value| value.is_object())
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "wallet-provider returned an invalid transaction approval".to_string(),
            )
        })?;
    validate_approval_snapshot(&effect, authority, &approval)?;
    let effect = &mut store.effects[effect_index];
    effect.approval_snapshot = Some(approval.clone());
    if effect.state == TransactionEffectState::Prepared {
        effect.state = TransactionEffectState::ApprovalPending;
    }
    effect.updated_at = now_ts();
    save_transaction_effect_store(state, store)?;
    Ok(approval)
}

fn ensure_requested_transaction_audit(
    state: &GatewayState,
    store: &mut RuntimeTransactionEffectStore,
    effect_index: usize,
) -> Result<(), (StatusCode, String)> {
    if store.effects[effect_index].requested_audit_completed {
        return Ok(());
    }
    // Check principal-root write permission before mutating persisted auth/audit
    // state (e.g., a child Runtime reading a parent plaintext v1 store must fail
    // closed without appending audit events).
    save_transaction_effect_store(state, store)?;
    append_transaction_effect_audit(state, &store.effects[effect_index], "requested", None)
        .map_err(|err| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("transaction requested audit unavailable: {err}"),
            )
        })?;
    let effect = &mut store.effects[effect_index];
    effect.requested_audit_completed = true;
    effect.updated_at = now_ts();
    save_transaction_effect_store(state, store)
}

fn completion_from_effect(
    effect: &RuntimeTransactionEffect,
    already_confirmed: bool,
) -> Result<RuntimeTransactionCompletion, (StatusCode, String)> {
    let product_outcome = product_chain_outcome(effect).ok();
    let awaiting_broadcast = effect.state == TransactionEffectState::Signed;
    let unverified_broadcast = effect.state == TransactionEffectState::BroadcastInFlight
        && !effect.has_verified_broadcast_submission();
    let indeterminate =
        effect.state == TransactionEffectState::Indeterminate || unverified_broadcast;
    let resume_send_available = awaiting_broadcast && effect.signed_transaction.is_some();
    Ok(RuntimeTransactionCompletion {
        effect_id: effect.effect_id.clone(),
        approval_request_id: effect.approval_request_id.clone(),
        transaction_hash: match product_outcome.as_ref() {
            Some(outcome) => outcome.transaction_hash.clone(),
            None => effect
                .required_wallet_hash()
                .map_err(internal_error)?
                .to_string(),
        },
        approval_request: effect
            .approval_snapshot
            .clone()
            .unwrap_or_else(|| json!({})),
        receipt: product_outcome
            .as_ref()
            .map(|outcome| outcome.chain_observation.clone())
            .or_else(|| effect.receipt.clone()),
        validated_chain_outcome: product_outcome,
        signed_result: effect.signed_result.clone(),
        completion_pending: effect.state != TransactionEffectState::Complete,
        awaiting_broadcast,
        indeterminate,
        resume_send_available,
        send_to: effect
            .intent
            .get("to")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        send_value_hex: effect
            .intent
            .get("value")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        network: effect.network.clone(),
        chain_namespace: effect.chain_namespace.clone(),
        completion_error: effect.completion_error.clone(),
        already_confirmed,
        externally_completed: effect.externally_completed(),
    })
}

/// Strictly observational status check for a Wallet native send effect.
/// Never calls `broadcast_transaction` and never promotes a `Signed` effect
/// into `BroadcastInFlight`. Only advances state when chain evidence confirms
/// a mined receipt (`0x0` or `0x1`).
pub(in crate::api::gateway) async fn observe_native_send_transaction_effect(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    lookup: RuntimeTransactionLookup<'_>,
) -> Result<RuntimeTransactionCompletion, (StatusCode, String)> {
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let mut store = load_transaction_effect_store(state, principal_id)?;
    let Some(effect_index) = find_effect_index(&store, &lookup) else {
        return Err((
            StatusCode::NOT_FOUND,
            "Runtime transaction effect not found".to_string(),
        ));
    };
    if store.effects[effect_index].source != NATIVE_TRANSACTION_SOURCE
        || authority.verified_context().actor() != WALLET_CAPSULE_ID
    {
        return Err((
            StatusCode::FORBIDDEN,
            "native send intent observation is restricted to Wallet native sends".to_string(),
        ));
    }
    require_effect_principal(&store.effects[effect_index], authority)?;
    if store.effects[effect_index].stale_nonce_retired {
        return Err((
            StatusCode::CONFLICT,
            TRANSACTION_EFFECT_CANNOT_LAND.to_string(),
        ));
    }
    let already_confirmed = store.effects[effect_index].has_confirmed_chain_outcome();
    match store.effects[effect_index].state {
        TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending => {
            return Err((
                StatusCode::BAD_REQUEST,
                "transaction approval is not completed".to_string(),
            ));
        }
        TransactionEffectState::Complete => {
            return completion_from_effect(&store.effects[effect_index], true);
        }
        TransactionEffectState::Signed
        | TransactionEffectState::BroadcastInFlight
        | TransactionEffectState::Indeterminate => {
            let network = store.effects[effect_index].network.clone();
            let expected_hash = store.effects[effect_index]
                .required_wallet_hash()
                .map_err(internal_error)?
                .to_string();
            let external_originating_address = store.effects[effect_index]
                .external_originating_address()
                .map(ToString::to_string);
            let mut observed_mined = false;
            if let Ok(result) = transaction_chain_data(
                state,
                &store.effects[effect_index].authority,
                json!({
                    "op": "receipt",
                    "network": network,
                    "hash": expected_hash,
                }),
            )
            .await
            {
                if reconcile::managed_receipt_looks_mined(&result, &expected_hash)
                    && validate_chain_result(
                        &result,
                        &network,
                        &expected_hash,
                        false,
                        external_originating_address.as_deref(),
                    )
                    .is_ok()
                {
                    let effect = &mut store.effects[effect_index];
                    effect.receipt = Some(result);
                    effect.signed_transaction = None;
                    effect.state = TransactionEffectState::ReceiptConfirmed;
                    effect.completion_error = None;
                    effect.updated_at = now_ts();
                    save_transaction_effect_store(state, &store)?;
                    observed_mined = true;
                }
            }
            if !observed_mined
                && store.effects[effect_index].state != TransactionEffectState::Signed
            {
                let mut observed_unmined = false;
                if let Ok(result) = transaction_chain_data(
                    state,
                    &store.effects[effect_index].authority,
                    json!({
                        "op": "transaction",
                        "network": network,
                        "hash": expected_hash,
                    }),
                )
                .await
                {
                    if result
                        .get("transaction")
                        .is_some_and(|value| !value.is_null())
                        && validate_chain_result(
                            &result,
                            &network,
                            &expected_hash,
                            false,
                            external_originating_address.as_deref(),
                        )
                        .is_ok()
                    {
                        let effect = &mut store.effects[effect_index];
                        effect.receipt = Some(result);
                        effect.state = TransactionEffectState::BroadcastInFlight;
                        effect.completion_error = None;
                        effect.updated_at = now_ts();
                        save_transaction_effect_store(state, &store)?;
                        observed_unmined = true;
                    }
                }
                if !observed_unmined
                    && store.effects[effect_index].state
                        == TransactionEffectState::BroadcastInFlight
                    && !store.effects[effect_index].has_verified_broadcast_submission()
                {
                    let effect = &mut store.effects[effect_index];
                    effect.state = TransactionEffectState::Indeterminate;
                    effect.completion_error = Some(
                        "Chain could not independently determine the prior broadcast outcome"
                            .to_string(),
                    );
                    effect.updated_at = now_ts();
                    save_transaction_effect_store(state, &store)?;
                }
            }
        }
        TransactionEffectState::ReceiptConfirmed | TransactionEffectState::CompletionPending => {}
    }
    if store.effects[effect_index].has_confirmed_chain_outcome() {
        if !store.effects[effect_index].projection_completed
            || !store.effects[effect_index].completion_audit_completed
        {
            save_transaction_effect_store(state, &store)?;
        }
        finish_transaction_completion(state, authority, &mut store, effect_index).await;
        if let Err(err) = save_transaction_effect_store(state, &store) {
            tracing::warn!(
                effect_id = %store.effects[effect_index].effect_id,
                error = %err.1,
                "transaction completion state remains retryable after observed Chain receipt"
            );
        }
    }
    completion_from_effect(&store.effects[effect_index], already_confirmed)
}

pub(in crate::api::gateway) async fn resume_signed_native_send_transaction_effect(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    lookup: RuntimeTransactionLookup<'_>,
) -> Result<RuntimeTransactionCompletion, (StatusCode, String)> {
    {
        let principal_id = authority.verified_context().principal_id();
        let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
        let _guard = lock.lock().await;
        let store = load_transaction_effect_store(state, principal_id)?;
        if let Some(effect_index) = find_effect_index(&store, &lookup) {
            let effect = &store.effects[effect_index];
            if effect.source != NATIVE_TRANSACTION_SOURCE
                || authority.verified_context().actor() != WALLET_CAPSULE_ID
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    "native send intent recovery is restricted to Wallet native sends".to_string(),
                ));
            }
            require_effect_principal(effect, authority)?;
            let unverified_broadcast = effect.state == TransactionEffectState::BroadcastInFlight
                && !effect.has_verified_broadcast_submission();
            if effect.state == TransactionEffectState::Indeterminate || unverified_broadcast {
                return Err((
                    StatusCode::CONFLICT,
                    "Transaction delivery is uncertain. Check status before trying again."
                        .to_string(),
                ));
            }
        }
    }
    complete_runtime_transaction_effect(state, authority, lookup, None, None).await
}

pub(in crate::api::gateway) async fn complete_runtime_transaction_effect(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    lookup: RuntimeTransactionLookup<'_>,
    exact_approved_request: Option<&RuntimeTransactionRequest>,
    managed_approval: Option<RuntimeManagedTransactionApproval<'_>>,
) -> Result<RuntimeTransactionCompletion, (StatusCode, String)> {
    let approval_resume = match (&lookup, exact_approved_request) {
        (RuntimeTransactionLookup::ApprovalId(approval_request_id), Some(request)) => {
            validate_transaction_request(authority, request)?;
            Some((*approval_request_id, request))
        }
        (
            RuntimeTransactionLookup::EffectId(_)
            | RuntimeTransactionLookup::NativeSendIntentEffectId(_),
            Some(_),
        ) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "exact approved-request recovery requires approval-id lookup".to_string(),
            ));
        }
        (_, None) => None,
    };
    let principal_id = authority.verified_context().principal_id();
    let lock = transaction_effect_lock(&state.data_dir, principal_id).await;
    let _guard = lock.lock().await;
    let mut store = load_transaction_effect_store(state, principal_id)?;
    let effect_index = if let Some((approval_request_id, request)) = approval_resume {
        approved_request_effect_index(&store, approval_request_id, request)?
    } else {
        match find_effect_index(&store, &lookup) {
            Some(index) => index,
            None => match lookup {
                RuntimeTransactionLookup::ApprovalId(request_id) => {
                    create_browser_effect_from_approval(state, authority, &mut store, request_id)
                        .await?
                }
                RuntimeTransactionLookup::EffectId(_)
                | RuntimeTransactionLookup::NativeSendIntentEffectId(_) => {
                    return Err((
                        StatusCode::NOT_FOUND,
                        "Runtime transaction effect not found".to_string(),
                    ));
                }
            },
        }
    };
    if approval_resume.is_some() {
        require_effect_principal(&store.effects[effect_index], authority)?;
    } else if matches!(
        lookup,
        RuntimeTransactionLookup::NativeSendIntentEffectId(_)
    ) {
        if store.effects[effect_index].source != NATIVE_TRANSACTION_SOURCE
            || authority.verified_context().actor() != WALLET_CAPSULE_ID
        {
            return Err((
                StatusCode::FORBIDDEN,
                "native send intent recovery is restricted to Wallet native sends".to_string(),
            ));
        }
        require_effect_principal(&store.effects[effect_index], authority)?;
    } else {
        require_effect_authority(&store.effects[effect_index], authority)?;
    }
    if store.effects[effect_index].stale_nonce_retired {
        return Err((
            StatusCode::CONFLICT,
            TRANSACTION_EFFECT_CANNOT_LAND.to_string(),
        ));
    }
    ensure_requested_transaction_audit(state, &mut store, effect_index)?;
    let already_confirmed = store.effects[effect_index].has_confirmed_chain_outcome();

    if !store.effects[effect_index].has_confirmed_chain_outcome()
        && matches!(
            store.effects[effect_index].state,
            TransactionEffectState::BroadcastInFlight | TransactionEffectState::Indeterminate
        )
    {
        reconcile_transaction_effect(state, &mut store, effect_index, true).await?;
    }

    if !store.effects[effect_index].has_confirmed_chain_outcome()
        && store.effects[effect_index].state != TransactionEffectState::BroadcastInFlight
    {
        let approval = if let Some(managed) = managed_approval.as_ref() {
            match approve_managed_wallet_request(
                state,
                &state.data_dir,
                managed.context,
                authority,
                &store.effects[effect_index].approval_request_id,
                managed.reason,
                managed.capsule_id,
            )
            .await
            {
                Ok(outcome) => outcome.approval_request.ok_or_else(|| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Wallet signing response is missing approval state".to_string(),
                    )
                })?,
                Err(approve_err) => wallet_approval(
                    state,
                    authority,
                    &store.effects[effect_index].approval_request_id,
                )
                .await
                .map_err(|err| {
                    (
                        err.0,
                        format!("{approve_err}; Wallet status recovery failed: {}", err.1),
                    )
                })?,
            }
        } else {
            wallet_approval(
                state,
                authority,
                &store.effects[effect_index].approval_request_id,
            )
            .await?
        };
        validate_approval_snapshot(&store.effects[effect_index], authority, &approval)?;
        if approval.get("status").and_then(Value::as_str) != Some("completed") {
            return Err(map_approval_closed_message(
                &approval,
                &store.effects[effect_index],
            ));
        }
        let signed_result = approval
            .get("signed_result")
            .filter(|value| value.is_object())
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "completed Wallet approval is missing signed result".to_string(),
                )
            })?;
        validate_signed_result_binding(&store.effects[effect_index], &approval, &signed_result)?;
        if let Some(external_hash) = signed_result
            .get("transaction_hash")
            .and_then(Value::as_str)
            .filter(|_| signed_result.get("signed_transaction").is_none())
        {
            validate_transaction_hash(external_hash).map_err(bad_gateway_error)?;
            let normalized_hash = external_hash.to_ascii_lowercase();
            if store
                .hash_used_by_other_effect(&normalized_hash, &store.effects[effect_index].effect_id)
            {
                return Err((
                    StatusCode::CONFLICT,
                    "This transaction hash belongs to another Wallet attempt.".to_string(),
                ));
            }
            let connector_id = required_value_str(&approval, "connector_id")?.to_string();
            let effect = &mut store.effects[effect_index];
            effect.approval_snapshot = Some(approval);
            effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ExternalConnector {
                connector_id,
                originating_address: effect.address.clone(),
            });
            effect.wallet_transaction_hash = Some(normalized_hash);
            effect.signed_result = Some(signed_result);
            effect.state = TransactionEffectState::BroadcastInFlight;
            effect.completion_error = None;
            effect.updated_at = now_ts();
            save_transaction_effect_store(state, &store)?;
            reconcile_transaction_effect(state, &mut store, effect_index, true).await?;
        } else {
            let signed_transaction = signed_result
                .get("signed_transaction")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "completed Wallet approval is missing signed transaction".to_string(),
                    )
                })?;
            let wallet_hash = signed_result
                .get("transaction_hash")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "completed Wallet approval is missing Wallet-computed transaction hash"
                            .to_string(),
                    )
                })?;
            validate_transaction_hash(wallet_hash).map_err(bad_gateway_error)?;
            let exact = validate_signed_evm_transaction_authority(
                &store.effects[effect_index],
                signed_transaction,
            )
            .map_err(bad_gateway_error)?;
            if !wallet_hash.eq_ignore_ascii_case(&exact.transaction_hash) {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    "Wallet transaction hash does not match the exact signed transaction"
                        .to_string(),
                ));
            }
            let normalized_hash = exact.transaction_hash.to_ascii_lowercase();
            if store
                .hash_used_by_other_effect(&normalized_hash, &store.effects[effect_index].effect_id)
            {
                return Err((
                    StatusCode::CONFLICT,
                    "This transaction hash belongs to another Wallet attempt.".to_string(),
                ));
            }
            let effect = &mut store.effects[effect_index];
            effect.approval_snapshot = Some(approval);
            effect.signed_transaction = Some(exact.canonical);
            effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ManagedSigned {
                signed_transaction_sha256: exact.sha256,
            });
            effect.wallet_transaction_hash = Some(normalized_hash);
            effect.signed_result = Some(signed_result);
            effect.state = TransactionEffectState::Signed;
            effect.completion_error = None;
            effect.updated_at = now_ts();
            save_transaction_effect_store(state, &store)?;

            let signed_transaction = store.effects[effect_index]
                .signed_transaction
                .clone()
                .expect("validated signed transaction");
            let network = store.effects[effect_index].network.clone();
            let expected_hash = store.effects[effect_index]
                .required_wallet_hash()
                .map_err(internal_error)?
                .to_string();
            let retry = store.effects[effect_index]
                .exact_protected_content_retry()
                .map_err(bad_gateway_error)?
                .is_some();
            // Retain `signed_transaction` across BroadcastInFlight so refused or
            // dropped protected-content transactions can be cleanly resent until
            // confirmed or retired by a spent nonce.
            if !retry {
                store.effects[effect_index].signed_transaction = None;
            }
            store.effects[effect_index].state = TransactionEffectState::BroadcastInFlight;
            store.effects[effect_index].updated_at = now_ts();
            save_transaction_effect_store(state, &store)?;
            let receipt = match transaction_chain_data(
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
                Ok(receipt) => receipt,
                Err((status, err)) => {
                    let effect = &mut store.effects[effect_index];
                    effect.state = TransactionEffectState::Indeterminate;
                    effect.completion_error = Some(err.clone());
                    effect.updated_at = now_ts();
                    let _ = save_transaction_effect_store(state, &store);
                    return Err((status, err));
                }
            };
            if let Err(err) = validate_chain_result(&receipt, &network, &expected_hash, true, None)
            {
                let effect = &mut store.effects[effect_index];
                effect.state = TransactionEffectState::Indeterminate;
                effect.completion_error = Some(err.to_string());
                effect.updated_at = now_ts();
                save_transaction_effect_store(state, &store)?;
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("Chain broadcast result failed exact validation: {err}"),
                ));
            }
            let is_native = store.effects[effect_index].source == NATIVE_TRANSACTION_SOURCE;
            if (retry || is_native)
                && !reconcile::managed_receipt_looks_mined(&receipt, &expected_hash)
            {
                if is_native && !retry {
                    let effect = &mut store.effects[effect_index];
                    effect.receipt = Some(receipt);
                    effect.signed_transaction = None;
                    effect.state = TransactionEffectState::BroadcastInFlight;
                    effect.completion_error = None;
                    effect.updated_at = now_ts();
                    save_transaction_effect_store(state, &store)?;
                }
                reconcile_transaction_effect(state, &mut store, effect_index, false).await?;
            } else {
                let effect = &mut store.effects[effect_index];
                effect.receipt = Some(receipt);
                effect.signed_transaction = None;
                effect.state = TransactionEffectState::ReceiptConfirmed;
                effect.completion_error = None;
                effect.updated_at = now_ts();
                save_transaction_effect_store(state, &store)?;
            }
        }
    }

    if store.effects[effect_index].legacy_protected_content_acknowledgement() {
        reconcile_transaction_effect(state, &mut store, effect_index, true).await?;
    }
    refresh_external_chain_observation(state, &mut store.effects[effect_index]).await?;

    if store.effects[effect_index].has_confirmed_chain_outcome() {
        if !store.effects[effect_index].projection_completed
            || !store.effects[effect_index].completion_audit_completed
        {
            // Prove the v2 principal-root store is writable before mutating Wallet
            // projection or auth audit state (e.g., readable legacy v1 store on a
            // protected root must fail closed with no side effects).
            save_transaction_effect_store(state, &store)?;
        }

        finish_transaction_completion(state, authority, &mut store, effect_index).await;
    }
    let completion = completion_from_effect(&store.effects[effect_index], already_confirmed)?;
    if let Err(err) = save_transaction_effect_store(state, &store) {
        tracing::warn!(
            effect_id = %completion.effect_id,
            error = %err.1,
            "transaction completion state remains retryable after persisted Chain receipt"
        );
    }
    Ok(completion)
}

async fn project_wallet_transaction_outcome(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    effect: &RuntimeTransactionEffect,
    mut outcome: ValidatedChainOutcomeV1,
) -> anyhow::Result<Value> {
    if effect.allows_external_fee_recovery() && !effect.has_fee_replacement() {
        let approval = exact_wallet_approval_by_id(state, authority, &effect.approval_request_id)
            .await
            .map_err(|(_, message)| anyhow::anyhow!(message))?;
        if let Some(recorded) = approval
            .as_ref()
            .and_then(|approval| approval.get("validated_chain_outcome"))
            .filter(|value| !value.is_null())
        {
            // Wallet may have persisted the first projection before Runtime saw its reply.
            // Replay the accepted observation and timestamp. Runtime keeps its later mined receipt.
            let stored: ValidatedChainOutcomeV1 = serde_json::from_value(recorded.clone())?;
            stored.validate()?;
            validate_chain_result(
                &stored.chain_observation,
                &effect.network,
                &outcome.transaction_hash,
                false,
                effect.external_originating_address(),
            )?;
            // Old projections may omit payment fields that Runtime has since read from Chain.
            // Require every field Wallet did record to agree with that same approved transaction.
            let mut transaction = stored.chain_observation["transaction"].clone();
            anyhow::ensure!(
                transaction.is_object(),
                "Wallet's original transaction is missing"
            );
            for field in ["to", "value", "input", "type", "chainId", "v"] {
                if transaction.get(field).is_none() {
                    transaction[field] = outcome.chain_observation["transaction"][field].clone();
                }
            }
            effect.validate_external_transaction_intent(&transaction, &outcome.transaction_hash)?;
            outcome.chain_observation = stored.chain_observation.clone();
            outcome.confirmed_at = stored.confirmed_at;
            anyhow::ensure!(
                outcome == stored,
                "Wallet's recorded chain outcome differs from the approved transaction"
            );
        }
    }
    runtime_wallet_data_with_request_id(
        state,
        authority,
        wallet_request_id(&effect.effect_id, "chain-outcome"),
        WalletProviderOperationV2::AttachValidatedChainOutcome { outcome },
    )
    .await
}

async fn finish_transaction_completion(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    store: &mut RuntimeTransactionEffectStore,
    effect_index: usize,
) {
    let mut errors = Vec::new();
    if !store.effects[effect_index].projection_completed {
        let effect = store.effects[effect_index].clone();
        let outcome = match validated_chain_outcome(&effect) {
            Ok(outcome) => Some(outcome),
            Err(err) => {
                errors.push(err.to_string());
                store.effects[effect_index].state = TransactionEffectState::CompletionPending;
                store.effects[effect_index].completion_error = Some(errors.join("; "));
                None
            }
        };
        if let Some(outcome) = outcome {
            let projection_authority = match VerifiedWalletInvocationContext::new(
                effect.authority.principal_id.clone(),
                effect.authority.session_id.clone(),
                effect.authority.proof_binding_id.clone(),
                effect.authority.grant_id.clone(),
                effect.authority.actor.clone(),
                effect.authority.launch_id.clone(),
            ) {
                Ok(context) => {
                    RuntimeWalletAuthority::from_persisted_transaction_authority(context)
                }
                Err(err) => {
                    errors.push(format!(
                        "Wallet outcome projection pending: persisted effect authority is invalid: {err:?}"
                    ));
                    store.effects[effect_index].state = TransactionEffectState::CompletionPending;
                    store.effects[effect_index].completion_error = Some(errors.join("; "));
                    return;
                }
            };
            if transaction_authority(authority) != effect.authority {
                tracing::debug!(
                    effect_id = %effect.effect_id,
                    "transaction effect: projecting the Chain outcome under the effect's original authority (caller holds a newer launch)"
                );
            }
            match project_wallet_transaction_outcome(state, &projection_authority, &effect, outcome)
                .await
            {
                Ok(data) => {
                    store.effects[effect_index].projection_completed = true;
                    if let Some(approval) = data
                        .get("approval_request")
                        .filter(|value| value.is_object())
                        .cloned()
                    {
                        store.effects[effect_index].approval_snapshot = Some(approval);
                    }
                }
                Err(err) => errors.push(format!("Wallet outcome projection pending: {err}")),
            }
        }
    }
    if !store.effects[effect_index].completion_audit_completed {
        let audit_hash = store.effects[effect_index]
            .product_transaction()
            .ok()
            .map(|(hash, _)| hash.to_string())
            .or_else(|| store.effects[effect_index].wallet_transaction_hash.clone());
        match append_transaction_effect_audit(
            state,
            &store.effects[effect_index],
            "completed",
            audit_hash.as_deref(),
        ) {
            Ok(()) => store.effects[effect_index].completion_audit_completed = true,
            Err(err) => errors.push(format!("transaction audit pending: {err}")),
        }
    }
    let effect = &mut store.effects[effect_index];
    effect.updated_at = now_ts();
    if effect.requested_audit_completed
        && effect.projection_completed
        && effect.completion_audit_completed
    {
        effect.state = TransactionEffectState::Complete;
        effect.completion_error = None;
    } else {
        effect.state = TransactionEffectState::CompletionPending;
        effect.completion_error = Some(errors.join("; "));
    }
}

async fn create_browser_effect_from_approval(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    store: &mut RuntimeTransactionEffectStore,
    request_id: &str,
) -> Result<usize, (StatusCode, String)> {
    let approval = wallet_approval(state, authority, request_id).await?;
    let actor = approval_actor(&approval);
    if actor != Some(BROWSER_CAPSULE_ID)
        || approval.get("principal_id").and_then(Value::as_str)
            != Some(authority.verified_context().principal_id())
        || approval.get("intent").and_then(Value::as_str) != Some("transaction_intent")
    {
        return Err((
            StatusCode::NOT_FOUND,
            "browser wallet transaction approval not found".to_string(),
        ));
    }
    let account_id = required_value_str(&approval, "account_id")?;
    let address = required_value_str(&approval, "address")?;
    let chain_namespace = required_value_str(&approval, "chain_namespace")?;
    let network = wallet_chain_namespace_network(chain_namespace).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "Browser transaction approval uses an unsupported eip155 chain".to_string(),
        )
    })?;
    let intent = approval
        .get("payload")
        .filter(|value| value.is_object())
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Browser transaction approval is missing its Chain intent".to_string(),
            )
        })?;
    let stable = json!({
        "approval_request_id": request_id,
        "payload_hash": approval.get("payload_hash"),
    });
    let effect_id = runtime_transaction_effect_id(BROWSER_TRANSACTION_SOURCE, authority, &stable)
        .map_err(internal_error)?;
    let request_sha256 = runtime_transaction_request_sha256(&stable).map_err(internal_error)?;
    let now = now_ts();
    let effect = RuntimeTransactionEffect {
        schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
        effect_id,
        source: BROWSER_TRANSACTION_SOURCE.to_string(),
        authority: transaction_authority(authority),
        request_sha256,
        request_binding: stable,
        approval_request_id: request_id.to_string(),
        wallet_request_sha256: required_value_str(&approval, "wallet_request_sha256")?.to_string(),
        approval_expires_at: approval
            .get("expires_at")
            .and_then(Value::as_u64)
            .unwrap_or(now),
        approval_reason: approval
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("Browser transaction approval")
            .to_string(),
        account_id: account_id.to_string(),
        address: address.to_string(),
        chain_namespace: chain_namespace.to_string(),
        network: network.to_string(),
        intent,
        state: TransactionEffectState::ApprovalPending,
        approval_snapshot: Some(approval),
        signed_transaction: None,
        wallet_binding: None,
        wallet_transaction_hash: None,
        signed_result: None,
        receipt: None,
        external_fee_recovery: None,
        requested_audit_completed: false,
        projection_completed: false,
        completion_audit_completed: false,
        completion_error: None,
        finalized_creator_revert: false,
        stale_nonce_retired: false,
        created_at: now,
        updated_at: now,
    };
    let expected_wallet_request_sha256 = wallet_operation_request_sha256(
        authority,
        &effect.approval_request_id,
        transaction_approval_operation(&effect),
    )
    .map_err(internal_error)?;
    if effect.wallet_request_sha256 != expected_wallet_request_sha256 {
        return Err((
            StatusCode::CONFLICT,
            "Browser Wallet approval has a stale or substituted operation binding".to_string(),
        ));
    }
    store.prepare_capacity().map_err(conflict_error)?;
    store.effects.push(effect);
    save_transaction_effect_store(state, store)?;
    Ok(store.effects.len() - 1)
}

async fn wallet_approval(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    request_id: &str,
) -> Result<Value, (StatusCode, String)> {
    let data = runtime_wallet_data(
        state,
        authority,
        WalletProviderOperationV2::ListApprovals {
            include_resolved: true,
        },
    )
    .await
    .map_err(wallet_unavailable)?;
    data.get("approval_requests")
        .and_then(Value::as_array)
        .and_then(|approvals| {
            approvals.iter().find(|approval| {
                approval.get("request_id").and_then(Value::as_str) == Some(request_id)
            })
        })
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "Wallet transaction approval not found".to_string(),
            )
        })
}

async fn transaction_chain_data(
    state: &GatewayState,
    authority: &TransactionAuthorityBinding,
    request: Value,
) -> Result<Value, (StatusCode, String)> {
    if authority.actor != BROWSER_CAPSULE_ID {
        return wallet_chain_provider_data(state, request).await;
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
    .map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Browser internet permission is required".into(),
        )
    })?;
    internet
        .fence
        .scope(wallet_chain_provider_data(state, request))
        .await
}

async fn prepare_chain_transaction(
    state: &GatewayState,
    request: &RuntimeTransactionRequest,
    authority: &RuntimeWalletAuthority,
) -> Result<Value, (StatusCode, String)> {
    let expected_chain_id = request
        .chain_namespace
        .strip_prefix("eip155:")
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "transaction request has an invalid EVM namespace".to_string(),
            )
        })?;
    let intent = transaction_chain_data(
        state,
        &transaction_authority(authority),
        json!({
            "op": "prepare_transaction",
            "network": request.network,
            "from": request.address,
            "to": request.to,
            "value": request.value,
            "data": request.data,
        }),
    )
    .await?;
    if intent.get("schema").and_then(Value::as_str)
        != Some("elastos.chain.unsigned_transaction_intent/v1")
        || intent.get("transaction_type").and_then(Value::as_str) != Some("eip155_legacy")
        || intent
            .get("network")
            .and_then(|network| network.get("id"))
            .and_then(Value::as_str)
            != Some(request.network.as_str())
        || intent
            .get("network")
            .and_then(|network| network.get("chain_id"))
            .and_then(Value::as_u64)
            != Some(expected_chain_id)
        || intent.get("chain_id").and_then(Value::as_u64) != Some(expected_chain_id)
        || !intent
            .get("from")
            .and_then(Value::as_str)
            .is_some_and(|from| from.eq_ignore_ascii_case(&request.address))
        || !intent
            .get("to")
            .and_then(Value::as_str)
            .is_some_and(|to| to.eq_ignore_ascii_case(&request.to))
        || intent.get("value").and_then(Value::as_str) != Some(request.value.as_str())
        || intent.get("data").and_then(Value::as_str) != Some(request.data.as_str())
        || intent
            .get("requires_wallet_approval")
            .and_then(Value::as_bool)
            != Some(true)
        || intent.get("wallet_intent").and_then(Value::as_str) != Some("transaction_intent")
    {
        return Err((
            StatusCode::BAD_GATEWAY,
            "Chain transaction intent failed exact request validation".to_string(),
        ));
    }
    validate_bounded_object(
        "Chain transaction intent",
        &intent,
        MAX_TRANSACTION_INTENT_BYTES,
    )
    .map_err(bad_gateway_error)?;
    for field in ["nonce", "gas_price", "gas_limit", "value"] {
        exact_payload_quantity(&intent, field).map_err(bad_gateway_error)?;
    }
    let to = exact_payload_bytes(&intent, "to").map_err(bad_gateway_error)?;
    if to.len() != 20 {
        return Err((
            StatusCode::BAD_GATEWAY,
            "Chain transaction intent has an invalid EVM destination".to_string(),
        ));
    }
    exact_payload_bytes(&intent, "data").map_err(bad_gateway_error)?;
    Ok(intent)
}

fn validate_transaction_request(
    authority: &RuntimeWalletAuthority,
    request: &RuntimeTransactionRequest,
) -> Result<(), (StatusCode, String)> {
    if !matches!(
        request.source,
        NATIVE_TRANSACTION_SOURCE | BROWSER_TRANSACTION_SOURCE
    ) || !valid_effect_id(&request.effect_id)
        || !valid_sha256(&request.request_sha256)
        || !valid_bounded_text(&request.account_id, 256)
        || !valid_bounded_text(&request.address, 256)
        || !valid_bounded_text(&request.chain_namespace, 64)
        || !valid_bounded_text(&request.network, 128)
        || !valid_bounded_text(&request.approval_reason, 2048)
        || wallet_chain_namespace_network(&request.chain_namespace)
            != Some(request.network.as_str())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid Runtime transaction effect request".to_string(),
        ));
    }
    validate_wallet_evm_address(&request.address, "from")?;
    validate_wallet_evm_address(&request.to, "to")?;
    validate_bounded_object(
        "transaction metadata",
        &request.metadata,
        MAX_TRANSACTION_INTENT_BYTES,
    )
    .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
    validate_authority_binding(&transaction_authority(authority)).map_err(internal_error)
}

pub(in crate::api::gateway) fn transaction_request_binding(
    request: &RuntimeTransactionRequest,
) -> Value {
    canonical_json(json!({
        "source": request.source,
        "account_id": request.account_id,
        "address": request.address.to_ascii_lowercase(),
        "chain_namespace": request.chain_namespace,
        "network": request.network,
        "to": request.to.to_ascii_lowercase(),
        "value": request.value,
        "data": request.data,
        "approval_reason": request.approval_reason,
        "metadata": request.metadata,
    }))
}

pub(in crate::api::gateway) fn wallet_display_transaction_bound(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    record: &Value,
) -> bool {
    let Ok(store) =
        load_transaction_effect_store(state, authority.verified_context().principal_id())
    else {
        return false;
    };
    store.effects.iter().any(|effect| {
        effect.source == BROWSER_TRANSACTION_SOURCE
            && validate_approval_snapshot(effect, authority, record).is_ok()
    })
}

fn validate_approval_snapshot(
    effect: &RuntimeTransactionEffect,
    authority: &RuntimeWalletAuthority,
    approval: &Value,
) -> Result<(), (StatusCode, String)> {
    let expected_resource = format!("elastos://chain/{}/broadcast_transaction", effect.network);
    if approval.get("schema").and_then(Value::as_str) != Some("elastos.wallet.approval_request/v1")
        || approval.get("request_id").and_then(Value::as_str)
            != Some(effect.approval_request_id.as_str())
        || approval
            .get("wallet_request_sha256")
            .and_then(Value::as_str)
            != Some(effect.wallet_request_sha256.as_str())
        || approval.get("principal_id").and_then(Value::as_str)
            != Some(authority.verified_context().principal_id())
        || approval.get("session_id").and_then(Value::as_str)
            != Some(effect.authority.session_id.as_str())
        || approval.get("launch_id").and_then(Value::as_str)
            != Some(effect.authority.launch_id.as_str())
        || approval.get("account_id").and_then(Value::as_str) != Some(effect.account_id.as_str())
        || approval.get("chain_namespace").and_then(Value::as_str)
            != Some(effect.chain_namespace.as_str())
        || !approval
            .get("address")
            .and_then(Value::as_str)
            .is_some_and(|address| address.eq_ignore_ascii_case(&effect.address))
        || approval.get("intent").and_then(Value::as_str) != Some("transaction_intent")
        || approval_actor(approval) != Some(effect.authority.actor.as_str())
        || approval.get("resource").and_then(Value::as_str) != Some(expected_resource.as_str())
        || approval.get("reason").and_then(Value::as_str) != Some(effect.approval_reason.as_str())
        || approval.get("payload") != Some(&effect.intent)
        || approval.get("expires_at").and_then(Value::as_u64) != Some(effect.approval_expires_at)
    {
        return Err((
            StatusCode::CONFLICT,
            "Wallet transaction approval failed exact Runtime binding validation".to_string(),
        ));
    }
    if !approval
        .get("authority_binding")
        .and_then(Value::as_str)
        .is_some_and(|value| valid_bounded_text(value, 128))
    {
        return Err((
            StatusCode::CONFLICT,
            "Wallet transaction approval is missing its authority binding".to_string(),
        ));
    }
    if let Some(existing) = effect.approval_snapshot.as_ref() {
        for field in [
            "schema",
            "request_id",
            "wallet_request_sha256",
            "authority_binding",
            "kind",
            "principal_id",
            "account_id",
            "proof_binding_id",
            "chain_namespace",
            "address",
            "proof_type",
            "connector_id",
            "intent",
            "session_id",
            "launch_id",
            "requested_by_actor",
            "capsule_id",
            "resource",
            "reason",
            "payload",
            "payload_hash",
            "created_at",
            "expires_at",
        ] {
            if existing.get(field) != approval.get(field) {
                return Err((
                    StatusCode::CONFLICT,
                    format!("Wallet transaction approval changed immutable field {field}"),
                ));
            }
        }
    }
    validate_bounded_object(
        "Wallet transaction approval",
        approval,
        MAX_TRANSACTION_RECEIPT_BYTES,
    )
    .map_err(bad_gateway_error)
}

fn transaction_approval_operation(effect: &RuntimeTransactionEffect) -> WalletProviderOperationV2 {
    WalletProviderOperationV2::RequestApproval {
        account_id: effect.account_id.clone(),
        chain_namespace: effect.chain_namespace.clone(),
        intent: "transaction_intent".to_string(),
        resource: format!("elastos://chain/{}/broadcast_transaction", effect.network),
        reason: effect.approval_reason.clone(),
        payload: effect.intent.clone(),
        expires_at: effect.approval_expires_at,
    }
}

fn validate_signed_result_binding(
    effect: &RuntimeTransactionEffect,
    approval: &Value,
    signed_result: &Value,
) -> Result<(), (StatusCode, String)> {
    let has_signed_transaction = signed_result.get("signed_transaction").is_some();
    let expected_schema = if has_signed_transaction {
        "elastos.wallet.signed-transaction-result/v1"
    } else {
        "elastos.wallet.external-transaction-result/v1"
    };
    if signed_result.get("schema").and_then(Value::as_str) != Some(expected_schema)
        || signed_result.get("request_id").and_then(Value::as_str)
            != Some(effect.approval_request_id.as_str())
        || signed_result.get("method").and_then(Value::as_str) != Some("eth_sendTransaction")
        || signed_result.get("chain_namespace").and_then(Value::as_str)
            != Some(effect.chain_namespace.as_str())
        || !signed_result
            .get("signer")
            .and_then(Value::as_str)
            .is_some_and(|signer| signer.eq_ignore_ascii_case(&effect.address))
        || signed_result.get("payload_hash") != approval.get("payload_hash")
    {
        return Err((
            StatusCode::CONFLICT,
            "Wallet signed transaction result failed exact approval binding".to_string(),
        ));
    }
    validate_bounded_object(
        "Wallet signed transaction result",
        signed_result,
        MAX_TRANSACTION_RECEIPT_BYTES,
    )
    .map_err(bad_gateway_error)
}

fn wallet_operation_request_sha256(
    authority: &RuntimeWalletAuthority,
    request_id: &str,
    operation: WalletProviderOperationV2,
) -> anyhow::Result<String> {
    Ok(
        WalletProviderRequestV2::new(authority.verified_context(), request_id, 1, 2, operation)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?
            .request_sha256,
    )
}

#[cfg(test)]
pub(in crate::api::gateway) fn transaction_effect_store_for_test(
    state: &GatewayState,
    principal_id: &str,
) -> Value {
    serde_json::to_value(
        load_transaction_effect_store(state, principal_id)
            .expect("load Runtime transaction effect store for test"),
    )
    .expect("encode Runtime transaction effect store for test")
}

pub(in crate::api::gateway) struct SettledTransactionEffectV1 {
    pub(in crate::api::gateway) outcome: ValidatedChainOutcomeV1,
    pub(in crate::api::gateway) effect_id: String,
    pub(in crate::api::gateway) approval_request_id: String,
    pub(in crate::api::gateway) request_sha256: String,
    pub(in crate::api::gateway) chain_namespace: String,
    pub(in crate::api::gateway) network: String,
    pub(in crate::api::gateway) to: String,
    pub(in crate::api::gateway) value: String,
    pub(in crate::api::gateway) data: String,
}

pub(in crate::api::gateway) fn settled_transaction_effect(
    state: &GatewayState,
    principal_id: &str,
    approval_request_id: &str,
) -> Option<SettledTransactionEffectV1> {
    let store = load_transaction_effect_store(state, principal_id).ok()?;
    let index = find_effect_index(
        &store,
        &RuntimeTransactionLookup::ApprovalId(approval_request_id),
    )?;
    let effect = store.effects.get(index)?;
    let outcome = product_chain_outcome(effect).ok()?;
    let intent_string = |field: &str| {
        effect
            .intent
            .get(field)
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    Some(SettledTransactionEffectV1 {
        outcome,
        effect_id: effect.effect_id.clone(),
        approval_request_id: effect.approval_request_id.clone(),
        request_sha256: effect.request_sha256.clone(),
        chain_namespace: effect.chain_namespace.clone(),
        network: effect.network.clone(),
        to: intent_string("to")?,
        value: intent_string("value")?,
        data: intent_string("data")?,
    })
}

pub(in crate::api::gateway) fn runtime_transaction_approval_raised(
    state: &GatewayState,
    principal_id: &str,
    approval_request_id: &str,
) -> bool {
    match load_transaction_effect_store(state, principal_id) {
        Ok(store) => find_effect_index(
            &store,
            &RuntimeTransactionLookup::ApprovalId(approval_request_id),
        )
        .is_some(),
        Err((_, error)) => {
            tracing::debug!(%error, "transaction effects unreadable; the approval may be raised");
            true
        }
    }
}

/// Returns `true` only when no Wallet approval has been raised yet: either no
/// effect exists for `approval_request_id`, or the effect is still `Prepared`
/// AND live Wallet state confirms no approval record exists. Fails safe to
/// `false` if either store is unreadable or the approval already exists.
pub(in crate::api::gateway) async fn runtime_transaction_approval_confirmed_unraised(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    approval_request_id: &str,
) -> bool {
    let principal_id = authority.verified_context().principal_id();
    let effect_state = match load_transaction_effect_store(state, principal_id) {
        Ok(store) => find_effect_index(
            &store,
            &RuntimeTransactionLookup::ApprovalId(approval_request_id),
        )
        .map(|idx| store.effects[idx].state),
        Err(_) => return false,
    };
    match effect_state {
        None => true,
        Some(TransactionEffectState::Prepared) => {
            matches!(
                exact_wallet_approval_by_id(state, authority, approval_request_id).await,
                Ok(None)
            )
        }
        Some(_) => false,
    }
}

pub(in crate::api::gateway) fn runtime_transaction_approval_reason(
    state: &GatewayState,
    principal_id: &str,
    effect_id: &str,
) -> Option<String> {
    let store = load_transaction_effect_store(state, principal_id).ok()?;
    let index = find_effect_index(&store, &RuntimeTransactionLookup::EffectId(effect_id))?;
    store
        .effects
        .get(index)
        .map(|effect| effect.approval_reason.clone())
}

#[cfg(test)]
pub(in crate::api::gateway) fn save_test_transaction_effect_approval(
    state: &GatewayState,
    principal_id: &str,
    request: &RuntimeTransactionRequest,
    approval_request_id: &str,
) {
    let effect = RuntimeTransactionEffect {
        schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
        effect_id: request.effect_id.clone(),
        source: request.source.to_string(),
        authority: TransactionAuthorityBinding {
            principal_id: principal_id.to_string(),
            session_id: "sess-1".to_string(),
            proof_binding_id: Some("proof-1".to_string()),
            grant_id: "grant-1".to_string(),
            actor: "wallet".to_string(),
            launch_id: "launch-1".to_string(),
        },
        request_sha256: request.request_sha256.clone(),
        request_binding: json!({"stage": "approval"}),
        approval_request_id: approval_request_id.to_string(),
        wallet_request_sha256: format!("request:sha256:{}", "22".repeat(32)),
        approval_expires_at: 4_102_444_800,
        approval_reason: request.approval_reason.clone(),
        account_id: request.account_id.clone(),
        address: request.address.clone(),
        chain_namespace: request.chain_namespace.clone(),
        network: request.network.clone(),
        intent: json!({"to": request.to, "value": request.value, "data": request.data}),
        state: TransactionEffectState::ApprovalPending,
        approval_snapshot: None,
        signed_transaction: None,
        wallet_binding: None,
        wallet_transaction_hash: None,
        signed_result: None,
        receipt: None,
        external_fee_recovery: None,
        requested_audit_completed: false,
        projection_completed: false,
        completion_audit_completed: false,
        completion_error: None,
        finalized_creator_revert: false,
        stale_nonce_retired: false,
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    };
    let store = RuntimeTransactionEffectStore {
        schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
        principal_id: principal_id.to_string(),
        effects: vec![effect],
    };
    save_transaction_effect_store(state, &store).unwrap();
}

fn approved_request_effect_index(
    store: &RuntimeTransactionEffectStore,
    approval_request_id: &str,
    request: &RuntimeTransactionRequest,
) -> Result<usize, (StatusCode, String)> {
    let Some(index) = store
        .effects
        .iter()
        .position(|effect| effect.approval_request_id == approval_request_id)
    else {
        return Err((
            StatusCode::NOT_FOUND,
            "approved Runtime transaction effect not found".to_string(),
        ));
    };
    let effect = &store.effects[index];
    if effect.approval_snapshot.is_none() {
        return Err((
            StatusCode::CONFLICT,
            "approved Runtime transaction effect is missing its durable approval snapshot"
                .to_string(),
        ));
    }
    let expected_request_binding = transaction_request_binding(request);
    if effect.source != request.source
        || effect.request_sha256 != request.request_sha256
        || effect.request_binding != expected_request_binding
        || effect.account_id != request.account_id
        || !effect.address.eq_ignore_ascii_case(&request.address)
        || effect.chain_namespace != request.chain_namespace
        || effect.network != request.network
    {
        return Err((
            StatusCode::CONFLICT,
            "approved Runtime transaction recovery binding mismatch".to_string(),
        ));
    }
    Ok(index)
}

pub(in crate::api::gateway) fn wallet_request_id(effect_id: &str, phase: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"elastos.runtime.transaction-wallet-request/v1");
    digest.update([0]);
    digest.update(effect_id.as_bytes());
    digest.update([0]);
    digest.update(phase.as_bytes());
    let encoded = hex::encode(digest.finalize());
    format!("wallet-request:{}", &encoded[..32])
}

fn approval_actor(value: &Value) -> Option<&str> {
    value
        .get("requested_by_actor")
        .or_else(|| value.get("capsule_id"))
        .and_then(Value::as_str)
}

fn required_value_str<'a>(value: &'a Value, field: &str) -> Result<&'a str, (StatusCode, String)> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("Wallet transaction approval is missing {field}"),
            )
        })
}

fn wallet_unavailable(err: anyhow::Error) -> (StatusCode, String) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!("wallet-provider unavailable: {err}"),
    )
}

#[cfg(test)]
#[path = "gateway_transaction_effects/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "gateway_tests/cs_child_saves/transaction_rows.rs"]
mod cs_rows;
