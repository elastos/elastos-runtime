use super::*;
use elastos_wallet_contract::ValidatedChainOutcomeBindingV1;
use serde_json::{json, Value};

pub(in crate::api::gateway) fn purchase_receipt_has_mined_status(receipt: &Value) -> bool {
    matches!(
        receipt.pointer("/receipt/status").and_then(Value::as_str),
        Some("0x0" | "0x1")
    ) && receipt
        .pointer("/receipt/blockNumber")
        .and_then(Value::as_str)
        .is_some()
}

/// Older records may hold a connector's transaction lookup as confirmation.
/// Settle the same purchase only after the original or its verified fee
/// replacement has a mined receipt.
pub(in crate::api::gateway) async fn confirm_recorded_purchase_stage(
    state: &GatewayState,
    principal_id: &str,
    stage: &crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord,
    confirmed: crate::protected_content_runtime::RuntimeCustodyConfirmedPurchaseStage,
) -> anyhow::Result<crate::protected_content_runtime::RuntimeCustodyConfirmedPurchaseStage> {
    if !matches!(
        &confirmed.wallet_binding,
        ValidatedChainOutcomeBindingV1::ExternalConnector { .. }
    ) || purchase_receipt_has_mined_status(&confirmed.chain_observation)
    {
        return Ok(confirmed);
    }
    if let Some(replacement) =
        settled_external_fee_replacement(state, principal_id, &stage.effect_id)
    {
        return Ok(
            crate::protected_content_runtime::RuntimeCustodyConfirmedPurchaseStage {
                chain_transaction: replacement.transaction_hash,
                wallet_binding: replacement.binding,
                chain_observation: replacement.chain_observation,
                confirmed_at: replacement.confirmed_at,
            },
        );
    }
    let receipt = wallet_chain_provider_data(
        state,
        json!({ "op": "receipt", "network": stage.network, "hash": confirmed.chain_transaction }),
    )
    .await;
    if let Ok(receipt) = receipt {
        if purchase_receipt_has_mined_status(&receipt)
            && receipt.get("network").and_then(Value::as_str) == Some(stage.network.as_str())
            && receipt
                .pointer("/receipt/transactionHash")
                .and_then(Value::as_str)
                .is_some_and(|hash| hash.eq_ignore_ascii_case(&confirmed.chain_transaction))
        {
            return Ok(
                crate::protected_content_runtime::RuntimeCustodyConfirmedPurchaseStage {
                    chain_observation: receipt,
                    ..confirmed
                },
            );
        }
    }
    Err(custody_buy::runtime_custody_buy_progress(
        crate::protected_content_runtime::RuntimeCustodyBuyProgress::waiting(
            crate::protected_content_runtime::RuntimeCustodyBuyStage::ChainSettlement,
        )
        .with_fee_replacement(runtime_fee_replacement_effect_id(
            state,
            principal_id,
            &stage.effect_id,
        )),
        line!(),
    ))
}

/// Retire a listing-package attempt after decline, a mined revert, or a
/// permanently unlandable nonce.
pub(in crate::api::gateway) fn retire_runtime_listing_attempt(
    state: &GatewayState,
    purchase: &crate::protected_content_runtime::RuntimeCustodyPurchaseRecord,
) -> anyhow::Result<()> {
    let retired =
        crate::protected_content_market::retire_runtime_listing_purchase(&state.data_dir, purchase)
            .map_err(purchase_unavailable!())?;
    tracing::debug!(
        effect_id = %purchase.acquisition_stage.effect_id,
        retired,
        "runtime custody purchase: local attempt retired"
    );
    Ok(())
}

/// A listing-package buy the chain mined and reverted: its effect is spent
/// and paid nothing.
pub(in crate::api::gateway) fn runtime_listing_buy_reverted(
    state: &GatewayState,
    purchase: &crate::protected_content_runtime::RuntimeCustodyPurchaseRecord,
) -> anyhow::Error {
    tracing::warn!(
        effect_id = %purchase.acquisition_stage.effect_id,
        "runtime custody purchase: the buy transaction was mined and reverted"
    );
    match retire_runtime_listing_attempt(state, purchase) {
        Ok(()) => {
            super::runtime_market_buy_refused(RuntimeMarketBuyRefusal::TransactionReverted, line!())
        }
        Err(error) => error,
    }
}
