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

/// The funds reasons an ERC-20 pay token gives when the chain estimates a
/// purchase stage, before anything is signed. Any other refusal is `None`:
/// it stays the plain failure, its attempt kept (M1).
pub(super) fn runtime_custody_stage_funds_refusal(
    error: &(StatusCode, String),
) -> Option<RuntimeMarketBuyRefusal> {
    let message = error.1.to_ascii_lowercase();
    if message.contains("eth_estimategas") && message.contains("insufficient funds") {
        return Some(RuntimeMarketBuyRefusal::InsufficientGas);
    }
    if !message.contains("eth_estimategas") || !message.contains("execution reverted") {
        return None;
    }
    if message.contains("transfer amount exceeds balance") {
        Some(RuntimeMarketBuyRefusal::InsufficientBalance)
    } else if message.contains("transfer amount exceeds allowance")
        || message.contains("insufficient allowance")
    {
        Some(RuntimeMarketBuyRefusal::InsufficientAllowance)
    } else {
        None
    }
}

#[cfg(test)]
mod funds_refusal_tests {
    use super::*;

    fn rpc_refusal(reason: &str) -> (StatusCode, String) {
        (
            StatusCode::BAD_REQUEST,
            format!(
                "upstream_rpc_error: EVM RPC request rejected: eth_estimateGas: code 3: execution reverted: {reason}: data \"0x08c379a0\""
            ),
        )
    }

    fn code(error: &(StatusCode, String)) -> Option<&'static str> {
        runtime_custody_stage_funds_refusal(error).map(|refusal| refusal.code())
    }

    #[test]
    fn an_estimate_refused_for_balance_is_insufficient_balance() {
        let error = rpc_refusal("ERC20: transfer amount exceeds balance");
        assert_eq!(code(&error), Some("insufficient_balance"));
    }

    #[test]
    fn an_estimate_refused_for_allowance_is_insufficient_allowance() {
        for reason in [
            "ERC20: transfer amount exceeds allowance",
            "ERC20: insufficient allowance",
        ] {
            assert_eq!(
                code(&rpc_refusal(reason)),
                Some("insufficient_allowance"),
                "{reason}"
            );
        }
    }

    #[test]
    fn an_estimate_refused_for_gas_is_insufficient_gas() {
        let error = (
            StatusCode::BAD_REQUEST,
            "upstream_rpc_error: EVM RPC request rejected: eth_estimateGas: code -32000: insufficient funds for gas * price + value".to_string(),
        );
        assert_eq!(code(&error), Some("insufficient_gas"));
    }

    #[test]
    fn any_other_refusal_stays_the_plain_failure() {
        assert_eq!(code(&rpc_refusal("Marketplace: listing closed")), None);
        // The words alone, outside an estimate revert, are not the chain's verdict.
        assert_eq!(
            code(&(
                StatusCode::BAD_GATEWAY,
                "upstream unreachable: transfer amount exceeds balance".to_string()
            )),
            None
        );
        assert_eq!(
            code(&(
                StatusCode::BAD_REQUEST,
                "eth_sendRawTransaction: execution reverted: ERC20: transfer amount exceeds balance"
                    .to_string()
            )),
            None
        );
        assert_eq!(
            code(&(
                StatusCode::BAD_REQUEST,
                "eth_sendRawTransaction: code -32000: insufficient funds for gas * price + value"
                    .to_string()
            )),
            None
        );
    }
}
