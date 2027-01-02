use axum::http::StatusCode;

use super::{
    chain_has_not_seen_transaction, runtime_custody_buy_progress, runtime_market_buy_refused,
    RuntimeCustodyCreatorAccount, RuntimeCustodyPurchaseStageOutcome, RuntimeMarketBuyRefusal,
};

pub(super) fn classify_purchase_completion_error(
    error: &(StatusCode, String),
) -> Option<RuntimeCustodyPurchaseStageOutcome> {
    let (status, message) = error;
    if *status == StatusCode::BAD_REQUEST
        && message == super::super::gateway_transaction_effects::TRANSACTION_APPROVAL_REJECTED
    {
        return Some(RuntimeCustodyPurchaseStageOutcome::Declined);
    }
    if *status == StatusCode::BAD_REQUEST
        && message == super::super::gateway_transaction_effects::TRANSACTION_APPROVAL_EXPIRED
    {
        return Some(RuntimeCustodyPurchaseStageOutcome::Expired);
    }
    if message == super::super::gateway_transaction_effects::TRANSACTION_APPROVAL_HANDOFF_EXPIRED
        || message
            == super::super::gateway_transaction_effects::TRANSACTION_PURCHASE_OUTCOME_UNKNOWN
    {
        return Some(RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult);
    }
    if *status == StatusCode::CONFLICT
        && message == super::super::gateway_transaction_effects::TRANSACTION_EFFECT_CANNOT_LAND
    {
        return Some(RuntimeCustodyPurchaseStageOutcome::CannotLand);
    }
    if chain_has_not_seen_transaction(error)
        || (*status == StatusCode::SERVICE_UNAVAILABLE
            && message.starts_with("Chain reconciliation was unavailable:"))
    {
        return Some(RuntimeCustodyPurchaseStageOutcome::AwaitingChainSettlement(
            None,
        ));
    }
    None
}

pub(super) fn should_retire_purchase_stage_outcome(
    outcome: &RuntimeCustodyPurchaseStageOutcome,
) -> bool {
    matches!(
        outcome,
        RuntimeCustodyPurchaseStageOutcome::Declined
            | RuntimeCustodyPurchaseStageOutcome::Expired
            | RuntimeCustodyPurchaseStageOutcome::CannotLand
    )
}

/// Answers a non-terminal purchase stage in typed form naming the wallet step
/// and account the approval belongs to.
pub(in crate::api::gateway) fn runtime_custody_buy_stage_answer(
    outcome: RuntimeCustodyPurchaseStageOutcome,
    stage: crate::protected_content_runtime::RuntimeCustodyBuyStage,
    buyer_account: &RuntimeCustodyCreatorAccount,
    line: u32,
) -> anyhow::Error {
    match outcome {
        RuntimeCustodyPurchaseStageOutcome::Confirmed(_) => {
            super::purchase_unavailable_missing!()()
        }
        RuntimeCustodyPurchaseStageOutcome::AwaitingApproval => runtime_custody_buy_progress(
            crate::protected_content_runtime::RuntimeCustodyBuyProgress::awaiting_approval(
                stage,
                buyer_account.external_signer,
                buyer_account.connector_id.as_deref(),
            ),
            line,
        ),
        RuntimeCustodyPurchaseStageOutcome::AwaitingChainSettlement(fee_replacement) => {
            runtime_custody_buy_progress(
                crate::protected_content_runtime::RuntimeCustodyBuyProgress::waiting(
                    crate::protected_content_runtime::RuntimeCustodyBuyStage::ChainSettlement,
                )
                .with_fee_replacement(fee_replacement),
                line,
            )
        }
        RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult => {
            runtime_custody_buy_progress(
                crate::protected_content_runtime::RuntimeCustodyBuyProgress::waiting(
                    crate::protected_content_runtime::RuntimeCustodyBuyStage::ExternalWalletResult,
                ),
                line,
            )
        }
        RuntimeCustodyPurchaseStageOutcome::CannotLand => {
            runtime_market_buy_refused(RuntimeMarketBuyRefusal::TransactionCannotLand, line)
        }
        RuntimeCustodyPurchaseStageOutcome::Declined => anyhow::Error::new(
            crate::protected_content_runtime::RuntimeCustodyBuyProgress::declined(),
        )
        .context(crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE),
        RuntimeCustodyPurchaseStageOutcome::Expired => anyhow::Error::new(
            crate::protected_content_runtime::RuntimeCustodyBuyProgress::expired(),
        )
        .context(crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE),
    }
}

/// Returns the confirmed approval and buy stages currently recorded on a
/// `Pending` purchase; panics on terminal purchases which return early.
pub(in crate::api::gateway) fn pending_stages(
    progress: &crate::protected_content_runtime::RuntimeCustodyPurchaseProgress,
) -> (
    Option<crate::protected_content_runtime::RuntimeCustodyConfirmedPurchaseStage>,
    Option<crate::protected_content_runtime::RuntimeCustodyConfirmedPurchaseStage>,
) {
    match progress {
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
            confirmed_approval,
            confirmed_buy,
        } => (confirmed_approval.clone(), confirmed_buy.clone()),
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
        | crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Granted { .. } => {
            unreachable!("terminal purchases return early before reaching stage-progress reads")
        }
    }
}
