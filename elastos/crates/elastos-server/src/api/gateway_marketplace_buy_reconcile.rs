use super::gateway_marketplace_buy::{
    retire_runtime_market_attempt, runtime_market_attempt_superseded,
    runtime_market_attempt_unraised, runtime_market_buy_custody_guard,
    runtime_market_buy_mined_reverted, runtime_market_buy_refused, runtime_market_current_offer,
    runtime_market_item_already_owned, runtime_market_terms_changed,
};
use super::*;

pub(super) async fn runtime_market_buy_reverted(
    state: &GatewayState,
    purchase: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
    failure: anyhow::Error,
) -> anyhow::Error {
    tracing::warn!(
        effect_id = %purchase.acquisition_stage.effect_id,
        "market purchase: the buy transaction was mined and reverted"
    );
    match retire_runtime_market_attempt(state, purchase) {
        Ok(true) => {}
        Ok(false) => {
            return runtime_market_attempt_superseded(
                crate::protected_content_runtime::RuntimeCustodyBuyStage::ChainSettlement,
                line!(),
            )
        }
        Err(error) => return error,
    }
    match read_runtime_custody_purchase_plan(state, &purchase.item, &purchase.offer.seller).await {
        Ok(plan) => match runtime_market_terms_changed(&purchase.offer, plan.as_ref()) {
            Some(refusal) => runtime_market_buy_refused(refusal, line!()),
            None => failure,
        },
        Err(error) => {
            tracing::debug!(
                error = %format!("{error:#}"),
                "market purchase: the offer could not be re-read after a revert"
            );
            failure
        }
    }
}

pub(super) async fn runtime_market_await_buy_evidence(
    state: &GatewayState,
    purchase: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
    confirmed_buy: &crate::protected_content_runtime::RuntimeCustodyConfirmedPurchaseStage,
    persist: &impl Fn(
        &mut crate::protected_content_market::RuntimeMarketPurchaseRecord,
    ) -> anyhow::Result<bool>,
) -> anyhow::Error {
    if runtime_market_buy_mined_reverted(
        state,
        &purchase.item.network,
        &confirmed_buy.chain_transaction,
    )
    .await
    {
        let failure =
            runtime_market_buy_refused(RuntimeMarketBuyRefusal::TransactionReverted, line!());
        return runtime_market_buy_reverted(state, purchase, failure).await;
    }
    reconcile_legacy_protected_content_purchase(
        state,
        &purchase.principal_id,
        &purchase.acquisition_stage.effect_id,
    )
    .await;
    if let Err(error) = persist(&mut purchase.clone()) {
        return error;
    }
    runtime_custody_buy_progress(
        crate::protected_content_runtime::RuntimeCustodyBuyProgress::waiting(
            crate::protected_content_runtime::RuntimeCustodyBuyStage::AccessEvidence,
        ),
        line!(),
    )
}

/// A saved attempt can ask for an unsigned stage only while its original
/// terms and allowance target still match the live offer.
pub(super) async fn runtime_market_offer_change(
    state: &GatewayState,
    purchase: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
) -> anyhow::Result<Option<RuntimeMarketBuyRefusal>> {
    let plan =
        read_runtime_custody_purchase_plan(state, &purchase.item, &purchase.offer.seller).await?;
    Ok(
        runtime_market_terms_changed(&purchase.offer, plan.as_ref()).or_else(|| {
            let listing = &plan.as_ref()?.verified_listing;
            (purchase.offer.payment_processor != listing.payment_processor).then(|| {
                RuntimeMarketBuyRefusal::TermsChanged {
                    current: runtime_market_current_offer(listing),
                }
            })
        }),
    )
}

pub(super) async fn check_unraised_market_offer(
    state: &GatewayState,
    purchase: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
) -> anyhow::Result<()> {
    if let Some(refusal) = runtime_market_offer_change(state, purchase).await? {
        retire_runtime_market_attempt(state, purchase)?;
        return Err(runtime_market_buy_refused(refusal, line!()));
    }
    Ok(())
}

/// Before the first Wallet request, so no approval gas is spent on a buy the
/// chain would refuse. An unread balance refuses nothing: the chain decides.
pub(super) async fn runtime_market_buy_funds_guard(
    state: &GatewayState,
    network: &str,
    offer: &crate::protected_content_market::RuntimeMarketOffer,
    buyer: &str,
) -> anyhow::Result<()> {
    match read_market_pay_token_balance(state, network, &offer.pay_token, buyer).await {
        Ok(held) if market_balance_below_price(&held, &offer.price) == Some(true) => {
            return Err(runtime_market_buy_refused(
                RuntimeMarketBuyRefusal::InsufficientBalance,
                line!(),
            ));
        }
        Ok(_) => {}
        Err(error) => {
            tracing::debug!(
                ?error,
                "market purchase: buyer balance unread; the chain decides"
            );
            return Ok(());
        }
    }
    if !offer
        .pay_token
        .eq_ignore_ascii_case(RUNTIME_CUSTODY_NATIVE_PAY_TOKEN)
    {
        match read_market_pay_token_balance(state, network, RUNTIME_CUSTODY_NATIVE_PAY_TOKEN, buyer)
            .await
        {
            Ok(native) if market_balance_below_price(&native, "0x1") == Some(true) => {
                return Err(runtime_market_buy_refused(
                    RuntimeMarketBuyRefusal::InsufficientGas,
                    line!(),
                ));
            }
            Ok(_) => {}
            Err(error) => {
                tracing::debug!(
                    ?error,
                    "market purchase: buyer native gas balance unread; the chain decides"
                );
            }
        }
    }
    Ok(())
}

/// Inspect a recorded attempt under `runtime_market_purchase_driver_lock`.
/// Returns `Ok(true)` if a stale unraised/unsigned attempt was retired (so the
/// caller proceeds as a fresh purchase), or `Ok(false)` to keep/resume `attempt`.
pub(super) async fn preflight_existing_market_attempt(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    attempt: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
    item: &crate::protected_content_market::RuntimeMarketItem,
    asset_uri: &str,
    agreed: &crate::protected_content_market::RuntimeMarketOffer,
) -> anyhow::Result<bool> {
    if !attempt.item.same_item_as(item) || attempt.asset_uri != asset_uri {
        return Err(runtime_market_buy_denied_missing_for_reconcile());
    }
    if runtime_market_attempt_unraised(state, attempt) {
        if attempt.offer.same_terms_as(agreed) {
            runtime_market_buy_custody_guard(state, item, asset_uri).await?;
            // Only the first unsigned request can still avoid approval costs.
            // A later balance must not block collection of a dispatched payment.
            runtime_market_buy_funds_guard(state, &item.network, &attempt.offer, &attempt.address)
                .await?;
            return Ok(false);
        }
        return retire_runtime_market_attempt(state, attempt);
    }
    if let crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
        confirmed_approval,
        confirmed_buy: None,
    } = &attempt.progress
    {
        if let Ok(Some(refusal)) = runtime_market_offer_change(state, attempt).await {
            let stage = if confirmed_approval.is_none() {
                attempt
                    .approval_stage
                    .as_ref()
                    .unwrap_or(&attempt.acquisition_stage)
            } else {
                &attempt.acquisition_stage
            };
            let buy_never_raised = confirmed_approval.is_some()
                && !runtime_transaction_approval_raised(
                    state,
                    &attempt.principal_id,
                    &stage.approval_request_id,
                );
            let closed = buy_never_raised
                || close_unsigned_market_purchase_approval(state, authority, stage)
                    .await
                    .unwrap_or(false);
            if closed && retire_runtime_market_attempt(state, attempt)? {
                if attempt.offer.seller.eq_ignore_ascii_case(&agreed.seller) {
                    return Err(runtime_market_buy_refused(refusal, line!()));
                }
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// When a buy stage ends in `CannotLand`, confirm on chain whether a speed-up
/// replacement already granted access before retiring the purchase attempt.
pub(super) async fn retire_buy_cannot_land_or_already_owned(
    state: &GatewayState,
    purchase: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
    buyer_account: &RuntimeCustodyCreatorAccount,
) -> anyhow::Result<()> {
    if runtime_market_item_already_owned(
        state,
        &purchase.principal_id,
        &purchase.item,
        buyer_account,
    )
    .await?
    {
        retire_runtime_market_attempt(state, purchase)?;
        return Err(runtime_market_buy_refused(
            RuntimeMarketBuyRefusal::AlreadyOwned,
            line!(),
        ));
    }
    retire_runtime_market_attempt(state, purchase)?;
    Ok(())
}

fn runtime_market_buy_denied_missing_for_reconcile() -> anyhow::Error {
    tracing::warn!(line = line!(), "Runtime market buy failed closed");
    anyhow::anyhow!("{}:{}", file!(), line!())
        .context(crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE)
}
