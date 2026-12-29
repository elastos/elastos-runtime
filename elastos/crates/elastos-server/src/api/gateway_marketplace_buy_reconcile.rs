use super::gateway_marketplace_buy::{
    retire_runtime_market_attempt, runtime_market_attempt_superseded, runtime_market_buy_refused,
    runtime_market_current_offer, runtime_market_terms_changed,
};
use super::*;

/// Fallback signal only: an error whose chain names a revert (the node keeps
/// its own verdict in the message). The mined receipt's `status` is the
/// authoritative signal; a revert known only from these words proves nothing
/// is spent, so its attempt is kept and the answer is the plain failure (M1).
pub(super) fn runtime_market_buy_error_is_revert(error: &anyhow::Error) -> bool {
    format!("{error:#}").to_ascii_lowercase().contains("revert")
}

/// A receipt -- as a completion carries it, or as the `receipt` op answers --
/// whose `status` says the transaction was mined and reverted.
pub(super) fn runtime_market_receipt_reverted(receipt: Option<&serde_json::Value>) -> bool {
    receipt
        .and_then(|receipt| receipt.pointer("/receipt/status"))
        .and_then(serde_json::Value::as_str)
        == Some("0x0")
}

/// What the chain's receipt says about a confirmed buy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeMarketBuyReceipt {
    /// Mined, `status` 0x1: the buy landed.
    Succeeded,
    /// Mined, `status` 0x0: the buy reverted.
    Reverted,
    /// Absent, unreadable, or not this transaction's.
    Unknown,
}

/// `receipt`'s verdict on transaction `hash` on `network`, when it is a
/// receipt of that transaction; `Unknown` otherwise.
fn runtime_market_receipt_verdict(
    receipt: &serde_json::Value,
    network: &str,
    hash: &str,
) -> RuntimeMarketBuyReceipt {
    let about_this_buy = receipt.get("network").and_then(serde_json::Value::as_str)
        == Some(network)
        && receipt
            .pointer("/receipt/transactionHash")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|observed| observed.eq_ignore_ascii_case(hash));
    match receipt
        .pointer("/receipt/status")
        .and_then(serde_json::Value::as_str)
    {
        Some("0x1") if about_this_buy => RuntimeMarketBuyReceipt::Succeeded,
        Some("0x0") if about_this_buy => RuntimeMarketBuyReceipt::Reverted,
        _ => RuntimeMarketBuyReceipt::Unknown,
    }
}

/// The confirmed buy `hash`'s receipt: the one the Wallet observed when the
/// buy confirmed (`observed`), or else the chain's own answer now. Anything
/// the chain cannot answer, or a receipt that is absent or not for this
/// transaction, is `Unknown`: the attempt keeps waiting, never decided on a
/// guess.
async fn runtime_market_buy_receipt(
    state: &GatewayState,
    network: &str,
    hash: &str,
    observed: Option<&serde_json::Value>,
) -> RuntimeMarketBuyReceipt {
    if let Some(verdict) = observed
        .map(|receipt| runtime_market_receipt_verdict(receipt, network, hash))
        .filter(|verdict| *verdict != RuntimeMarketBuyReceipt::Unknown)
    {
        return verdict;
    }
    // Reads the latest block, not a finalized one. Acceptable: a reorg that
    // un-reverts this buy leaves the item owned, and the next attempt's
    // already_owned check refuses to buy it again.
    match wallet_chain_provider_data(
        state,
        serde_json::json!({ "op": "receipt", "network": network, "hash": hash }),
    )
    .await
    {
        Ok(answer) => runtime_market_receipt_verdict(&answer, network, hash),
        Err((status, message)) => {
            tracing::debug!(
                status = status.as_u16(),
                error = %message,
                "market purchase: the buy receipt could not be read"
            );
            RuntimeMarketBuyReceipt::Unknown
        }
    }
}

/// Whether the confirmed buy transaction `hash` was mined and reverted, as
/// the chain's own receipt says. Anything the chain cannot answer, or a
/// receipt that is absent or not for this transaction, is "not known to have
/// reverted": the attempt keeps waiting, never retired on a guess.
pub(super) async fn runtime_market_buy_mined_reverted(
    state: &GatewayState,
    network: &str,
    hash: &str,
) -> bool {
    runtime_market_buy_receipt(state, network, hash, None).await
        == RuntimeMarketBuyReceipt::Reverted
}

/// Refuse a fresh or unraised buy, before any Wallet request, unless this Home
/// can reach the pool that keeps the item's keys (after cached lookup and one
/// read-only discovery attempt). Fails closed when custody cannot be checked.
pub(super) async fn runtime_market_buy_custody_guard(
    state: &GatewayState,
    item: &crate::protected_content_market::RuntimeMarketItem,
    asset_uri: &str,
) -> anyhow::Result<()> {
    let folder_cid = asset_uri
        .strip_prefix("elastos://")
        .ok_or_else(|| runtime_market_buy_unavailable_for_reconcile(line!()))?;
    runtime_market_buy_custody_verdict(
        runtime_market_buy_item_custody(state, item, folder_cid).await,
    )
}

/// Same prepayment custody guard as [`runtime_market_buy_custody_guard`],
/// reusing shared metadata already read for eligibility verification.
pub(super) async fn runtime_market_buy_custody_guard_with_metadata(
    state: &GatewayState,
    item: &crate::protected_content_market::RuntimeMarketItem,
    folder_cid: &str,
    metadata: &serde_json::Value,
) -> anyhow::Result<()> {
    runtime_market_buy_custody_verdict(
        super::gateway_marketplace_listing::runtime_market_buy_item_custody_with_metadata(
            state, item, folder_cid, metadata,
        )
        .await,
    )
}

/// Map one [`MarketItemCustody`] answer to the prepayment guard decision.
/// No rights-only purchases are permitted in RC5 (`NotHeldHere` fails closed).
pub(crate) fn runtime_market_buy_custody_verdict(custody: MarketItemCustody) -> anyhow::Result<()> {
    match custody {
        MarketItemCustody::Pool => Ok(()),
        MarketItemCustody::Unresolved => Err(runtime_market_buy_refused(
            RuntimeMarketBuyRefusal::CustodyElsewhere,
            line!(),
        )),
        MarketItemCustody::Unknown => {
            tracing::debug!(
                "market purchase: custody cannot be compared now; refused before payment"
            );
            Err(runtime_market_buy_unavailable_for_reconcile(line!()))
        }
        MarketItemCustody::NotHeldHere => Err(runtime_market_buy_refused(
            RuntimeMarketBuyRefusal::CompatibilityUnverified,
            line!(),
        )),
    }
}

/// Whether `attempt` has asked the Wallet for nothing yet: no stage
/// confirmed, and the first stage's approval never raised.
pub(super) fn runtime_market_attempt_unraised(
    state: &GatewayState,
    attempt: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
) -> bool {
    let crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
        confirmed_approval: None,
        confirmed_buy: None,
    } = &attempt.progress
    else {
        return false;
    };
    let first = attempt
        .approval_stage
        .as_ref()
        .unwrap_or(&attempt.acquisition_stage);
    !runtime_transaction_approval_raised(state, &attempt.principal_id, &first.approval_request_id)
}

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
    let first_stage = attempt
        .approval_stage
        .as_ref()
        .unwrap_or(&attempt.acquisition_stage);
    let pending_none = matches!(
        &attempt.progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
            confirmed_approval: None,
            confirmed_buy: None,
        }
    );
    if runtime_market_attempt_unraised(state, attempt)
        || (pending_none
            && runtime_transaction_approval_confirmed_unraised(
                state,
                authority,
                &first_stage.approval_request_id,
            )
            .await)
    {
        if attempt.offer.same_terms_as(agreed) {
            // Only an attempt confirmed unraised in Runtime and Wallet can
            // still avoid approval costs. A later custody or balance change
            // must not block reconciliation of a raised or completed payment.
            runtime_market_buy_custody_guard(state, item, asset_uri).await?;
            runtime_market_buy_funds_guard(state, &item.network, &attempt.offer, &attempt.address)
                .await?;
            return Ok(false);
        }
        if runtime_market_attempt_unraised(state, attempt) {
            return retire_runtime_market_attempt(state, attempt);
        }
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

fn runtime_market_buy_denied_missing_for_reconcile() -> anyhow::Error {
    tracing::warn!(line = line!(), "Runtime market buy failed closed");
    anyhow::anyhow!("{}:{}", file!(), line!())
        .context(crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE)
}

fn runtime_market_buy_unavailable_for_reconcile(line: u32) -> anyhow::Error {
    tracing::warn!(line, "Runtime custody purchase failed closed");
    anyhow::anyhow!("{}:{line}", file!())
        .context(crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE)
}

/// Checks current on-chain access for `buyer_account` against `item` (by proven
/// KID when present, else by item key), failing closed if the chain cannot
/// answer so historical completed records never trigger an accidental re-buy.
pub(super) async fn buyer_currently_has_chain_access(
    state: &GatewayState,
    item: &crate::protected_content_market::RuntimeMarketItem,
    buyer_account: &RuntimeCustodyCreatorAccount,
    request_id: &str,
) -> anyhow::Result<bool> {
    let access = match item.kid.as_deref() {
        Some(kid) => {
            resolve_runtime_custody_item_access(
                state,
                &item.chain_namespace,
                &item.network,
                kid,
                buyer_account,
                request_id,
            )
            .await
        }
        None => resolve_runtime_market_item_access(state, item, buyer_account, request_id).await,
    }
    .map_err(|_| runtime_market_buy_unavailable_for_reconcile(line!()))?;
    Ok(access.is_some())
}

/// Archives any completed/granted listing-package purchase for `item` owned by
/// `owner` when the caller has already proven `owner` no longer holds on-chain
/// access. Records belonging to a different wallet account are left intact.
pub(super) fn archive_terminal_listing_purchase_for_item(
    data_dir: &std::path::Path,
    principal_id: &str,
    item: &crate::protected_content_market::RuntimeMarketItem,
    owner: &RuntimeCustodyCreatorAccount,
) -> anyhow::Result<()> {
    if let Some(listing_purchase) =
        crate::protected_content_runtime::load_runtime_custody_purchase_for_chain_item(
            data_dir,
            principal_id,
            &item.chain_namespace,
            &item.ledger,
            &item.token_id,
        )?
    {
        let same_owner = listing_purchase.account_id == owner.account_id
            && listing_purchase
                .address
                .eq_ignore_ascii_case(&owner.address);
        if same_owner
            && matches!(
                listing_purchase.progress,
                crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
                    | crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Granted { .. }
            )
        {
            let _ = crate::protected_content_runtime::archive_completed_runtime_custody_purchase(
                data_dir,
                &listing_purchase,
            )?;
        }
    }
    Ok(())
}

/// Checks whether a terminal listing-package purchase still reflects live
/// on-chain ownership. If not, archives both the listing record and any
/// completed market record for the same chain item and wallet owner, returning
/// `Ok(false)` so the caller can proceed with a fresh purchase and fresh
/// explicit consent.
pub(super) async fn terminal_listing_purchase_still_owned(
    state: &GatewayState,
    principal_id: &str,
    item: &crate::protected_content_market::RuntimeMarketItem,
    existing: &crate::protected_content_runtime::RuntimeCustodyPurchaseRecord,
    buyer_account: &RuntimeCustodyCreatorAccount,
) -> anyhow::Result<bool> {
    let check_id = format!("listing-purchase-recheck:{}", existing.mint_id);
    if buyer_currently_has_chain_access(state, item, buyer_account, &check_id).await? {
        return Ok(true);
    }
    let _ = crate::protected_content_runtime::archive_completed_runtime_custody_purchase(
        &state.data_dir,
        existing,
    )
    .map_err(|_| runtime_market_buy_unavailable_for_reconcile(line!()))?;
    if let Some(market_purchase) =
        crate::protected_content_market::load_runtime_market_purchase_by_key(
            &state.data_dir,
            principal_id,
            &item.chain_namespace,
            &item.ledger,
            &item.token_id,
        )
        .map_err(|_| runtime_market_buy_unavailable_for_reconcile(line!()))?
    {
        let same_owner = market_purchase.account_id == buyer_account.account_id
            && market_purchase
                .address
                .eq_ignore_ascii_case(&buyer_account.address);
        if same_owner
            && matches!(
                market_purchase.progress,
                crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
            )
        {
            let _ = crate::protected_content_market::archive_completed_runtime_market_purchase(
                &state.data_dir,
                principal_id,
                &market_purchase.item,
                &market_purchase.attempt_id,
            )
            .map_err(|_| runtime_market_buy_unavailable_for_reconcile(line!()))?;
        }
    }
    Ok(false)
}

/// Checks whether a cross-path market purchase record blocks a listing-package
/// `buy`. Pending attempts always block; completed ones block only while the
/// recorded owner still holds live on-chain access (otherwise archived for history).
pub(super) async fn listing_buy_market_record_blocks(
    state: &GatewayState,
    principal_id: &str,
    item: &crate::protected_content_market::RuntimeMarketItem,
    market_purchase: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
) -> anyhow::Result<bool> {
    if !matches!(
        market_purchase.progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
    ) {
        return Ok(true);
    }
    let recorded_buyer = RuntimeCustodyCreatorAccount {
        account_id: market_purchase.account_id.clone(),
        address: market_purchase.address.clone(),
        external_signer: false,
        connector_id: None,
    };
    let check_id = format!("listing-market-recheck:{}", market_purchase.attempt_id);
    if buyer_currently_has_chain_access(state, item, &recorded_buyer, &check_id).await? {
        return Ok(true);
    }
    let _ = crate::protected_content_market::archive_completed_runtime_market_purchase(
        &state.data_dir,
        principal_id,
        &market_purchase.item,
        &market_purchase.attempt_id,
    )
    .map_err(|_| runtime_market_buy_unavailable_for_reconcile(line!()))?;
    Ok(false)
}
