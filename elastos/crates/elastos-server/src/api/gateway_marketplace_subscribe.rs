//! `subscribe_plan`: pay one v3 channel subscription plan through this Home's
//! Wallet (Marketplace Subscribe).
//!
//! The same stages as `buy_offer`, with the same stage helpers: an ERC-20
//! approval when the plan needs one, then `subscribePlan`. The chain decides
//! every term: the market must vouch for the channel, the plan is read at a
//! corroborated block, and the payment is complete only once the chain
//! reports the subscription active for the paying account. One attempt per
//! (principal, chain, channel); a second press resumes it.

use super::*;
use crate::protected_content_runtime::RuntimeCustodyBuyStage;
use crate::protected_content_subscription::{
    create_runtime_subscription, load_runtime_subscription, retire_runtime_subscription,
    runtime_subscription_driver_lock, update_runtime_subscription, RuntimeSubscribePlanInput,
    RuntimeSubscriptionCreateOutcome, RuntimeSubscriptionKey, RuntimeSubscriptionProgress,
    RuntimeSubscriptionRecord, RuntimeSubscriptionTerms, RUNTIME_SUBSCRIPTION_SCHEMA_V1,
};

const SUBSCRIBE_COMPLETE_SCHEMA_V1: &str = "elastos.marketplace.subscribe-complete/v1";
const CHANNEL_SUBSCRIPTION_SCHEMA_V1: &str = "elastos.chain.channel-subscription/v1";
const SUBSCRIBE_REQUEST_DOMAIN_V1: &str = "elastos.marketplace.subscribe-request/v1";
/// The Wallet effect operations of a subscription payment, by stage.
pub(in crate::api::gateway) const SUBSCRIBE_APPROVAL_OPERATION: &str =
    "marketplace_subscription_approval";
pub(in crate::api::gateway) const SUBSCRIBE_PAYMENT_OPERATION: &str =
    "marketplace_subscription_subscribe";

/// A `subscribe_plan` answer the page decides on as data. Codes shared with
/// a purchase (reverts, funds, a nonce spent) stay `RuntimeMarketBuyRefusal`.
#[derive(Debug)]
pub(crate) enum RuntimeSubscribeRefusal {
    /// The plan is not what the person agreed to, or is no longer offered.
    /// `current` is the plan as the chain states it now.
    TermsChanged {
        current: serde_json::Value,
    },
    /// A payment to this channel on other terms is already under way.
    AttemptInProgress {
        current: serde_json::Value,
    },
    AlreadySubscribed,
    OwnChannel,
    /// The market does not vouch for the channel: not acknowledged, no
    /// subscriptions, or no processor bound to it.
    ChannelUnavailable,
}

impl RuntimeSubscribeRefusal {
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::TermsChanged { .. } => "terms_changed",
            Self::AttemptInProgress { .. } => "attempt_in_progress",
            Self::AlreadySubscribed => "already_subscribed",
            Self::OwnChannel => "own_channel",
            Self::ChannelUnavailable => "channel_unavailable",
        }
    }

    pub(crate) fn project_onto(&self, response: &mut serde_json::Value) {
        response["code"] = serde_json::Value::String(self.code().to_string());
        if let Self::TermsChanged { current } | Self::AttemptInProgress { current } = self {
            response["current"] = current.clone();
        }
    }
}

impl std::fmt::Display for RuntimeSubscribeRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .write_str(crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE)
    }
}

impl std::error::Error for RuntimeSubscribeRefusal {}

fn refused(refusal: RuntimeSubscribeRefusal, line: u32) -> anyhow::Error {
    tracing::debug!(line, code = refusal.code(), "subscription refused");
    anyhow::Error::new(refusal)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvedChannelPlan {
    plan_id: u8,
    pay_token: String,
    price: String,
    duration: String,
    active: bool,
}

/// The chain-provider's corroborated read of the channel and the subscriber.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvedChannelSubscription {
    schema: String,
    network: String,
    channel: String,
    processor: String,
    plan: ResolvedChannelPlan,
    own: bool,
    subscribed: bool,
    steps: Vec<ResolvedProtectedContentPurchaseStep>,
}

impl ResolvedChannelSubscription {
    fn terms(&self) -> RuntimeSubscriptionTerms {
        RuntimeSubscriptionTerms {
            plan_id: self.plan.plan_id,
            price: self.plan.price.clone(),
            pay_token: self.plan.pay_token.clone(),
            duration: self.plan.duration.clone(),
        }
    }

    /// The plan as a `terms_changed` / `attempt_in_progress` answer names it.
    fn current(&self) -> serde_json::Value {
        terms_json(&self.terms(), self.plan.active)
    }

    /// The refusal this read means before anything is paid, if any: already
    /// subscribed first, then the person's own channel, then changed terms.
    fn refusal(&self, agreed: &RuntimeSubscriptionTerms) -> Option<RuntimeSubscribeRefusal> {
        if self.subscribed {
            return Some(RuntimeSubscribeRefusal::AlreadySubscribed);
        }
        if self.own {
            return Some(RuntimeSubscribeRefusal::OwnChannel);
        }
        let same = self.plan.price == agreed.price
            && self.plan.pay_token == agreed.pay_token
            && (agreed.duration.is_empty() || self.plan.duration == agreed.duration);
        (!self.plan.active || !same).then(|| RuntimeSubscribeRefusal::TermsChanged {
            current: self.current(),
        })
    }
}

fn terms_json(terms: &RuntimeSubscriptionTerms, active: bool) -> serde_json::Value {
    serde_json::json!({
        "plan_id": terms.plan_id,
        "price": terms.price,
        "pay_token": terms.pay_token,
        "duration": terms.duration,
        "active": active,
    })
}

/// Read the channel, the plan and the account's standing on chain. A channel
/// the market does not vouch for is `channel_unavailable`; any other failure
/// fails closed.
async fn read_channel_subscription(
    state: &GatewayState,
    key: &RuntimeSubscriptionKey,
    network: &str,
    plan_id: u8,
    subscriber: &str,
) -> anyhow::Result<ResolvedChannelSubscription> {
    let response = match wallet_chain_provider_data(
        state,
        serde_json::json!({
            "op": "resolve_channel_subscription",
            "chain_namespace": key.chain_namespace,
            "network": network,
            "channel": key.channel,
            "plan_id": plan_id,
            "subscriber": subscriber,
        }),
    )
    .await
    {
        Ok(response) => response,
        Err((status, message))
            if status == StatusCode::BAD_REQUEST
                && matches!(
                    message.split(':').next().unwrap_or_default().trim(),
                    "channel_not_acknowledged"
                        | "channel_not_subscribable"
                        | "channel_payment_processor_unbound"
                ) =>
        {
            return Err(refused(
                RuntimeSubscribeRefusal::ChannelUnavailable,
                line!(),
            ));
        }
        Err(error) => return Err(purchase_unavailable!()(error)),
    };
    let read: ResolvedChannelSubscription =
        serde_json::from_value(response).map_err(purchase_unavailable!())?;
    let zero = RUNTIME_CUSTODY_NATIVE_PAY_TOKEN;
    let payable = read.plan.active && !read.own && !read.subscribed;
    let steps_match = match read.steps.as_slice() {
        [] => !payable,
        [subscribe] => {
            payable
                && read.plan.pay_token == zero
                && subscribe.stage == "subscribe"
                && subscribe.to == key.channel
                && subscribe.value == read.plan.price
        }
        [approval, subscribe] => {
            payable
                && read.plan.pay_token != zero
                && approval.stage == "approval"
                && approval.to == read.plan.pay_token
                && approval.value == "0x0"
                && subscribe.stage == "subscribe"
                && subscribe.to == key.channel
                && subscribe.value == "0x0"
        }
        _ => false,
    };
    if read.schema != CHANNEL_SUBSCRIPTION_SCHEMA_V1
        || read.network != network
        || read.channel != key.channel
        || read.plan.plan_id != plan_id
        || validate_wallet_evm_address(&read.processor, "processor").is_err()
        || !steps_match
    {
        return Err(purchase_unavailable_missing!()());
    }
    read.terms().validate().map_err(purchase_unavailable!())?;
    Ok(read)
}

/// Matches `capsules/wallet-provider/src/validation.rs` `validate_reason`.
const MAX_WALLET_APPROVAL_REASON_BYTES: usize = 160;

fn short_evm_address(address: &str) -> String {
    let trimmed = address.trim();
    if trimmed.len() == 42 && trimmed.is_ascii() {
        format!("{}..{}", &trimmed[..8], &trimmed[36..])
    } else {
        trimmed.to_string()
    }
}

/// Formats a canonical `0x`-prefixed hex duration in seconds into compact
/// readable units (always <= 13 bytes across all uint256 values).
fn format_subscription_duration_label(duration_hex: &str) -> String {
    let Some(raw) = duration_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| duration_hex.trim().strip_prefix("0X"))
    else {
        return duration_hex.to_string();
    };
    let format_unit = |count: u128, singular: &str, plural: &str| {
        if count == 1 {
            format!("1 {singular}")
        } else {
            format!("{count} {plural}")
        }
    };
    let Ok(secs) = u128::from_str_radix(raw, 16) else {
        return ">10000 years".to_string();
    };
    if secs > 3_650_000 * 86_400 {
        return ">10000 years".to_string();
    }
    if secs > 0 && secs.is_multiple_of(86_400) {
        format_unit(secs / 86_400, "day", "days")
    } else if secs > 0 && secs < 86_400 * 100 && secs.is_multiple_of(3_600) {
        format_unit(secs / 3_600, "hour", "hours")
    } else if secs > 0 && secs < 3_600 * 100 && secs.is_multiple_of(60) {
        format_unit(secs / 60, "minute", "minutes")
    } else if secs < 3_600 {
        format_unit(secs, "second", "seconds")
    } else if secs >= 86_400 {
        format!("~{}", format_unit(secs / 86_400, "day", "days"))
    } else {
        format!("~{}", format_unit(secs / 3_600, "hour", "hours"))
    }
}

fn format_subscription_amount_label(
    terms: &RuntimeSubscriptionTerms,
    token_display: Option<&(String, u8)>,
) -> String {
    if let Some((symbol, decimals)) = token_display {
        let cleaned: String = symbol
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        let trimmed = cleaned.trim();
        if !trimmed.is_empty() {
            let end = trimmed.floor_char_boundary(16.min(trimmed.len()));
            let capped_symbol = trimmed[..end].trim_end();
            if !capped_symbol.is_empty() {
                if let Some(amount) =
                    super::gateway_provider_proxy::format_hex_token_amount(&terms.price, *decimals)
                {
                    return format!("{amount} {capped_symbol}");
                }
            }
        }
    }
    let raw = super::gateway_provider_proxy::format_hex_token_amount(&terms.price, 0)
        .unwrap_or_else(|| terms.price.clone());
    format!("{raw} units of {}", short_evm_address(&terms.pay_token))
}

fn subscription_approval_reason(
    record: &RuntimeSubscriptionRecord,
    stage: &str,
    amount_label: &str,
) -> String {
    let duration = format_subscription_duration_label(&record.terms.duration);
    let primary = if stage == "approval" {
        format!(
            "Approve {amount_label} spending limit (step 1 of 2) for channel {} plan #{} ({duration})",
            record.channel, record.terms.plan_id
        )
    } else {
        format!(
            "Subscribe to channel {} plan #{} for {amount_label} ({duration})",
            record.channel, record.terms.plan_id
        )
    };
    if primary.len() <= MAX_WALLET_APPROVAL_REASON_BYTES {
        return primary;
    }
    let short_channel = short_evm_address(&record.channel);
    if stage == "approval" {
        format!(
            "Approve {amount_label} (1/2) ch {short_channel} #{} ({duration})",
            record.terms.plan_id
        )
    } else {
        format!(
            "Subscribe ch {short_channel} #{} for {amount_label} ({duration})",
            record.terms.plan_id
        )
    }
}

fn extract_subscription_approval_reason_amount_label(reason: &str) -> Option<String> {
    if let Some(rest) = reason.strip_prefix("Approve ") {
        let label = rest
            .split_once(" spending limit (step 1 of 2) for channel ")
            .or_else(|| rest.split_once(" (1/2) ch "))
            .map(|(label, _)| label.trim())?;
        return (!label.is_empty()).then(|| label.to_string());
    }
    if reason.starts_with("Subscribe to channel ") || reason.starts_with("Subscribe ch ") {
        let (_, tail) = reason.split_once(" for ")?;
        let (label, _) = tail.rsplit_once(" (")?;
        let label = label.trim();
        return (!label.is_empty()).then(|| label.to_string());
    }
    None
}

/// The stable request a subscription stage asks the Wallet to sign. Its hash
/// binds the attempt, so a new attempt is a new effect and a resume is the
/// same one.
fn subscription_transaction_request(
    record: &RuntimeSubscriptionRecord,
    account: &RuntimeCustodyCreatorAccount,
    stage: &ResolvedProtectedContentPurchaseStep,
    amount_label: &str,
) -> anyhow::Result<RuntimeTransactionRequest> {
    let operation = match stage.stage.as_str() {
        "approval" => SUBSCRIBE_APPROVAL_OPERATION,
        "subscribe" => SUBSCRIBE_PAYMENT_OPERATION,
        _ => return Err(purchase_unavailable_missing!()()),
    };
    let terms = &record.terms;
    let stable_request = serde_json::json!({
        "domain": SUBSCRIBE_REQUEST_DOMAIN_V1,
        "effect_id": "",
        "wallet_account_id": account.account_id,
        "address": account.address,
        "chain_namespace": record.chain_namespace,
        "network": record.network,
        "to": stage.to,
        "value": stage.value,
        "data": stage.data,
        "channel": record.channel,
        "plan_id": terms.plan_id,
        "price": terms.price,
        "pay_token": terms.pay_token,
        "duration": terms.duration,
        "stage": stage.stage,
        "attempt_id": record.attempt_id,
    });
    let request_sha256 = runtime_transaction_request_sha256(&stable_request)?;
    let mut request = RuntimeTransactionRequest {
        source: NATIVE_TRANSACTION_SOURCE,
        effect_id: String::new(),
        request_sha256,
        account_id: account.account_id.clone(),
        address: account.address.clone(),
        chain_namespace: record.chain_namespace.clone(),
        network: record.network.clone(),
        to: stage.to.clone(),
        value: stage.value.clone(),
        data: stage.data.clone(),
        approval_reason: subscription_approval_reason(record, &stage.stage, amount_label),
        metadata: serde_json::json!({
            "product_operation": operation,
            "channel": record.channel,
            "plan_id": terms.plan_id,
            "price": terms.price,
            "pay_token": terms.pay_token,
        }),
    };
    request.effect_id = exact_runtime_transaction_effect_id(
        NATIVE_TRANSACTION_SOURCE,
        &record.principal_id,
        &request.request_sha256,
        &transaction_request_binding(&request),
    )?;
    Ok(request)
}

/// Rebuild a recorded stage's request and refuse unless it is exactly the
/// recorded one. Accepts a drifted token display label only when recovered
/// from this attempt's already-persisted Wallet effect.
fn recorded_stage_request(
    record: &RuntimeSubscriptionRecord,
    account: &RuntimeCustodyCreatorAccount,
    stage: &crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord,
    expected: &str,
    live_label: &str,
    recorded_label: Option<&str>,
) -> anyhow::Result<RuntimeTransactionRequest> {
    let step = ResolvedProtectedContentPurchaseStep {
        stage: stage.stage.clone(),
        to: stage.to.clone(),
        value: stage.value.clone(),
        data: stage.data.clone(),
    };
    let request = subscription_transaction_request(record, account, &step, live_label)?;
    if stage.stage == expected
        && *stage == runtime_custody_purchase_stage_record(expected, &request)?
    {
        return Ok(request);
    }
    if let Some(label) = recorded_label.filter(|label| *label != live_label) {
        let fallback = subscription_transaction_request(record, account, &step, label)?;
        if stage.stage == expected
            && *stage == runtime_custody_purchase_stage_record(expected, &fallback)?
        {
            return Ok(fallback);
        }
    }
    Err(purchase_denied_missing!()())
}

/// The recorded attempt's account. The record keeps the identity, not the
/// wallet surface, so a changed default resumes with what claims the least.
fn recorded_account(
    record: &RuntimeSubscriptionRecord,
    resolved: &RuntimeCustodyCreatorAccount,
) -> RuntimeCustodyCreatorAccount {
    if record.account_id == resolved.account_id
        && record.address.eq_ignore_ascii_case(&resolved.address)
    {
        return resolved.clone();
    }
    RuntimeCustodyCreatorAccount {
        account_id: record.account_id.clone(),
        address: record.address.clone(),
        external_signer: false,
        connector_id: None,
    }
}

fn first_stage(
    record: &RuntimeSubscriptionRecord,
) -> &crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord {
    record
        .approval_stage
        .as_ref()
        .unwrap_or(&record.subscribe_stage)
}

fn unraised(
    state: &GatewayState,
    record: &RuntimeSubscriptionRecord,
    stage: &crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord,
) -> bool {
    !runtime_transaction_approval_raised(state, &record.principal_id, &stage.approval_request_id)
}

fn retire(state: &GatewayState, record: &RuntimeSubscriptionRecord) -> anyhow::Result<bool> {
    retire_runtime_subscription(
        &state.data_dir,
        &record.principal_id,
        &record.key(),
        &record.attempt_id,
    )
}

fn superseded(stage: RuntimeCustodyBuyStage, line: u32) -> anyhow::Error {
    tracing::debug!(
        line,
        "subscription: this attempt is no longer the recorded one"
    );
    runtime_custody_buy_progress(
        crate::protected_content_runtime::RuntimeCustodyBuyProgress::waiting(stage),
        line,
    )
}

fn complete_answer(record: &RuntimeSubscriptionRecord) -> serde_json::Value {
    serde_json::json!({
        "schema": SUBSCRIBE_COMPLETE_SCHEMA_V1,
        "channel": record.channel,
        "plan_id": record.terms.plan_id,
    })
}

/// Before any Wallet request: refuse a plan the account cannot pay. An
/// unread balance refuses nothing; the chain decides.
async fn funds_guard(
    state: &GatewayState,
    network: &str,
    terms: &RuntimeSubscriptionTerms,
    payer: &str,
) -> anyhow::Result<()> {
    let below = |held: Result<String, (StatusCode, String)>, needed: &str| match held {
        Ok(held) => market_balance_below_price(&held, needed) == Some(true),
        Err(error) => {
            tracing::debug!(?error, "subscription: balance unread; the chain decides");
            false
        }
    };
    if below(
        read_market_pay_token_balance(state, network, &terms.pay_token, payer).await,
        &terms.price,
    ) {
        return Err(runtime_market_buy_refused(
            RuntimeMarketBuyRefusal::InsufficientBalance,
            line!(),
        ));
    }
    if terms.pay_token != RUNTIME_CUSTODY_NATIVE_PAY_TOKEN
        && below(
            read_market_pay_token_balance(state, network, RUNTIME_CUSTODY_NATIVE_PAY_TOKEN, payer)
                .await,
            "0x1",
        )
    {
        return Err(runtime_market_buy_refused(
            RuntimeMarketBuyRefusal::InsufficientGas,
            line!(),
        ));
    }
    Ok(())
}

/// Before an unraised stage is raised: the channel, its processor, the plan
/// and the account's standing must still be what the attempt recorded. Any
/// change retires the attempt and answers what changed.
async fn check_unraised_stage(
    state: &GatewayState,
    record: &RuntimeSubscriptionRecord,
) -> anyhow::Result<()> {
    let read = read_channel_subscription(
        state,
        &record.key(),
        &record.network,
        record.terms.plan_id,
        &record.address,
    )
    .await;
    let refusal = match read {
        Err(error) if error.downcast_ref::<RuntimeSubscribeRefusal>().is_some() => error,
        Err(error) => return Err(error),
        Ok(read) => match read.refusal(&record.terms) {
            Some(refusal) => refused(refusal, line!()),
            None if read.plan.duration == record.terms.duration
                && same_steps(&read.steps, record) =>
            {
                return Ok(());
            }
            None => refused(
                RuntimeSubscribeRefusal::TermsChanged {
                    current: read.current(),
                },
                line!(),
            ),
        },
    };
    retire(state, record)?;
    Err(refusal)
}

/// Whether the chain's steps now are exactly the recorded ones: the same
/// approval (token, processor, amount) and the same subscribe call.
fn same_steps(
    steps: &[ResolvedProtectedContentPurchaseStep],
    record: &RuntimeSubscriptionRecord,
) -> bool {
    let same =
        |step: &ResolvedProtectedContentPurchaseStep,
         recorded: &crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord| {
            step.stage == recorded.stage
                && step.to == recorded.to
                && step.value == recorded.value
                && step.data == recorded.data
        };
    match (steps, record.approval_stage.as_ref()) {
        ([subscribe], None) => same(subscribe, &record.subscribe_stage),
        ([approval, subscribe], Some(recorded)) => {
            same(approval, recorded) && same(subscribe, &record.subscribe_stage)
        }
        _ => false,
    }
}

/// A mined subscribe that reverted: the effect is spent and nothing is
/// subscribed by it. The attempt retires; the chain then says why, when it
/// can: another payment already subscribed the account, or the plan changed.
async fn subscribe_reverted(
    state: &GatewayState,
    record: &RuntimeSubscriptionRecord,
) -> anyhow::Error {
    tracing::warn!(
        effect_id = %record.subscribe_stage.effect_id,
        "subscription: the subscribe transaction was mined and reverted"
    );
    match retire(state, record) {
        Ok(true) => {}
        Ok(false) => return superseded(RuntimeCustodyBuyStage::ChainSettlement, line!()),
        Err(error) => return error,
    }
    let reverted =
        || runtime_market_buy_refused(RuntimeMarketBuyRefusal::TransactionReverted, line!());
    match read_channel_subscription(
        state,
        &record.key(),
        &record.network,
        record.terms.plan_id,
        &record.address,
    )
    .await
    {
        Ok(read) => match read.refusal(&record.terms) {
            Some(refusal) => refused(refusal, line!()),
            None => reverted(),
        },
        Err(error) => {
            tracing::debug!(
                error = %format!("{error:#}"),
                "subscription: the channel could not be re-read after a revert"
            );
            reverted()
        }
    }
}

pub(crate) async fn runtime_subscribe_plan_via_gateway(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    input: RuntimeSubscribePlanInput,
) -> anyhow::Result<serde_json::Value> {
    let agreed = RuntimeSubscriptionTerms {
        plan_id: input.plan_id,
        price: input.agreed.price.clone(),
        pay_token: input.agreed.pay_token.clone(),
        // The page states price and token; the chain states the duration.
        duration: String::new(),
    };
    if agreed.plan_id == 0
        || validate_wallet_evm_address(&input.channel, "channel").is_err()
        || input.channel != input.channel.to_ascii_lowercase()
        || input.channel == RUNTIME_CUSTODY_NATIVE_PAY_TOKEN
        || validate_wallet_evm_address(&agreed.pay_token, "pay_token").is_err()
        || agreed.pay_token != agreed.pay_token.to_ascii_lowercase()
        || crate::protected_content_runtime::validate_runtime_custody_canonical_quantity(
            &agreed.price,
        )
        .is_err()
    {
        return Err(purchase_denied_missing!()());
    }
    let source = resolve_runtime_custody_creator_mint_source(state)
        .await
        .map_err(purchase_unavailable!())?;
    let key = RuntimeSubscriptionKey {
        chain_namespace: source.chain_namespace.clone(),
        channel: input.channel.clone(),
    };
    let resolved =
        resolve_runtime_custody_buyer_account(state, authority, &key.chain_namespace).await?;
    let lock = runtime_subscription_driver_lock(&state.data_dir, &input.principal_id, &key)
        .map_err(purchase_unavailable!())?;
    let _driver = lock.lock().await;
    if let Some(record) = load_runtime_subscription(&state.data_dir, &input.principal_id, &key)
        .map_err(purchase_unavailable!())?
    {
        if let Some(resumed) = existing_attempt(state, record, &agreed, &resolved).await? {
            let account = recorded_account(&resumed, &resolved);
            return drive(state, authority, resumed, account, true).await;
        }
    }
    let read = read_channel_subscription(
        state,
        &key,
        &source.network,
        agreed.plan_id,
        &resolved.address,
    )
    .await?;
    if let Some(refusal) = read.refusal(&agreed) {
        return Err(refused(refusal, line!()));
    }
    let terms = read.terms();
    funds_guard(state, &source.network, &terms, &resolved.address).await?;
    let now = crate::auth::now_ts();
    let mut record = RuntimeSubscriptionRecord {
        schema: RUNTIME_SUBSCRIPTION_SCHEMA_V1.to_string(),
        principal_id: input.principal_id.clone(),
        account_id: resolved.account_id.clone(),
        address: resolved.address.clone(),
        chain_namespace: key.chain_namespace.clone(),
        network: source.network.clone(),
        channel: key.channel.clone(),
        terms,
        attempt_id: crate::protected_content_market::new_runtime_market_attempt_id()
            .map_err(purchase_unavailable!())?,
        approval_stage: None,
        // Replaced just below, once the attempt id is part of the request.
        subscribe_stage: crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord {
            stage: String::new(),
            effect_id: String::new(),
            approval_request_id: String::new(),
            request_sha256: String::new(),
            chain_namespace: String::new(),
            network: String::new(),
            to: String::new(),
            value: String::new(),
            data: String::new(),
        },
        progress: RuntimeSubscriptionProgress::Pending {
            confirmed_approval: None,
            confirmed_subscribe: None,
        },
        created_at: now,
        updated_at: now,
    };
    let (approval, subscribe) = match read.steps.as_slice() {
        [approval, subscribe] => (Some(approval), subscribe),
        [subscribe] => (None, subscribe),
        _ => return Err(purchase_unavailable_missing!()()),
    };
    let token_display = super::gateway_provider_proxy::resolve_purchase_pay_token_display(
        state,
        &record.chain_namespace,
        &record.terms.pay_token,
    )
    .await;
    let amount_label = format_subscription_amount_label(&record.terms, token_display.as_ref());
    record.approval_stage = approval
        .map(|step| {
            runtime_custody_purchase_stage_record(
                "approval",
                &subscription_transaction_request(&record, &resolved, step, &amount_label)?,
            )
        })
        .transpose()?;
    record.subscribe_stage = runtime_custody_purchase_stage_record(
        "subscribe",
        &subscription_transaction_request(&record, &resolved, subscribe, &amount_label)?,
    )?;
    // Recorded before the first Wallet request, create-only: a press that
    // loses the race resumes the attempt that won, so two presses are one.
    match create_runtime_subscription(&state.data_dir, &record).map_err(purchase_unavailable!())? {
        RuntimeSubscriptionCreateOutcome::Created => {
            drive(state, authority, record, resolved, false).await
        }
        RuntimeSubscriptionCreateOutcome::Existing(winner) => {
            match existing_attempt(state, *winner, &agreed, &resolved).await? {
                Some(resumed) => {
                    let account = recorded_account(&resumed, &resolved);
                    drive(state, authority, resumed, account, true).await
                }
                None => Err(superseded(
                    RuntimeCustodyBuyStage::PurchaseApproval,
                    line!(),
                )),
            }
        }
    }
}

/// What to do with a recorded attempt. `Some`: resume it. `None`: it was
/// retired and a new attempt may start. A Complete record stands only while
/// the chain still reports its account subscribed; an expired subscription
/// or another account starts anew.
async fn existing_attempt(
    state: &GatewayState,
    record: RuntimeSubscriptionRecord,
    agreed: &RuntimeSubscriptionTerms,
    resolved: &RuntimeCustodyCreatorAccount,
) -> anyhow::Result<Option<RuntimeSubscriptionRecord>> {
    let same_account = record.account_id == resolved.account_id
        && record.address.eq_ignore_ascii_case(&resolved.address);
    if let RuntimeSubscriptionProgress::Complete { .. } = record.progress {
        if same_account {
            let read = read_channel_subscription(
                state,
                &record.key(),
                &record.network,
                record.terms.plan_id,
                &record.address,
            )
            .await;
            match read {
                Ok(read) if read.subscribed => {
                    return Err(refused(RuntimeSubscribeRefusal::AlreadySubscribed, line!()))
                }
                Ok(_) => {}
                Err(error) if error.downcast_ref::<RuntimeSubscribeRefusal>().is_some() => {}
                Err(error) => return Err(error),
            }
        }
        retire(state, &record)?;
        return Ok(None);
    }
    let same_terms = record.terms.plan_id == agreed.plan_id
        && record.terms.price == agreed.price
        && record.terms.pay_token == agreed.pay_token;
    // Nothing asked of the Wallet yet: the attempt gives way to new terms
    // or to the account the Wallet defaults to now.
    if unraised(state, &record, first_stage(&record)) {
        if same_terms && same_account {
            return Ok(Some(record));
        }
        retire(state, &record)?;
        return Ok(None);
    }
    // A mined subscribe finishes on its recorded terms, whatever is asked now.
    let subscribe_confirmed = matches!(
        record.progress,
        RuntimeSubscriptionProgress::Pending {
            confirmed_subscribe: Some(_),
            ..
        }
    );
    if !same_terms && !subscribe_confirmed {
        return Err(refused(
            RuntimeSubscribeRefusal::AttemptInProgress {
                current: terms_json(&record.terms, true),
            },
            line!(),
        ));
    }
    Ok(Some(record))
}

/// The recorded attempt, stage by stage: the same order and the same stage
/// helpers as a market purchase, persisted to the subscription record.
async fn drive(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    mut record: RuntimeSubscriptionRecord,
    account: RuntimeCustodyCreatorAccount,
    resuming: bool,
) -> anyhow::Result<serde_json::Value> {
    // Every write is conditional on this attempt still being the recorded one.
    let persist = |record: &mut RuntimeSubscriptionRecord| {
        record.updated_at = crate::auth::now_ts();
        update_runtime_subscription(&state.data_dir, record)
    };
    let token_display = super::gateway_provider_proxy::resolve_purchase_pay_token_display(
        state,
        &record.chain_namespace,
        &record.terms.pay_token,
    )
    .await;
    let live_label = format_subscription_amount_label(&record.terms, token_display.as_ref());
    let recorded_label = [
        record
            .approval_stage
            .as_ref()
            .map(|stage| stage.effect_id.as_str()),
        Some(record.subscribe_stage.effect_id.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(|effect_id| {
        runtime_transaction_approval_reason(state, &record.principal_id, effect_id)
            .and_then(|reason| extract_subscription_approval_reason_amount_label(&reason))
    });
    let approval_request = record
        .approval_stage
        .as_ref()
        .map(|stage| {
            recorded_stage_request(
                &record,
                &account,
                stage,
                "approval",
                &live_label,
                recorded_label.as_deref(),
            )
        })
        .transpose()?;
    let subscribe_request = recorded_stage_request(
        &record,
        &account,
        &record.subscribe_stage,
        "subscribe",
        &live_label,
        recorded_label.as_deref(),
    )?;
    let (confirmed_approval, confirmed_subscribe) = match &record.progress {
        RuntimeSubscriptionProgress::Complete { .. } => return Ok(complete_answer(&record)),
        RuntimeSubscriptionProgress::Pending {
            confirmed_approval,
            confirmed_subscribe,
        } => (confirmed_approval.clone(), confirmed_subscribe.clone()),
    };

    let mut confirmed_approval = confirmed_approval;
    if let (Some(stage), Some(request), None) = (
        record.approval_stage.clone(),
        approval_request.as_ref(),
        confirmed_approval.as_ref(),
    ) {
        if resuming && unraised(state, &record, &stage) {
            check_unraised_stage(state, &record).await?;
        }
        let outcome = match complete_runtime_custody_purchase_stage(state, authority, request).await
        {
            Err(error) if unraised(state, &record, &stage) => {
                retire(state, &record)?;
                return Err(error);
            }
            result => result?,
        };
        let completion = match outcome {
            RuntimeCustodyPurchaseStageOutcome::Confirmed(completion) => *completion,
            outcome => {
                if matches!(
                    outcome,
                    RuntimeCustodyPurchaseStageOutcome::Declined
                        | RuntimeCustodyPurchaseStageOutcome::Expired
                        | RuntimeCustodyPurchaseStageOutcome::CannotLand
                ) {
                    retire(state, &record)?;
                } else {
                    persist(&mut record)?;
                }
                return Err(runtime_custody_buy_stage_answer(
                    outcome,
                    RuntimeCustodyBuyStage::AllowanceApproval,
                    &account,
                    line!(),
                ));
            }
        };
        if runtime_market_receipt_reverted(completion.receipt.as_ref()) {
            retire(state, &record)?;
            return Err(runtime_market_buy_refused(
                RuntimeMarketBuyRefusal::AllowanceReverted,
                line!(),
            ));
        }
        confirmed_approval =
            Some(confirmed_stage(completion).ok_or_else(purchase_unavailable_missing!())?);
        record.progress = RuntimeSubscriptionProgress::Pending {
            confirmed_approval: confirmed_approval.clone(),
            confirmed_subscribe: None,
        };
        if !persist(&mut record)? {
            return Err(superseded(
                RuntimeCustodyBuyStage::PurchaseApproval,
                line!(),
            ));
        }
    }

    let confirmed_subscribe = match confirmed_subscribe {
        Some(confirmed) => confirmed,
        None => {
            let stage = record.subscribe_stage.clone();
            // Right after an approval confirms, and on every resume: the
            // subscribe is raised only on terms the chain still states.
            if (resuming || approval_request.is_some()) && unraised(state, &record, &stage) {
                check_unraised_stage(state, &record).await?;
            }
            let outcome =
                match complete_runtime_custody_purchase_stage(state, authority, &subscribe_request)
                    .await
                {
                    Err(error)
                        if confirmed_approval.is_none() && unraised(state, &record, &stage) =>
                    {
                        retire(state, &record)?;
                        return Err(error);
                    }
                    result => result?,
                };
            let completion = match outcome {
                RuntimeCustodyPurchaseStageOutcome::Confirmed(completion) => *completion,
                outcome => {
                    if matches!(
                        outcome,
                        RuntimeCustodyPurchaseStageOutcome::Declined
                            | RuntimeCustodyPurchaseStageOutcome::Expired
                            | RuntimeCustodyPurchaseStageOutcome::CannotLand
                    ) {
                        retire(state, &record)?;
                    } else {
                        persist(&mut record)?;
                    }
                    return Err(runtime_custody_buy_stage_answer(
                        outcome,
                        RuntimeCustodyBuyStage::PurchaseApproval,
                        &account,
                        line!(),
                    ));
                }
            };
            if runtime_market_receipt_reverted(completion.receipt.as_ref()) {
                return Err(subscribe_reverted(state, &record).await);
            }
            let confirmed =
                confirmed_stage(completion).ok_or_else(purchase_unavailable_missing!())?;
            record.progress = RuntimeSubscriptionProgress::Pending {
                confirmed_approval: confirmed_approval.clone(),
                confirmed_subscribe: Some(confirmed.clone()),
            };
            if !persist(&mut record)? {
                return Err(superseded(RuntimeCustodyBuyStage::ChainSettlement, line!()));
            }
            confirmed
        }
    };
    let confirmed_subscribe = confirm_recorded_purchase_stage(
        state,
        &record.principal_id,
        &record.subscribe_stage,
        confirmed_subscribe,
    )
    .await?;
    if runtime_market_receipt_reverted(Some(&confirmed_subscribe.chain_observation)) {
        return Err(subscribe_reverted(state, &record).await);
    }
    // Complete once the chain reports the subscription for the paying
    // account; the mined receipt alone is never the evidence.
    let read = read_channel_subscription(
        state,
        &record.key(),
        &record.network,
        record.terms.plan_id,
        &record.address,
    )
    .await;
    if !matches!(&read, Ok(read) if read.subscribed) {
        if let Err(error) = &read {
            tracing::debug!(
                error = %format!("{error:#}"),
                "subscription: the subscription is not readable yet"
            );
        }
        if runtime_market_buy_mined_reverted(
            state,
            &record.network,
            &confirmed_subscribe.chain_transaction,
        )
        .await
        {
            return Err(subscribe_reverted(state, &record).await);
        }
        persist(&mut record)?;
        return Err(runtime_custody_buy_progress(
            crate::protected_content_runtime::RuntimeCustodyBuyProgress::waiting(
                RuntimeCustodyBuyStage::AccessEvidence,
            ),
            line!(),
        ));
    }
    record.progress = RuntimeSubscriptionProgress::Complete {
        confirmed_subscribe,
    };
    if !persist(&mut record)? {
        return Err(superseded(RuntimeCustodyBuyStage::AccessEvidence, line!()));
    }
    Ok(complete_answer(&record))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(price: &str, pay_token: &str, duration: &str) -> RuntimeSubscriptionRecord {
        RuntimeSubscriptionRecord {
            schema: RUNTIME_SUBSCRIPTION_SCHEMA_V1.to_string(),
            principal_id: "principal-test".to_string(),
            account_id: "acct-test".to_string(),
            address: "0x1111111111111111111111111111111111111111".to_string(),
            chain_namespace: "eip155:8453".to_string(),
            network: "base-mainnet".to_string(),
            channel: "0x0000000000000000000000000000000000c0ffee".to_string(),
            terms: RuntimeSubscriptionTerms {
                plan_id: 3,
                price: price.to_string(),
                pay_token: pay_token.to_string(),
                duration: duration.to_string(),
            },
            attempt_id: "0123456789abcdef0123456789abcdef".to_string(),
            approval_stage: None,
            subscribe_stage: crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord {
                stage: String::new(),
                effect_id: String::new(),
                approval_request_id: String::new(),
                request_sha256: String::new(),
                chain_namespace: String::new(),
                network: String::new(),
                to: String::new(),
                value: String::new(),
                data: String::new(),
            },
            progress: RuntimeSubscriptionProgress::Pending {
                confirmed_approval: None,
                confirmed_subscribe: None,
            },
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn subscription_approval_reason_formats_durations_unknown_tokens_and_round_trips() {
        assert_eq!(format_subscription_duration_label("0x15180"), "1 day");
        assert_eq!(format_subscription_duration_label("0x278d00"), "30 days");
        assert_eq!(format_subscription_duration_label("0x1c20"), "2 hours");
        assert_eq!(format_subscription_duration_label("0xa8c"), "45 minutes");
        assert_eq!(format_subscription_duration_label("0x5a"), "90 seconds");
        assert_eq!(format_subscription_duration_label("0x1"), "1 second");
        assert_eq!(
            format_subscription_duration_label(
                "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            ),
            ">10000 years"
        );
        assert_eq!(format_subscription_duration_label("0x15181"), "~1 day");
        assert_eq!(format_subscription_duration_label("0xe11"), "~1 hour");

        let unknown_token = "0x5555555555555555555555555555555555555555";
        let record = sample_record("0xf4240", unknown_token, "0x278d00");
        let unknown_label = format_subscription_amount_label(&record.terms, None);
        assert_eq!(unknown_label, "1000000 units of 0x555555..555555");

        let approval_reason = subscription_approval_reason(&record, "approval", &unknown_label);
        assert!(
            approval_reason.len() <= MAX_WALLET_APPROVAL_REASON_BYTES,
            "approval len={}",
            approval_reason.len()
        );
        assert_eq!(
            approval_reason,
            "Approve 1000000 units of 0x555555..555555 spending limit (step 1 of 2) for channel 0x0000000000000000000000000000000000c0ffee plan #3 (30 days)"
        );
        assert_eq!(
            extract_subscription_approval_reason_amount_label(&approval_reason).as_deref(),
            Some(unknown_label.as_str())
        );

        let subscribe_reason = subscription_approval_reason(&record, "subscribe", &unknown_label);
        assert!(
            subscribe_reason.len() <= MAX_WALLET_APPROVAL_REASON_BYTES,
            "subscribe len={}",
            subscribe_reason.len()
        );
        assert_eq!(
            subscribe_reason,
            "Subscribe to channel 0x0000000000000000000000000000000000c0ffee plan #3 for 1000000 units of 0x555555..555555 (30 days)"
        );
        assert_eq!(
            extract_subscription_approval_reason_amount_label(&subscribe_reason).as_deref(),
            Some(unknown_label.as_str())
        );

        // Adversarial worst case: u256::MAX price + u256::MAX duration + plan_id 255 + unknown token.
        let max_u256 = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let max_u256_dec =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let mut extreme = sample_record(max_u256, unknown_token, max_u256);
        extreme.terms.plan_id = u8::MAX;
        let extreme_label = format_subscription_amount_label(&extreme.terms, None);
        assert_eq!(
            extreme_label,
            format!("{max_u256_dec} units of 0x555555..555555")
        );

        let extreme_approval = subscription_approval_reason(&extreme, "approval", &extreme_label);
        let extreme_subscribe = subscription_approval_reason(&extreme, "subscribe", &extreme_label);
        assert!(
            extreme_approval.len() <= MAX_WALLET_APPROVAL_REASON_BYTES,
            "extreme approval len={}: {extreme_approval}",
            extreme_approval.len()
        );
        assert!(
            extreme_subscribe.len() <= MAX_WALLET_APPROVAL_REASON_BYTES,
            "extreme subscribe len={}: {extreme_subscribe}",
            extreme_subscribe.len()
        );
        for text in [&extreme_approval, &extreme_subscribe] {
            assert!(text.contains(max_u256_dec));
            assert!(text.contains("0x555555..555555"));
            assert!(text.contains("0x000000..c0ffee"));
            assert!(text.contains("#255"));
            assert!(text.contains(">10000 years"));
            assert_eq!(
                extract_subscription_approval_reason_amount_label(text).as_deref(),
                Some(extreme_label.as_str())
            );
        }

        assert_eq!(
            extract_subscription_approval_reason_amount_label("Subscribe to a channel"),
            None
        );
    }
}
