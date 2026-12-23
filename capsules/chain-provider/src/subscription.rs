//! A v3 channel subscription plan (Marketplace Subscribe): its terms, the
//! steps that pay it, and whether the subscriber owns the channel or already
//! holds an active subscription.
//!
//! The market vouches for a channel through its system tracker: the channel
//! is acknowledged, speaks `ISubscribable`, and pays through a processor the
//! tracker binds to it. Every read is corroborated like the purchase listing:
//! two sources, pinned to their lowest common block, must agree.

use super::*;

/// What one source holds for the channel and the subscriber at one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ChannelSubscriptionObservation {
    chain_id: u64,
    finalized_block_number: u64,
    finalized_block_hash: Digest32,
    channel: ChannelStanding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ChannelStanding {
    NotAcknowledged,
    NotSubscribable,
    ProcessorUnbound,
    Vouched {
        processor: String,
        plan: ChannelPlanRead,
        own: bool,
        subscribed: bool,
    },
}

impl FinalizedObservation for ChannelSubscriptionObservation {
    fn finalized_block_number(&self) -> u64 {
        self.finalized_block_number
    }
    fn finalized_block_hash(&self) -> Digest32 {
        self.finalized_block_hash
    }
}

fn invalid_request(message: &str) -> Response {
    Response::error("invalid_channel_subscription_request", message)
}

fn upstream_invalid(message: &str) -> Response {
    Response::error("upstream_invalid_channel_subscription", message)
}

impl ChainProvider {
    pub(super) fn resolve_channel_subscription(
        &self,
        chain_namespace: &str,
        network_id: &str,
        channel: &str,
        plan_id: u8,
        subscriber: &str,
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        let Some(expected_chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_market_not_configured",
                "no configured market source matches the channel network",
            );
        };
        if chain_namespace != format!("eip155:{expected_chain_id}") {
            return invalid_request("chain namespace does not match network");
        }
        if plan_id == 0 {
            return invalid_request("plan id 0 names no plan");
        }
        for address in [channel, subscriber] {
            if let Err(err) = validate_evm_address(address) {
                return invalid_request(&err);
            }
        }
        let channel = normalize_evm_address(channel);
        let subscriber = normalize_evm_address(subscriber);
        if channel == EVM_ZERO_ADDRESS {
            return invalid_request("channel must not be the zero address");
        }
        let market = match self.configured_protected_content_market_source(network_id) {
            Ok(market) => market,
            Err(response) => return response,
        };
        let observation = match self.observe_channel_subscription(
            network,
            market,
            &channel,
            plan_id,
            &subscriber,
        ) {
            Ok(observation) => observation,
            Err(response) => return response,
        };
        let (processor, plan, own, subscribed) = match observation.channel {
            ChannelStanding::NotAcknowledged => {
                return Response::error(
                    "channel_not_acknowledged",
                    "the market system tracker does not acknowledge this channel",
                )
            }
            ChannelStanding::NotSubscribable => {
                return Response::error(
                    "channel_not_subscribable",
                    "the channel does not support subscriptions",
                )
            }
            ChannelStanding::ProcessorUnbound => {
                return Response::error(
                    "channel_payment_processor_unbound",
                    "the channel payment processor is not bound to it",
                )
            }
            ChannelStanding::Vouched {
                processor,
                plan,
                own,
                subscribed,
            } => (processor, plan, own, subscribed),
        };
        let steps = if plan.active && !own && !subscribed {
            match subscription_steps(&channel, plan_id, &processor, &plan) {
                Ok(steps) => steps,
                Err(err) => return invalid_request(&err),
            }
        } else {
            Vec::new()
        };
        Response::ok(json!({
            "schema": CHANNEL_SUBSCRIPTION_SCHEMA,
            "network": network.id,
            "channel": channel,
            "processor": processor,
            "plan": {
                "plan_id": plan_id,
                "pay_token": plan.pay_token,
                "price": plan.price,
                "duration": plan.duration,
                "active": plan.active,
            },
            "own": own,
            "subscribed": subscribed,
            "steps": steps,
        }))
    }

    fn observe_channel_subscription(
        &self,
        network: &ChainNetwork,
        market: &ProtectedContentMarketMethod,
        channel: &str,
        plan_id: u8,
        subscriber: &str,
    ) -> Result<ChannelSubscriptionObservation, Response> {
        let read = |rpc_url: &str, pin: Option<&ChannelSubscriptionObservation>| {
            let mut source = network.clone();
            source.rpc_url = rpc_url.to_string();
            let (chain_id, block) = match pin {
                Some(pin) => {
                    let block = self
                        .evm_rpc(
                            &source,
                            "eth_getBlockByNumber",
                            json!([format!("0x{:x}", pin.finalized_block_number), false]),
                        )
                        .ok()
                        .and_then(|value| evm_finalized_block(&value).ok());
                    match block {
                        Some(block)
                            if block.finalized_block_number == pin.finalized_block_number
                                && block.finalized_block_hash == pin.finalized_block_hash =>
                        {
                            (pin.chain_id, block)
                        }
                        _ => return Ok(None),
                    }
                }
                None => {
                    let chain_id = self
                        .evm_rpc(&source, "eth_chainId", json!([]))
                        .ok()
                        .and_then(|value| value.as_str().and_then(|v| parse_hex_u64(v).ok()));
                    let block = self
                        .evm_rpc(&source, "eth_getBlockByNumber", json!(["latest", false]))
                        .ok()
                        .and_then(|value| evm_finalized_block(&value).ok());
                    match (chain_id, block) {
                        (Some(chain_id), Some(block)) => (chain_id, block),
                        _ => return Ok(None),
                    }
                }
            };
            let Some(channel) = self.channel_standing_at(
                &source,
                &market.authority_gateway_contract,
                channel,
                plan_id,
                subscriber,
                block.finalized_block_hash,
            )?
            else {
                return Ok(None);
            };
            Ok(Some(ChannelSubscriptionObservation {
                chain_id,
                finalized_block_number: block.finalized_block_number,
                finalized_block_hash: block.finalized_block_hash,
                channel,
            }))
        };
        let (observed, first_error) =
            self.observe_corroborating_sources(&market.evidence_rpc_urls, |url| read(url, None));
        if observed
            .iter()
            .any(|(_, observation)| Some(observation.chain_id) != network.chain_id)
        {
            return Err(Response::error(
                "conflicting_channel_subscription_observations",
                "channel subscription sources disagree with the configured chain id",
            ));
        }
        let successful =
            pin_to_lowest_finalized(&observed, |url, pin| read(url, Some(pin)).ok().flatten());
        if successful.len() >= 2 {
            if successful[1..].iter().any(|other| *other != successful[0]) {
                return Err(Response::error(
                    "conflicting_channel_subscription_observations",
                    "channel subscription sources disagree at the pinned block",
                ));
            }
            return Ok(successful[0].clone());
        }
        if successful.is_empty() {
            if let Some(response) = first_error {
                return Err(response);
            }
        }
        Err(Response::error(
            "insufficient_channel_subscription_observations",
            "channel subscription sources produced fewer than two matching observations",
        ))
    }

    /// Reads the channel at one block. `Ok(None)`: the source did not answer.
    fn channel_standing_at(
        &self,
        source: &ChainNetwork,
        authority_gateway: &str,
        channel: &str,
        plan_id: u8,
        subscriber: &str,
        block_hash: Digest32,
    ) -> Result<Option<ChannelStanding>, Response> {
        let call = |to: &str, data: Result<String, String>| -> Result<Option<Value>, Response> {
            let data = data.map_err(|err| invalid_request(&err))?;
            Ok(self
                .evm_rpc(
                    source,
                    "eth_call",
                    json!([
                        { "to": to, "data": data },
                        {
                            "blockHash": format!("0x{}", encode_hex(block_hash.as_bytes())),
                            "requireCanonical": true,
                        }
                    ]),
                )
                .ok())
        };
        let address = |value: &str| abi_word_address(value).map_err(|err| invalid_request(&err));
        let as_bool = |value: Value| decode_evm_bool(&value).map_err(|err| upstream_invalid(&err));
        let as_address = |value: Value, label: &str| {
            decode_evm_address_word(&value, label).map_err(|err| upstream_invalid(&err))
        };
        macro_rules! read {
            ($to:expr, $data:expr) => {
                match call($to, $data)? {
                    Some(value) => value,
                    None => return Ok(None),
                }
            };
        }

        let store = as_address(
            read!(authority_gateway, encode_authority_gateway_cstore_call()),
            "cstore",
        )?;
        if store == EVM_ZERO_ADDRESS {
            return Err(upstream_invalid(
                "the market system tracker is the zero address",
            ));
        }
        let acknowledged = as_bool(read!(
            &store,
            encode_static_call(SYSTEM_TRACKER_ACKNOWLEDGED_SELECTOR, &[address(channel)?])
        ))?;
        if !acknowledged {
            return Ok(Some(ChannelStanding::NotAcknowledged));
        }
        let subscribable = as_bool(read!(
            channel,
            encode_supports_interface_call(ISUBSCRIBABLE_INTERFACE_ID)
        ))?;
        if !subscribable {
            return Ok(Some(ChannelStanding::NotSubscribable));
        }
        let processor = as_address(
            read!(channel, encode_operatives_payment_processor_call()),
            "paymentProcessor",
        )?;
        if processor == EVM_ZERO_ADDRESS {
            return Ok(Some(ChannelStanding::ProcessorUnbound));
        }
        let bound = as_bool(read!(
            &store,
            encode_static_call(
                SYSTEM_TRACKER_IS_BOUND_PROCESSOR_SELECTOR,
                &[address(&processor)?, address(channel)?]
            )
        ))?;
        if !bound {
            return Ok(Some(ChannelStanding::ProcessorUnbound));
        }
        let plan = decode_channel_plan(
            &read!(
                channel,
                encode_static_call(CHANNEL_PLANS_SELECTOR, &[abi_word_usize(plan_id.into())])
            ),
            plan_id,
        )
        .map_err(|err| upstream_invalid(&err))?;
        if plan.pay_token == channel || plan.pay_token == processor {
            return Err(upstream_invalid(
                "plan pay token must not be the channel or its processor",
            ));
        }
        let default_admin_role = vec![0u8; 32];
        let own = as_bool(read!(
            channel,
            encode_static_call(
                ACCESS_CONTROL_HAS_ROLE_SELECTOR,
                &[default_admin_role, address(subscriber)?]
            )
        ))?;
        let subscribed = as_bool(read!(
            channel,
            encode_static_call(
                CHANNEL_HAS_ACTIVE_SUBSCRIPTION_SELECTOR,
                &[address(subscriber)?]
            )
        ))?;
        Ok(Some(ChannelStanding::Vouched {
            processor,
            plan,
            own,
            subscribed,
        }))
    }
}

/// Native plans pay the price as value with `subscribePlan`; ERC-20 plans
/// first approve the channel's processor for exactly the price, because the
/// processor pulls the tokens and the call itself must carry no value.
fn subscription_steps(
    channel: &str,
    plan_id: u8,
    processor: &str,
    plan: &ChannelPlanRead,
) -> Result<Vec<Value>, String> {
    let subscribe = encode_subscribe_plan_call(plan_id)?;
    if plan.pay_token == EVM_ZERO_ADDRESS {
        return Ok(vec![json!({
            "stage": "subscribe",
            "to": channel,
            "value": plan.price,
            "data": subscribe,
        })]);
    }
    Ok(vec![
        json!({
            "stage": "approval",
            "to": plan.pay_token,
            "value": "0x0",
            "data": encode_erc20_approve_call(processor, &plan.price)?,
        }),
        json!({
            "stage": "subscribe",
            "to": channel,
            "value": "0x0",
            "data": subscribe,
        }),
    ])
}
