//! `resolve_channel_subscription`: a v3 channel plan, read from two
//! corroborating sources at one pinned block, and the steps that pay it.

use super::*;

const HEAD_HASH: &str = "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const GATEWAY: &str = "0x00000000000000000000000000000000000000aa";
const STORE: &str = "0x00000000000000000000000000000000000000cc";
const CHANNEL: &str = "0x0000000000000000000000000000000000000c01";
const PROCESSOR: &str = "0x00000000000000000000000000000000000000bb";
const TOKEN: &str = "0x00000000000000000000000000000000000000ee";
const SUBSCRIBER: &str = "0x0000000000000000000000000000000000000011";
const PLAN: u8 = 2;

/// What the chain holds for one channel and one subscriber.
#[derive(Clone)]
struct Channel {
    store: &'static str,
    acknowledged: bool,
    subscribable: bool,
    processor: &'static str,
    bound: bool,
    pay_token: &'static str,
    price: u64,
    active: bool,
    own: bool,
    subscribed: bool,
}

impl Default for Channel {
    fn default() -> Self {
        Self {
            store: STORE,
            acknowledged: true,
            subscribable: true,
            processor: PROCESSOR,
            bound: true,
            pay_token: EVM_ZERO_ADDRESS,
            price: 0x2710,
            active: true,
            own: false,
            subscribed: false,
        }
    }
}

fn word(hex: &str) -> String {
    format!("{:0>64}", hex.trim_start_matches("0x"))
}

fn flag(value: bool) -> Value {
    json!(format!("0x{}", word(if value { "1" } else { "0" })))
}

fn call(to: &str, data: String, result: Value) -> (&'static str, Value, Value) {
    (
        "eth_call",
        json!([
            { "to": to, "data": data },
            { "blockHash": HEAD_HASH, "requireCanonical": true }
        ]),
        result,
    )
}

fn state(chain: &Channel) -> Vec<(&'static str, Value, Value)> {
    let address = |value: &str| abi_word_address(value).unwrap();
    vec![
        ("eth_chainId", json!([]), json!("0x14")),
        (
            "eth_getBlockByNumber",
            json!(["latest", false]),
            finalized_block_json("0x2b", HEAD_HASH),
        ),
        call(
            GATEWAY,
            encode_authority_gateway_cstore_call().unwrap(),
            json!(format!("0x{}", word(chain.store))),
        ),
        call(
            chain.store,
            encode_static_call(SYSTEM_TRACKER_ACKNOWLEDGED_SELECTOR, &[address(CHANNEL)]).unwrap(),
            flag(chain.acknowledged),
        ),
        call(
            CHANNEL,
            encode_supports_interface_call(ISUBSCRIBABLE_INTERFACE_ID).unwrap(),
            flag(chain.subscribable),
        ),
        call(
            CHANNEL,
            encode_operatives_payment_processor_call().unwrap(),
            json!(format!("0x{}", word(chain.processor))),
        ),
        call(
            chain.store,
            encode_static_call(
                SYSTEM_TRACKER_IS_BOUND_PROCESSOR_SELECTOR,
                &[address(chain.processor), address(CHANNEL)],
            )
            .unwrap(),
            flag(chain.bound),
        ),
        call(
            CHANNEL,
            encode_static_call(CHANNEL_PLANS_SELECTOR, &[abi_word_usize(PLAN.into())]).unwrap(),
            json!(format!(
                "0x{}{}{}{}{}",
                word(&format!("{PLAN:x}")),
                word(chain.pay_token),
                word(&format!("{:x}", chain.price)),
                word("278d00"),
                word(if chain.active { "1" } else { "0" }),
            )),
        ),
        call(
            CHANNEL,
            encode_static_call(
                ACCESS_CONTROL_HAS_ROLE_SELECTOR,
                &[vec![0u8; 32], address(SUBSCRIBER)],
            )
            .unwrap(),
            flag(chain.own),
        ),
        call(
            CHANNEL,
            encode_static_call(
                CHANNEL_HAS_ACTIVE_SUBSCRIPTION_SELECTOR,
                &[address(SUBSCRIBER)],
            )
            .unwrap(),
            flag(chain.subscribed),
        ),
    ]
}

fn provider_reading(sources: Vec<Channel>) -> ChainProvider {
    provider_with_rights_rpc_policies_and_purchase(
        "http://127.0.0.1:9".to_string(),
        "0x12345678",
        json!([]),
        protected_content_market_source(
            sources
                .iter()
                .map(|chain| spawn_rpc_state_server(state(chain)))
                .collect(),
        ),
    )
}

fn resolve_on(chain: Channel) -> Response {
    resolve(&mut provider_reading(vec![chain.clone(), chain]), PLAN)
}

fn resolve(provider: &mut ChainProvider, plan_id: u8) -> Response {
    provider.handle(Request::ResolveChannelSubscription {
        chain_namespace: "eip155:20".to_string(),
        network: "esc-local".to_string(),
        channel: CHANNEL.to_string(),
        plan_id,
        subscriber: SUBSCRIBER.to_string(),
    })
}

fn error_code(response: Response) -> String {
    match response {
        Response::Error { code, .. } => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[test]
fn a_native_plan_is_paid_by_one_subscribe_carrying_the_price() {
    let data = ok_data(resolve_on(Channel::default()));
    assert_eq!(data["schema"], CHANNEL_SUBSCRIPTION_SCHEMA);
    assert_eq!(data["network"], "esc-local");
    assert_eq!(data["channel"], CHANNEL);
    assert_eq!(data["processor"], PROCESSOR);
    assert_eq!(
        data["plan"],
        json!({
            "plan_id": PLAN,
            "pay_token": EVM_ZERO_ADDRESS,
            "price": "0x2710",
            "duration": "0x278d00",
            "active": true,
        })
    );
    assert_eq!(data["own"], false);
    assert_eq!(data["subscribed"], false);
    assert_eq!(
        data["steps"],
        json!([{
            "stage": "subscribe",
            "to": CHANNEL,
            "value": "0x2710",
            "data": encode_subscribe_plan_call(PLAN).unwrap(),
        }])
    );
    assert!(!serde_json::to_string(&data).unwrap().contains("127.0.0.1"));
}

#[test]
fn an_erc20_plan_approves_the_channel_processor_for_exactly_the_price_then_subscribes() {
    let data = ok_data(resolve_on(Channel {
        pay_token: TOKEN,
        ..Channel::default()
    }));
    assert_eq!(
        data["steps"],
        json!([
            {
                "stage": "approval",
                "to": TOKEN,
                "value": "0x0",
                "data": encode_erc20_approve_call(PROCESSOR, "0x2710").unwrap(),
            },
            {
                "stage": "subscribe",
                "to": CHANNEL,
                "value": "0x0",
                "data": encode_subscribe_plan_call(PLAN).unwrap(),
            }
        ])
    );
}

#[test]
fn subscribe_plan_call_data_carries_the_plan_and_empty_args() {
    assert_eq!(
        encode_subscribe_plan_call(7).unwrap(),
        format!("0xba19760a{}{}{}", word("7"), word("40"), word("0"))
    );
}

#[test]
fn a_plan_that_cannot_be_paid_now_answers_its_terms_and_no_steps() {
    for (chain, active, own, subscribed) in [
        (
            Channel {
                active: false,
                ..Channel::default()
            },
            false,
            false,
            false,
        ),
        (
            Channel {
                own: true,
                ..Channel::default()
            },
            true,
            true,
            false,
        ),
        (
            Channel {
                subscribed: true,
                ..Channel::default()
            },
            true,
            false,
            true,
        ),
    ] {
        let data = ok_data(resolve_on(chain));
        assert_eq!(data["plan"]["active"], active);
        assert_eq!(data["own"], own);
        assert_eq!(data["subscribed"], subscribed);
        assert_eq!(data["steps"], json!([]));
    }
}

#[test]
fn a_channel_the_market_does_not_vouch_for_is_refused() {
    for (chain, code) in [
        (
            Channel {
                acknowledged: false,
                ..Channel::default()
            },
            "channel_not_acknowledged",
        ),
        (
            Channel {
                subscribable: false,
                ..Channel::default()
            },
            "channel_not_subscribable",
        ),
        (
            Channel {
                bound: false,
                ..Channel::default()
            },
            "channel_payment_processor_unbound",
        ),
        (
            Channel {
                processor: EVM_ZERO_ADDRESS,
                ..Channel::default()
            },
            "channel_payment_processor_unbound",
        ),
        (
            Channel {
                store: EVM_ZERO_ADDRESS,
                ..Channel::default()
            },
            "upstream_invalid_channel_subscription",
        ),
    ] {
        assert_eq!(error_code(resolve_on(chain)), code);
    }
}

#[test]
fn malformed_plan_terms_are_refused() {
    for chain in [
        Channel {
            price: 0,
            ..Channel::default()
        },
        Channel {
            pay_token: PROCESSOR,
            ..Channel::default()
        },
        Channel {
            pay_token: CHANNEL,
            ..Channel::default()
        },
    ] {
        assert_eq!(
            error_code(resolve_on(chain)),
            "upstream_invalid_channel_subscription"
        );
    }
}

#[test]
fn a_request_naming_no_plan_a_zero_channel_or_another_chain_is_refused() {
    let mut provider = provider_reading(vec![Channel::default(), Channel::default()]);
    assert_eq!(
        error_code(resolve(&mut provider, 0)),
        "invalid_channel_subscription_request"
    );
    for (chain_namespace, channel, subscriber) in [
        ("eip155:1", CHANNEL, SUBSCRIBER),
        ("eip155:20", EVM_ZERO_ADDRESS, SUBSCRIBER),
        ("eip155:20", "not-an-address", SUBSCRIBER),
        ("eip155:20", CHANNEL, "not-an-address"),
    ] {
        assert_eq!(
            error_code(provider.handle(Request::ResolveChannelSubscription {
                chain_namespace: chain_namespace.to_string(),
                network: "esc-local".to_string(),
                channel: channel.to_string(),
                plan_id: PLAN,
                subscriber: subscriber.to_string(),
            })),
            "invalid_channel_subscription_request"
        );
    }
}

#[test]
fn sources_that_disagree_on_the_plan_are_refused() {
    let mut provider = provider_reading(vec![
        Channel::default(),
        Channel {
            price: 0x2711,
            ..Channel::default()
        },
    ]);
    assert_eq!(
        error_code(resolve(&mut provider, PLAN)),
        "conflicting_channel_subscription_observations"
    );
}

#[test]
fn one_source_is_not_enough() {
    let mut provider = provider_with_rights_rpc_policies_and_purchase(
        "http://127.0.0.1:9".to_string(),
        "0x12345678",
        json!([]),
        protected_content_market_source(vec![
            spawn_rpc_state_server(state(&Channel::default())),
            "http://127.0.0.1:9".to_string(),
        ]),
    );
    assert_eq!(
        error_code(resolve(&mut provider, PLAN)),
        "insufficient_channel_subscription_observations"
    );
}

#[test]
fn a_plan_answer_for_another_plan_or_with_a_loose_flag_is_refused() {
    let answer = |plan: &str, active: &str| {
        json!(format!(
            "0x{}{}{}{}{}",
            word(plan),
            word(EVM_ZERO_ADDRESS),
            word("2710"),
            word("278d00"),
            word(active)
        ))
    };
    assert!(decode_channel_plan(&answer("2", "1"), 2).unwrap().active);
    assert!(decode_channel_plan(&answer("3", "1"), 2).is_err());
    assert!(decode_channel_plan(&answer("2", "2"), 2).is_err());
    assert!(decode_channel_plan(&answer("2", "100"), 2).is_err());
}
