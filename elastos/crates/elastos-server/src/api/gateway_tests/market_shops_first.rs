//! Shops from the index (#781 step 9a): each channel's state is the index's
//! answer, read in the gateway, and no per-card chain read decides it.

use super::*;

const USDC: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const VIEWER: &str = "0xab5028bdbb0826ad6f1885478e421db677b0001a";

fn pay_tokens() -> Vec<(String, u8)> {
    vec![(USDC.to_string(), 6)]
}

fn channel(address: &str, creator: &str, subscription: Value) -> Value {
    json!({
        "address": address,
        "name": "Awesome CH. 0.9",
        "creator": { "address": creator },
        "plans": [
            { "planId": 1, "label": "1 Month", "price": 5, "payToken": USDC,
              "duration": { "value": 1, "unit": "months" } },
            { "planId": 2, "label": "6 Months", "price": 25.5, "payToken": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
              "duration": { "value": null, "unit": null } },
            // Unknown token: its price cannot be scaled, so the plan is not offered.
            { "planId": 3, "label": "Odd", "price": 1, "payToken": "0x1111111111111111111111111111111111111111" }
        ],
        "subscription": subscription
    })
}

fn payload(rows: Vec<Value>) -> Value {
    json!({ "data": { "result": { "total": rows.len(), "data": rows } } })
}

#[test]
fn shops_query_asks_creator_plans_and_subscription() {
    for field in [
        "creator { address }",
        "plans { planId label price payToken duration { value unit } }",
        "subscription { planId expireAt }",
    ] {
        assert!(
            MARKET_CHANNELS_QUERY.contains(field),
            "{field} missing from {MARKET_CHANNELS_QUERY}"
        );
    }
}

/// The index's answer decides the state; the viewer's address is compared in
/// the gateway and never serialized.
#[test]
fn shops_channel_state_comes_from_the_index() {
    let viewer = DirectorySigner::parse(VIEWER).unwrap();
    let rows = payload(vec![
        channel(
            "0xfe6d11ebaee52c58aaefec5923c7b7eb9fc4607b",
            &VIEWER.to_ascii_uppercase().replace("0X", "0x"),
            Value::Null,
        ),
        channel(
            "0xb7f25b04d15bfe7ddb9217caf06074fd0358cb00",
            "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
            json!({ "planId": 1, "expireAt": null }),
        ),
        channel(
            "0x8ccd97dc3e256dc612caca644ab93d88c57e779c",
            "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
            Value::Null,
        ),
    ]);
    let channels =
        market_channels_from_directory_payload(&rows, Some(&viewer), &pay_tokens(), 1_800_000_000)
            .unwrap();
    let states: Vec<ChannelState> = channels.iter().map(|channel| channel.state).collect();
    assert_eq!(
        states,
        vec![ChannelState::Owned, ChannelState::Subscribed, ChannelState::None]
    );
    let serialized = serde_json::to_string(&channels).unwrap();
    assert!(!serialized.contains(&VIEWER[2..]), "{serialized}");
    assert!(!serialized.contains("creator"), "{serialized}");
}

/// Without a viewer nothing is anyone's: every channel offers Subscribe.
#[test]
fn shops_without_a_viewer_owns_nothing() {
    let rows = payload(vec![channel(
        "0xfe6d11ebaee52c58aaefec5923c7b7eb9fc4607b",
        VIEWER,
        Value::Null,
    )]);
    let channels =
        market_channels_from_directory_payload(&rows, None, &pay_tokens(), 1_800_000_000).unwrap();
    assert_eq!(channels[0].state, ChannelState::None);
}

/// A subscription whose end has passed is not a subscription, whether the
/// index counts its end in seconds or in milliseconds.
#[test]
fn shops_expired_subscription_is_none() {
    let now = 1_800_000_000_u64;
    for (expire_at, expected) in [
        (json!(now - 1), ChannelState::None),
        (json!(now + 60), ChannelState::Subscribed),
        (json!((now - 1) * 1000), ChannelState::None),
        (json!((now + 60) * 1000), ChannelState::Subscribed),
    ] {
        let rows = payload(vec![channel(
            "0xfe6d11ebaee52c58aaefec5923c7b7eb9fc4607b",
            "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
            json!({ "planId": 1, "expireAt": expire_at.clone() }),
        )]);
        let viewer = DirectorySigner::parse(VIEWER).unwrap();
        let channels =
            market_channels_from_directory_payload(&rows, Some(&viewer), &pay_tokens(), now)
                .unwrap();
        assert_eq!(channels[0].state, expected, "expireAt {expire_at}");
    }
}

/// Plan prices are in token units on the index (5 USDC), and reach the page
/// as canonical hex base units (5000000 = 0x4c4b40).
#[test]
fn shops_plans_are_priced_in_base_units() {
    let rows = payload(vec![channel(
        "0xfe6d11ebaee52c58aaefec5923c7b7eb9fc4607b",
        "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
        Value::Null,
    )]);
    let channels =
        market_channels_from_directory_payload(&rows, None, &pay_tokens(), 1_800_000_000).unwrap();
    let plans = serde_json::to_value(&channels[0].plans).unwrap();
    assert_eq!(
        plans,
        json!([
            { "planId": 1, "label": "1 Month", "price": "0x4c4b40", "payToken": USDC,
              "duration": { "value": 1, "unit": "months" } },
            { "planId": 2, "label": "6 Months", "price": "0x1851960", "payToken": USDC }
        ])
    );
    assert_eq!(
        serde_json::to_value(&channels[0]).unwrap()["state"],
        "none"
    );
}
