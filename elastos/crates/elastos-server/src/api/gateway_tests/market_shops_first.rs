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
        vec![
            ChannelState::Owned,
            ChannelState::Subscribed,
            ChannelState::None
        ]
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
    assert_eq!(serde_json::to_value(&channels[0]).unwrap()["state"], "none");
}

/// A local index answering each request with the next body in `bodies`, and
/// how many requests it answered.
async fn spawn_sequenced_index(
    bodies: Vec<&'static str>,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = served.clone();
    tokio::spawn(async move {
        let mut bodies = bodies.into_iter();
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(body) = bodies.next() else { break };
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let read = stream.read(&mut buf).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..read]);
                let text = String::from_utf8_lossy(&request).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text[..end]
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (format!("http://{addr}/graphql"), served)
}

const SHOP_A: &str = r#"{"data":{"result":{"total":1,"data":[{"address":"0xfe6d11ebaee52c58aaefec5923c7b7eb9fc4607b","name":"A"}]}}}"#;
const SHOP_B: &str = r#"{"data":{"result":{"total":1,"data":[{"address":"0xb7f25b04d15bfe7ddb9217caf06074fd0358cb00","name":"B"}]}}}"#;

/// One person's signed answer says what that person owns and subscribes to,
/// so it is never served from the shared cache and never stored in it.
#[tokio::test]
async fn signed_shops_read_neither_uses_nor_replaces_the_shared_cache() {
    reset_market_channels_cache().await;
    let dir = tempfile::tempdir().unwrap();
    MARKET_DIRECTORY
        .store_policy(dir.path(), "principal-shops-cache-test", 1)
        .unwrap();
    let (endpoint, served) = spawn_sequenced_index(vec![SHOP_A, SHOP_B]).await;
    let names = |response: &MarketChannelsResponse| {
        response
            .channels
            .iter()
            .map(|channel| channel.name.clone())
            .collect::<Vec<_>>()
    };
    let hits = || served.load(std::sync::atomic::Ordering::SeqCst);

    let unsigned = market_channels_response_at(dir.path(), None, None, &[], &endpoint)
        .await
        .unwrap();
    assert_eq!(names(&unsigned), vec!["A"]);
    assert_eq!(hits(), 1);

    let viewer = DirectorySigner::parse(VIEWER).unwrap();
    let signed = market_channels_response_at(dir.path(), None, Some(&viewer), &[], &endpoint)
        .await
        .unwrap();
    assert_eq!(names(&signed), vec!["B"], "a signed read asks the index");
    assert_eq!(hits(), 2);

    let again = market_channels_response_at(dir.path(), None, None, &[], &endpoint)
        .await
        .unwrap();
    assert_eq!(
        names(&again),
        vec!["A"],
        "the signed answer did not replace the shared cache"
    );
    assert_eq!(hits(), 2, "the unsigned read was served from the cache");
    reset_market_channels_cache().await;
}

/// Subscriptions living past the first 50-row page are discovered through
/// bounded offset pagination and deduplicated by lowercase channel address.
#[tokio::test]
async fn shops_paginates_channels_and_discovers_subscriptions_past_first_page() {
    let dir = tempfile::tempdir().unwrap();
    MARKET_DIRECTORY
        .store_policy(dir.path(), "principal-shops-pagination-test", 1)
        .unwrap();
    let now = 1_800_000_000_u64;
    let addr = |index: u64| format!("0x{index:040x}");
    let page1_rows: Vec<Value> = (1..=50)
        .map(|i| {
            channel(
                &addr(i),
                "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
                Value::Null,
            )
        })
        .collect();
    let dup_addr = addr(50);
    let sub_addr = addr(52);
    let page2_rows = vec![
        channel(
            &dup_addr,
            "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
            Value::Null,
        ),
        channel(
            &addr(51),
            "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
            Value::Null,
        ),
        channel(
            &sub_addr,
            "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
            json!({ "planId": 1, "expireAt": now + 3600 }),
        ),
    ];
    let page1 = Box::leak(
        serde_json::to_string(&json!({
            "data": { "result": { "total": 53, "data": page1_rows } }
        }))
        .unwrap()
        .into_boxed_str(),
    );
    let page2 = Box::leak(
        serde_json::to_string(&json!({
            "data": { "result": { "total": 53, "data": page2_rows } }
        }))
        .unwrap()
        .into_boxed_str(),
    );
    let (endpoint, served) = spawn_sequenced_index(vec![page1, page2]).await;
    let viewer = DirectorySigner::parse(VIEWER).unwrap();
    let channels = fetch_market_channels(dir.path(), &endpoint, Some(&viewer), &pay_tokens(), now)
        .await
        .unwrap();
    assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(
        channels.len(),
        52,
        "cross-page duplicate must be deduplicated"
    );
    let subscribed = channels
        .iter()
        .find(|entry| entry.address == sub_addr)
        .expect("channel past page 1 must be present");
    assert_eq!(subscribed.state, ChannelState::Subscribed);
}
