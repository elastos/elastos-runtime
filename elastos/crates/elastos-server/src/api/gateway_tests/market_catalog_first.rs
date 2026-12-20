//! Catalog-first Explore (#781): the index answer decides each card, the
//! wallet address travels only to the approved index host, and every item
//! carries what its Buy click needs without a second read.

use super::*;

const USDC: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const LEDGER: &str = "0x1431cf1924654df027d9d7184a9e721b42a10ce4";
const SIGNER: &str = "0xdb0e70c1451afa45d34fc16f55b7dbd9b4181010";

fn base_source() -> MarketCatalogSource {
    MarketCatalogSource {
        chain_namespace: "eip155:8453".to_string(),
        network: "base-mainnet".to_string(),
        pay_tokens: vec![(USDC.to_string(), 6)],
    }
}

fn row_with_access(access: Value) -> Value {
    json!({ "data": { "result": { "data": [{
        "contractAddress": LEDGER,
        "hexTokenID": "0x9",
        "tokenURI": "ipfs://Qmci4hRgVsUg2oN254FrnG1TBCPXwbkHc2v3KKDUHSxXYi/metadata.json",
        "paymentToken": USDC,
        "price": 0.2,
        "metadata": { "kid": "27df70c564295e2fbc1967719ffdb12e" },
        "access": access,
        "operative": {
            "address": "0x1aa4dd2cb9c9b784eaccedf5c679fd267cab1033",
            "owner": "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3",
            "access": { "listings": [
                { "seller": "0x34DAF31B99B5A59CEB18E424DBC112FA6E5F3DC3", "price": "200000", "quantity": 3, "payToken": USDC },
                { "seller": "0xab5028bdbb0826ad6f1885478e421db677b0001a", "price": 150000, "quantity": "1", "payToken": USDC }
            ] }
        }
    }] } } })
}

/// The user's rule, exactly: only `access` decides the card.
#[test]
fn catalog_card_action_is_open_only_when_the_index_grants_access() {
    for (access, expected) in [
        (Value::Null, CardAction::Buy),
        (json!([]), CardAction::Buy),
        (
            json!([{ "haveAccess": false, "entitlement": 0 }]),
            CardAction::Buy,
        ),
        (
            json!([{ "haveAccess": false, "entitlement": 0 }, { "haveAccess": true, "entitlement": 1 }]),
            CardAction::Open,
        ),
        (
            json!([{ "haveAccess": true, "entitlement": 2 }]),
            CardAction::Open,
        ),
    ] {
        let items =
            market_catalog_from_payload(&row_with_access(access.clone()), &base_source()).unwrap();
        assert_eq!(items[0].card_action, expected, "access {access}");
    }
}

/// Access is asked on the item itself, beside (not inside) the operative's
/// listings, so the index answers it for the signer.
#[test]
fn catalog_query_asks_the_item_s_own_access() {
    let item_access = "unpublished access { haveAccess entitlement }";
    assert!(
        MARKET_CATALOG_QUERY.contains(item_access),
        "{MARKET_CATALOG_QUERY}"
    );
}

/// A Buy click needs no second read: the claim `buy_offer` accepts, the
/// folder it checks, and every offer in the units it compares.
#[test]
fn catalog_item_carries_the_buy_claim_the_asset_uri_and_every_offer() {
    let items = market_catalog_from_payload(&row_with_access(json!([])), &base_source()).unwrap();
    let item = serde_json::to_value(&items[0]).unwrap();
    assert_eq!(
        item["item"],
        json!({
            "chain_namespace": "eip155:8453",
            "network": "base-mainnet",
            "ledger": LEDGER,
            "token_id": "0x9",
            "kid": "0x27df70c564295e2fbc1967719ffdb12e"
        }),
        "{item}"
    );
    // The claim is exactly what `buy_offer` deserializes, unknown fields refused.
    let claim: crate::protected_content_market::RuntimeMarketBuyItemClaim =
        serde_json::from_value(item["item"].clone()).unwrap();
    assert_eq!(claim.token_id, "0x9");
    assert_eq!(
        item["assetUri"],
        "elastos://Qmci4hRgVsUg2oN254FrnG1TBCPXwbkHc2v3KKDUHSxXYi"
    );
    assert_eq!(
        item["offers"],
        json!([
            { "seller": "0x34daf31b99b5a59ceb18e424dbc112fa6e5f3dc3", "price": "0x30d40", "payToken": USDC, "quantity": "0x3" },
            { "seller": "0xab5028bdbb0826ad6f1885478e421db677b0001a", "price": "0x249f0", "payToken": USDC, "quantity": "0x1" }
        ])
    );
    assert_eq!(item["cardAction"], "buy");
    // This Home's own records no longer decide a catalog card.
    for gone in ["mintId", "contentKind", "accessState"] {
        assert!(item.get(gone).is_none(), "{gone} in {item}");
    }
}

/// Without a known chain there is no claim to send; the card still shows.
#[test]
fn catalog_item_without_a_market_chain_has_no_claim() {
    let source = MarketCatalogSource {
        chain_namespace: String::new(),
        network: String::new(),
        pay_tokens: Vec::new(),
    };
    let items = market_catalog_from_payload(&row_with_access(json!([])), &source).unwrap();
    let item = serde_json::to_value(&items[0]).unwrap();
    assert!(item.get("item").is_none(), "{item}");
    assert_eq!(item["cardAction"], "buy");
}

#[test]
fn decimal_quantities_become_canonical_hex() {
    for (given, expected) in [
        ("0", Some("0x0")),
        ("000", Some("0x0")),
        ("1", Some("0x1")),
        ("200000", Some("0x30d40")),
        (
            "115792089237316195423570985008687907853269984665640564039457584007913129639935",
            Some("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ),
        // 2^256 does not fit a uint256.
        (
            "115792089237316195423570985008687907853269984665640564039457584007913129639936",
            None,
        ),
        ("", None),
        ("12a", None),
        ("-1", None),
    ] {
        assert_eq!(
            decimal_to_hex_quantity(given).as_deref(),
            expected,
            "{given}"
        );
    }
}

#[test]
fn directory_signer_accepts_only_an_address_and_never_prints_it() {
    assert!(DirectorySigner::parse("not-an-address").is_none());
    assert!(DirectorySigner::parse("0x1234").is_none());
    let signer = DirectorySigner::parse(&SIGNER.to_ascii_uppercase().replace("0X", "0x")).unwrap();
    assert_eq!(signer.address(), SIGNER, "lowercased");
    let printed = format!("{signer:?}");
    assert!(!printed.contains(&SIGNER[2..]), "{printed}");
}

/// The approval a person gives names what leaves this Home.
#[test]
fn market_directory_approval_names_the_wallet_address() {
    assert!(
        MARKET_DIRECTORY.request_body.contains("wallet address"),
        "{}",
        MARKET_DIRECTORY.request_body
    );
}

/// A local GraphQL endpoint that records each request's head and answers
/// with `reply`.
async fn spawn_recording_server(
    reply: &'static str,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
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
                        log.lock().unwrap().push(text[..end].to_ascii_lowercase());
                        break;
                    }
                }
            }
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (format!("http://{addr}/graphql"), seen)
}

/// An index answer with no items; its length is counted from the body, so
/// the reply can never announce more bytes than it sends.
fn empty_catalog() -> &'static str {
    static REPLY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    REPLY.get_or_init(|| {
        let body = r#"{"data":{"result":{"total":0,"data":[]}}}"#;
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    })
}

fn test_timeouts() -> OnchainDirectoryTimeouts {
    OnchainDirectoryTimeouts {
        connect: std::time::Duration::from_millis(500),
        total: std::time::Duration::from_millis(1500),
    }
}

#[tokio::test]
async fn signed_catalog_read_sends_the_address_as_x_eth_signer() {
    let (endpoint, seen) = spawn_recording_server(empty_catalog()).await;
    let signer = DirectorySigner::parse(SIGNER).unwrap();
    MARKET_DIRECTORY
        .post_graphql_signed_at(
            &endpoint,
            MARKET_CATALOG_QUERY,
            json!({}),
            test_timeouts(),
            Some(&signer),
        )
        .await
        .unwrap();
    let heads = seen.lock().unwrap().clone();
    assert_eq!(heads.len(), 1);
    assert!(
        heads[0].contains(&format!("x-eth-signer: {SIGNER}")),
        "{}",
        heads[0]
    );
}

#[tokio::test]
async fn unsigned_catalog_read_sends_no_signer() {
    let (endpoint, seen) = spawn_recording_server(empty_catalog()).await;
    MARKET_DIRECTORY
        .post_graphql_signed_at(
            &endpoint,
            MARKET_CATALOG_QUERY,
            json!({}),
            test_timeouts(),
            None,
        )
        .await
        .unwrap();
    let heads = seen.lock().unwrap().clone();
    assert_eq!(heads.len(), 1);
    assert!(!heads[0].contains("x-eth-signer"), "{}", heads[0]);
}

/// The address goes to the approved host only: a redirect elsewhere is a
/// failed read, never a second request carrying the address.
#[tokio::test]
async fn signed_catalog_read_refuses_a_redirect() {
    let (elsewhere, elsewhere_seen) = spawn_recording_server(empty_catalog()).await;
    let redirect: &'static str = Box::leak(
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {elsewhere}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_boxed_str(),
    );
    let (endpoint, _) = spawn_recording_server(redirect).await;
    let signer = DirectorySigner::parse(SIGNER).unwrap();
    let result = MARKET_DIRECTORY
        .post_graphql_signed_at(
            &endpoint,
            MARKET_CATALOG_QUERY,
            json!({}),
            test_timeouts(),
            Some(&signer),
        )
        .await;
    assert!(result.is_err(), "a redirect is not an answer");
    assert!(
        elsewhere_seen.lock().unwrap().is_empty(),
        "the address followed a redirect"
    );
}

/// A Home whose launch carries no wallet authority still gets its catalog
/// answer: no header, `hasWalletAccount: false`, and never a 403 or 500.
#[tokio::test]
async fn catalog_without_a_wallet_account_still_answers() {
    let data = tempfile::tempdir().unwrap();
    std::fs::write(
        data.path().join("config.toml"),
        "protected_content = true\n",
    )
    .unwrap();
    let app = gateway_router(test_state(data.path()));
    let token = issue_home_launch_token(data.path(), MARKETPLACE_CAPSULE_ID).unwrap();
    let request = test_browser_request("localhost:61180", "null")
        .uri("/api/apps/marketplace/items")
        .header("x-elastos-home-token", token)
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let answer: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["hasWalletAccount"], false, "{answer}");
}
