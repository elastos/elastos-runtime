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
        let items = market_catalog_from_payload(&row_with_access(access.clone()), &base_source())
            .unwrap()
            .0;
        assert_eq!(items[0].card_action, expected, "access {access}");
    }
}

/// Access is asked on the item itself, beside (not inside) the operative's
/// listings, so the index answers it for the signer.
#[test]
fn catalog_query_asks_the_item_s_own_access() {
    let item_access = "unpublished isAppropriate access { haveAccess entitlement }";
    assert!(
        MARKET_CATALOG_QUERY.contains(item_access),
        "{MARKET_CATALOG_QUERY}"
    );
}

/// A Buy click needs no second read: the claim `buy_offer` accepts, the
/// folder it checks, and every offer in the units it compares.
#[test]
fn catalog_item_carries_the_buy_claim_the_asset_uri_and_every_offer() {
    let items = market_catalog_from_payload(&row_with_access(json!([])), &base_source())
        .unwrap()
        .0;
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
    let items = market_catalog_from_payload(&row_with_access(json!([])), &source)
        .unwrap()
        .0;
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
                        // The head lowercased, for header matching; the body
                        // as it came, for what was asked.
                        log.lock().unwrap().push(format!(
                            "{}\r\n\r\n{}",
                            text[..end].to_ascii_lowercase(),
                            &text[end + 4..]
                        ));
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

/// The index decides the order and the kind, so a page shows the newest of
/// everything rather than a re-sort of whichever rows came first. Only the
/// orders and kinds named here reach the index; anything else is the default.
#[test]
fn catalog_page_reads_only_known_sorts_and_kinds() {
    let page = |sort: Option<&str>, kind: Option<&str>, offset: Option<u32>| {
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            sort: sort.map(str::to_string),
            kind: kind.map(str::to_string),
            offset,
        })
    };
    assert_eq!(page(None, None, None), MarketCatalogPage::default());
    assert_eq!(MarketCatalogPage::default().sort_by, "createdAt$desc");
    assert_eq!(page(Some("listed"), None, None).sort_by, "listedAt$desc");
    assert_eq!(page(Some("price-asc"), None, None).sort_by, "price$asc");
    assert_eq!(page(Some("price-desc"), None, None).sort_by, "price$desc");
    assert_eq!(
        page(Some("views$desc"), None, None).sort_by,
        "createdAt$desc"
    );
    assert_eq!(page(None, Some("videos"), None).content_types, ["video"]);
    assert_eq!(page(None, Some("musics"), None).content_types, ["audio"]);
    assert_eq!(
        page(None, Some("documents"), None).content_types,
        ["document", "text", "comic"]
    );
    assert_eq!(page(None, Some("images"), None).content_types, ["image"]);
    assert_eq!(page(None, Some("other"), None).content_types, ["3d-model"]);
    assert!(page(None, Some("all"), None).content_types.is_empty());
    assert!(page(None, Some("$where"), None).content_types.is_empty());
    assert_eq!(page(None, None, Some(72)).offset, 72);
    assert_eq!(
        page(None, None, Some(u32::MAX)).offset,
        MARKET_CATALOG_MAX_OFFSET
    );
}

/// `contentType` is sent for one kind and left out for every kind: the
/// index reads an empty list as "all", but an absent field is the shape its
/// validator has always accepted.
#[test]
fn catalog_query_names_content_types_only_for_one_kind() {
    assert!(market_catalog_query_input(&[]).get("contentType").is_none());
    assert_eq!(
        market_catalog_query_input(&["video"])["contentType"],
        json!(["video"])
    );
}

/// The next page starts after every row the index sent, kept or dropped,
/// and there is none after a short page or one that reaches the total.
#[test]
fn catalog_next_offset_follows_every_row_the_index_sent() {
    let full = MARKET_CATALOG_PAGE_LIMIT as usize;
    assert_eq!(
        market_catalog_next_offset(0, full, Some(100)),
        Some(MARKET_CATALOG_PAGE_LIMIT)
    );
    assert_eq!(
        market_catalog_next_offset(0, full, None),
        Some(MARKET_CATALOG_PAGE_LIMIT)
    );
    assert_eq!(market_catalog_next_offset(0, full - 1, Some(100)), None);
    assert_eq!(
        market_catalog_next_offset(0, full, Some(u64::from(MARKET_CATALOG_PAGE_LIMIT))),
        None
    );
    assert_eq!(
        market_catalog_next_offset(MARKET_CATALOG_MAX_OFFSET, full, None),
        None
    );
}

/// What the page chose is what the index is asked: the sort, the kind, the
/// offset and one page of rows -- and the answer's total comes back.
#[tokio::test]
async fn catalog_page_request_carries_the_sort_kind_and_offset() {
    static REPLY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let reply = REPLY.get_or_init(|| {
        let body = r#"{"data":{"result":{"total":120,"data":[]}}}"#;
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let (endpoint, seen) = spawn_recording_server(reply).await;
    let dir = super::market_directory::approved_market_directory();
    let page = MarketCatalogPage::from_query(&MarketCatalogPageQuery {
        sort: Some("price-asc".into()),
        kind: Some("videos".into()),
        offset: Some(36),
    });
    let answer = fetch_market_catalog_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        page,
    )
    .await
    .unwrap();
    assert_eq!(answer.total, Some(120));
    assert!(answer.items.is_empty());
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    let (_, body) = requests[0].split_once("\r\n\r\n").unwrap();
    let body: Value = serde_json::from_str(body).unwrap();
    assert_eq!(
        body["variables"]["filters"],
        json!({ "limit": MARKET_CATALOG_PAGE_LIMIT, "offset": 36, "sortBy": "price$asc" })
    );
    assert_eq!(body["variables"]["query"]["contentType"], json!(["video"]));
}

#[tokio::test]
async fn catalog_classified_scan_surfaces_capitalized_and_other_elastos_items_and_tags_lit() {
    let items = json!([
        {
            "contractAddress": "0x1111111111111111111111111111111111111111",
            "hexTokenID": "0x1",
            "name": "Other PDF V1",
            "contentType": "Other",
            "tokenURI": "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/metadata.json",
            "createdAt": 1790138251000u64,
            "channel": { "address": "0x1111111111111111111111111111111111111111", "name": "Studio Alpha" },
            "metadata": { "media": { "contentType": "Other", "protectionType": ["cenc:elastos-pq-hybrid-threshold-v1"] } }
        },
        {
            "contractAddress": "0x1111111111111111111111111111111111111111",
            "hexTokenID": "0x2",
            "name": "Cap Video V1",
            "contentType": "Video",
            "createdAt": 1790138252000u64,
            "metadata": { "media": { "contentType": "Video", "protectionType": ["cenc:elastos-pq-hybrid-threshold-v1"] } }
        },
        {
            "contractAddress": "0x1111111111111111111111111111111111111111",
            "hexTokenID": "0x3",
            "name": "Cap Image V1",
            "contentType": "Image",
            "createdAt": 1790138253000u64,
            "metadata": { "media": { "contentType": "Image", "protectionType": ["cenc:elastos-pq-hybrid-threshold-v1"] } }
        },
        {
            "contractAddress": "0x1111111111111111111111111111111111111111",
            "hexTokenID": "0x4",
            "name": "Lit Film",
            "contentType": "video",
            "createdAt": 1790138254000u64,
            "metadata": { "media": { "contentType": "video", "protectionType": ["cenc:lit-aes-gcm-v3"] } }
        },
        {
            "contractAddress": "0x1111111111111111111111111111111111111111",
            "hexTokenID": "0x5",
            "name": "Legacy V0",
            "contentType": "document",
            "createdAt": 1790138255000u64,
            "metadata": { "media": { "contentType": "application/pdf", "protectionType": ["cenc:elastos-pq-hybrid-threshold-v0"] } }
        }
    ]);
    let body =
        serde_json::json!({ "data": { "result": { "total": 5, "data": items } } }).to_string();
    let reply: &'static str = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_boxed_str(),
    );
    let (endpoint, seen) = spawn_recording_server(reply).await;
    let dir = super::market_directory::approved_market_directory();

    let other = fetch_market_catalog_classified_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("other".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(other.total, Some(1));
    assert_eq!(other.items[0].display_name, "Other PDF V1");
    assert_eq!(other.items[0].channel_name, "Studio Alpha");
    assert_eq!(other.items[0].playback_compatibility, "elastos");

    let videos = fetch_market_catalog_classified_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("videos".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(videos.total, Some(2));
    assert_eq!(videos.items[0].playback_compatibility, "elastos");
    assert_eq!(videos.items[1].playback_compatibility, "incompatible_lit");

    let images = fetch_market_catalog_classified_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("images".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(images.total, Some(1));
    assert_eq!(images.items[0].display_name, "Cap Image V1");

    let docs = fetch_market_catalog_classified_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("documents".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(docs.total, Some(1));
    assert_eq!(docs.items[0].playback_compatibility, "elastos_legacy");

    // All four shelf reads coalesced onto a single unfiltered index scan.
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    let (_, req_body) = requests[0].split_once("\r\n\r\n").unwrap();
    let req_json: Value = serde_json::from_str(req_body).unwrap();
    assert!(req_json["variables"]["query"].get("contentType").is_none());
}

async fn spawn_paginated_catalog_server(
    total: usize,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            let body_json: Value = loop {
                let read = stream.read(&mut buf).await.unwrap_or(0);
                if read == 0 {
                    break Value::Null;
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
                        break serde_json::from_str(&text[end + 4..]).unwrap_or(Value::Null);
                    }
                }
            };
            log.lock().unwrap().push(body_json.clone());
            let limit = body_json["variables"]["filters"]["limit"]
                .as_u64()
                .unwrap_or(36) as usize;
            let offset = body_json["variables"]["filters"]["offset"]
                .as_u64()
                .unwrap_or(0) as usize;
            let end = offset.saturating_add(limit).min(total);
            let data: Vec<Value> = (offset..end)
                .map(|i| {
                    let idx = i + 1;
                    json!({
                        "contractAddress": "0x1111111111111111111111111111111111111111",
                        "hexTokenID": format!("0x{idx:x}"),
                        "name": format!("Item {idx}"),
                        "contentType": "document",
                        "createdAt": 1790138251000u64 + idx as u64,
                        "metadata": {
                            "media": {
                                "contentType": "application/pdf",
                                "protectionType": ["cenc:elastos-pq-hybrid-threshold-v1"],
                            }
                        }
                    })
                })
                .collect();
            let reply_body =
                json!({ "data": { "result": { "total": total, "data": data } } }).to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                reply_body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (format!("http://{addr}/graphql"), seen)
}

#[tokio::test]
async fn unfiltered_catalog_pages_directly_past_500_items() {
    let (endpoint, seen) = spawn_paginated_catalog_server(700).await;
    let dir = super::market_directory::approved_market_directory();
    let answer = fetch_market_catalog_classified_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            offset: Some(600),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(answer.total, Some(700));
    assert_eq!(answer.items.len(), 36);
    assert_eq!(answer.items[0].display_name, "Item 601");
    assert_eq!(answer.next_offset, Some(636));
    assert!(!answer.truncated);

    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0]["variables"]["filters"]["offset"], json!(600));
    assert_eq!(reqs[0]["variables"]["filters"]["limit"], json!(36));
    assert!(reqs[0]["variables"]["query"].get("contentType").is_none());
}

#[tokio::test]
async fn filtered_shelf_scan_exceeds_500_items_and_reports_truncation_at_cap() {
    let dir = super::market_directory::approved_market_directory();

    let (ep_550, seen_550) = spawn_paginated_catalog_server(550).await;
    let docs_550 = fetch_market_catalog_classified_at(
        dir.path(),
        &base_source(),
        &ep_550,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("documents".into()),
            offset: Some(504),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(docs_550.total, Some(550));
    assert!(!docs_550.truncated);
    assert_eq!(docs_550.items.len(), 36);
    assert_eq!(docs_550.items[0].display_name, "Item 505");
    assert_eq!(seen_550.lock().unwrap().len(), 6);

    let (ep_2600, seen_2600) = spawn_paginated_catalog_server(2600).await;
    let docs_2600 = fetch_market_catalog_classified_at(
        dir.path(),
        &base_source(),
        &ep_2600,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("documents".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(docs_2600.total, Some(2500));
    assert!(docs_2600.truncated);
    assert_eq!(seen_2600.lock().unwrap().len(), 25);
}

#[test]
fn published_pdf_metadata_classifies_into_documents_shelf() {
    let inputs = crate::protected_content_elacity_metadata::ElacityMetadataInputs {
        encrypted_content_cid: "bafycidofciphertext",
        content_type: "application/pdf",
        plaintext_bytes: 4096,
        kid_0x: "0x51515151515151515151515151515151",
        publisher_address: "0xab5028bdbb0826ad6f1885478e421db677b0001a",
        chain_id: 8453,
        ledger: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
        authority: "0x00000000000000000000000000000000000000aa",
        copies: 10,
        price: "100000",
        payment_token: "0x0000000000000000000000000000000000000000",
        payment_decimals: 18,
        image: "",
        protection: crate::protected_content_elacity_metadata::runtime_custody_protection(
            2,
            3,
            crate::protected_content_elacity_metadata::ProtectedContentIdentities {
                rights_policy: "cG9saWN5",
                key_envelope: "ZW52ZWxvcGU=",
                content_key_commitment: "Y29tbWl0bWVudA==",
                content_identity: "aWRlbnRpdHk=",
                pool_mint_share: None,
            },
        ),
        created_at: "2026-09-22T13:45:00Z",
        access_method: elastos_protected_content_runtime::RuntimeMintAccessMethod::BuyOnce,
        reseller_cut: None,
    };
    let files =
        crate::protected_content_elacity_metadata::elacity_metadata_files(None, &inputs).unwrap();
    let metadata: Value = serde_json::from_slice(&files[0].1).unwrap();
    let media_ct = metadata["media"]["contentType"].as_str().unwrap();
    assert_eq!(media_ct, "application/pdf");
    assert_eq!(catalog_shelf_kind(media_ct), "documents");
}

#[tokio::test]
async fn v1_other_pdf_like_kidpreneur_playbook_classifies_under_documents_and_caches_by_cid() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingContentProvider {
        files: std::collections::HashMap<(String, String), Vec<u8>>,
        reads: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Provider for CountingContentProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider("raw requests only".into()))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["content"]
        }

        fn name(&self) -> &'static str {
            "counting-content-provider"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let cid = request.get("cid").and_then(Value::as_str).unwrap_or("");
            let path = request.get("path").and_then(Value::as_str).unwrap_or("");
            if let Some(bytes) = self.files.get(&(cid.to_string(), path.to_string())) {
                use base64::Engine as _;
                Ok(json!({
                    "status": "ok",
                    "data": {
                        "data": base64::engine::general_purpose::STANDARD.encode(bytes),
                    }
                }))
            } else {
                Ok(json!({
                    "status": "error",
                    "error": { "code": "not_found", "message": "not_found" }
                }))
            }
        }
    }

    let playbook_cid = "bafybeih37cbibcrpulolrmppzsuqabm3is4pcwu5pvo4uoj45jxnvu5ctm";
    let real_other_cid = "bafybeigvnnulsmbnexrvyspkzpem6qjcgsbu4zjkefisghju6vuo7c7rs4";
    let missing_cid = "bafybeicpqftfjqjpgd27ztwkmcltt5pdhis2vmke5ys4qqotm33eshq6t4";
    let items = json!([
        {
            "contractAddress": "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
            "hexTokenID": "0x1",
            "name": "Kidpreneur Playbook",
            "contentType": "Other",
            "tokenURI": format!("ipfs://{playbook_cid}/metadata.json"),
            "createdAt": 1790138255000u64,
            "metadata": {
                "media": {
                    "contentType": "Other",
                    "protectionType": ["cenc:elastos-pq-hybrid-threshold-v1"]
                }
            }
        },
        {
            "contractAddress": "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
            "hexTokenID": "0x2",
            "name": "Archive Bundle",
            "contentType": "Other",
            "tokenURI": format!("ipfs://{real_other_cid}/metadata.json"),
            "createdAt": 1790138254000u64,
            "metadata": {
                "media": {
                    "contentType": "Other",
                    "protectionType": ["cenc:elastos-pq-hybrid-threshold-v1"]
                }
            }
        },
        {
            "contractAddress": "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
            "hexTokenID": "0x3",
            "name": "Unavailable Other",
            "contentType": "Other",
            "tokenURI": format!("ipfs://{missing_cid}/metadata.json"),
            "createdAt": 1790138253000u64,
            "metadata": {
                "media": {
                    "contentType": "Other",
                    "protectionType": ["cenc:elastos-pq-hybrid-threshold-v1"]
                }
            }
        },
        {
            "contractAddress": "0x807f9eb55a165c2daa74a5baefc6f47324a2825d",
            "hexTokenID": "0x4",
            "name": "Test PDF Quorum",
            "contentType": "document",
            "createdAt": 1790138252000u64,
            "metadata": {
                "media": {
                    "contentType": "application/pdf",
                    "protectionType": ["cenc:elastos-pq-hybrid-threshold-v0"]
                }
            }
        }
    ]);
    let body =
        serde_json::json!({ "data": { "result": { "total": 4, "data": items } } }).to_string();
    let reply: &'static str = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_boxed_str(),
    );
    let (endpoint, _) = spawn_recording_server(reply).await;
    let dir = super::market_directory::approved_market_directory();

    let reads = Arc::new(AtomicUsize::new(0));
    let mut files = std::collections::HashMap::new();
    files.insert(
        (playbook_cid.to_string(), "metadata.json".to_string()),
        serde_json::to_vec(&json!({
            "name": "Kidpreneur Playbook",
            "contentType": "Other",
            "media": { "contentType": "Other", "mimeType": "application/pdf" },
            "asset": { "mimeType": "application/pdf" }
        }))
        .unwrap(),
    );
    files.insert(
        (real_other_cid.to_string(), "metadata.json".to_string()),
        serde_json::to_vec(&json!({
            "name": "Archive Bundle",
            "contentType": "Other",
            "media": { "contentType": "Other", "mimeType": "application/zip" }
        }))
        .unwrap(),
    );
    let registry = Arc::new(ProviderRegistry::new());
    registry
        .register_sub_provider(
            "content",
            Arc::new(CountingContentProvider {
                files,
                reads: reads.clone(),
            }),
        )
        .await
        .unwrap();

    // Documents shelf includes Kidpreneur Playbook (resolved via metadata.json) + v0 PDF.
    let docs = fetch_market_catalog_classified_with_registry_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("documents".into()),
            ..Default::default()
        }),
        Some(&registry),
    )
    .await
    .unwrap();
    let playbook = docs
        .items
        .iter()
        .find(|item| item.display_name == "Kidpreneur Playbook")
        .expect("Kidpreneur Playbook must appear under Documents");
    assert_eq!(playbook.content_category, "application/pdf");
    assert_eq!(playbook.playback_compatibility, "elastos");
    assert!(docs
        .items
        .iter()
        .any(|item| item.display_name == "Test PDF Quorum"));

    // Other shelf excludes Kidpreneur Playbook and keeps real non-document items
    // plus unresolvable items (no unauthorized public IPFS fallback).
    let other = fetch_market_catalog_classified_with_registry_at(
        dir.path(),
        &base_source(),
        &endpoint,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery {
            kind: Some("other".into()),
            ..Default::default()
        }),
        Some(&registry),
    )
    .await
    .unwrap();
    assert!(!other
        .items
        .iter()
        .any(|item| item.display_name == "Kidpreneur Playbook"));
    assert!(other
        .items
        .iter()
        .any(|item| item.display_name == "Archive Bundle"));
    assert!(other
        .items
        .iter()
        .any(|item| item.display_name == "Unavailable Other"));

    // Fresh endpoint bypasses CatalogScanCache; immutable CID cache must prevent
    // re-reading Kidpreneur Playbook or Archive Bundle metadata, and negative TTL
    // prevents re-reading Unavailable Other.
    let reads_before_second = reads.load(Ordering::SeqCst);
    let (endpoint2, _) = spawn_recording_server(reply).await;
    let all = fetch_market_catalog_classified_with_registry_at(
        dir.path(),
        &base_source(),
        &endpoint2,
        test_timeouts(),
        None,
        MarketCatalogPage::from_query(&MarketCatalogPageQuery::default()),
        Some(&registry),
    )
    .await
    .unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), reads_before_second);
    let playbook_all = all
        .items
        .iter()
        .find(|item| item.display_name == "Kidpreneur Playbook")
        .unwrap();
    assert_eq!(playbook_all.content_category, "application/pdf");
}

#[tokio::test]
async fn catalog_answer_emits_opaque_access_subject_without_leaking_address() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), MARKETPLACE_CAPSULE_ID, &authority);
    let wallet = Arc::new(MockWalletProvider::default());
    let account_a = wallet
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let account_b = wallet
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    let addr_a = mock_managed_evm_address(1).unwrap();
    let addr_b = mock_managed_evm_address(2).unwrap();
    let set_default = |wallet: Arc<MockWalletProvider>, account_id: &str| {
        let principal_id = authority.principal_id.clone();
        let account_id = account_id.to_string();
        async move {
            let mut defaults = wallet.defaults.lock().await;
            defaults.clear();
            defaults.push(json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": principal_id,
                "chain_namespace": "eip155:8453",
                "intent": "transaction_intent",
                "account_id": account_id,
                "set_at": 10,
            }));
        }
    };
    set_default(wallet.clone(), &account_a).await;

    let registry = Arc::new(ProviderRegistry::new());
    registry
        .register_sub_provider("wallet", wallet.clone())
        .await
        .unwrap();
    let state = GatewayState {
        provider_registry: Some(registry),
        collaboration_chat_product_port: None,
        collaboration_presence_product_port: None,
        carrier_endpoint: None,
        collaboration_discovery_service: None,
        browser_internet: Default::default(),
        walletconnect: Default::default(),
        identity_manager: Arc::new(std::sync::OnceLock::new()),
        cache_dir: dir.path().to_path_buf(),
        data_dir: dir.path().to_path_buf(),
    };
    let headers = test_browser_request("localhost:61180", "null")
        .header("x-elastos-home-token", &token)
        .body(())
        .unwrap()
        .headers()
        .clone();
    let check_authority = require_app_runtime_wallet_authority(
        &state.data_dir,
        &headers,
        &[MARKETPLACE_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    )
    .expect("valid marketplace wallet authority");
    resolve_runtime_custody_buyer_account(&state, &check_authority, "eip155:8453")
        .await
        .expect("default buyer account resolves");

    let home_key =
        super::super::gateway_marketplace_listing::market_listing_access_subject_key(dir.path())
            .expect("device signing key present");
    let expected_a = super::super::gateway_marketplace_listing::market_listing_access_subject(
        &home_key,
        &authority.principal_id,
        "eip155:8453",
        &RuntimeCustodyCreatorAccount {
            account_id: account_a.clone(),
            address: addr_a.clone(),
            external_signer: false,
            connector_id: None,
        },
    );
    let expected_b = super::super::gateway_marketplace_listing::market_listing_access_subject(
        &home_key,
        &authority.principal_id,
        "eip155:8453",
        &RuntimeCustodyCreatorAccount {
            account_id: account_b.clone(),
            address: addr_b.clone(),
            external_signer: false,
            connector_id: None,
        },
    );
    assert_ne!(expected_a, expected_b);

    let (signer_a, subject_a) =
        market_catalog_signer_and_subject(&state, &headers, "eip155:8453").await;
    assert_eq!(
        signer_a.as_ref().map(DirectorySigner::address),
        Some(addr_a.as_str())
    );
    assert_eq!(subject_a.as_deref(), Some(expected_a.as_str()));

    let payload = market_catalog_items_answer_with_subject(
        10,
        &MarketCatalogPageAnswer {
            items: Vec::new(),
            total: Some(0),
            next_offset: None,
            truncated: false,
        },
        MarketCatalogPage::default(),
        true,
        Some("eip155:8453"),
        subject_a.as_deref(),
    );
    assert_eq!(payload["chainNamespace"], "eip155:8453");
    assert_eq!(payload["accessSubject"], expected_a);
    let serialized = serde_json::to_string(&payload)
        .unwrap()
        .to_ascii_lowercase();
    assert!(!serialized.contains(&addr_a.trim_start_matches("0x").to_ascii_lowercase()));

    set_default(wallet.clone(), &account_b).await;
    let (signer_b, subject_b) =
        market_catalog_signer_and_subject(&state, &headers, "eip155:8453").await;
    assert_eq!(
        signer_b.as_ref().map(DirectorySigner::address),
        Some(addr_b.as_str())
    );
    assert_eq!(subject_b.as_deref(), Some(expected_b.as_str()));
    assert_ne!(subject_a, subject_b);
}
