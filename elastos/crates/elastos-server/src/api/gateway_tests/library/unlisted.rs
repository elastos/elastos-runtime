use super::*;
use crate::api::gateway::gateway_provider_proxy::{
    resolve_and_adopt_unlisted_item, UnlistedItemError,
};
use elastos_protected_content_contracts::{
    KeyEnvelopeIdentityV1, PoolMintShareStatementV2, RightsPolicyBodyV1,
    RuntimeOperationIssuerKeyV1, SignedPoolDescriptorAnyV1, SignedPoolMintShareV2,
};
use elastos_runtime::provider::{ProviderCarrierInvoker, ProviderCarrierRoute, ProviderInvocation};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

struct Describe(SignedPoolDescriptorAnyV1, AtomicUsize);
#[async_trait::async_trait]
impl ProviderCarrierInvoker for Describe {
    async fn invoke_carrier_provider(
        &self,
        _: &ProviderCarrierRoute,
        invocation: &ProviderInvocation,
        _: Value,
    ) -> Result<Value, ProviderError> {
        assert_eq!(
            invocation.op,
            elastos_protected_content_runtime::POOL_OP_DESCRIBE
        );
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(
            json!({"status":"ok","data":{"descriptor_b64":base64::engine::general_purpose::STANDARD.encode(self.0.canonical_bytes().unwrap())}}),
        )
    }
}

async fn fixture(
    share: bool,
) -> (
    TwoRuntimeMarketAsset,
    AdoptionBuyer,
    ViewerChainAsset,
    Arc<Describe>,
) {
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let asset = publish_two_runtime_market_asset().await;
    let buyer = adoption_buyer_on(&asset, BuyerPool::None).await;
    let package = &asset.package;
    let minter = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
    let issuer = RuntimeOperationIssuerKeyV1::new(minter.verifying_key().to_bytes()).unwrap();
    let descriptor =
        crate::protected_content_runtime::tests::process_fixture_pool_descriptor_for_test(
            &asset.process_fixture,
            issuer,
            crate::auth::now_ts(),
        );
    if share {
        let b64 = base64::engine::general_purpose::STANDARD;
        let key = KeyEnvelopeIdentityV1::from_canonical_bytes(
            &b64.decode(&package.key_envelope_identity_base64).unwrap(),
        )
        .unwrap();
        let seal = RightsPolicyBodyV1::from_canonical_bytes(
            &b64.decode(package.sealed_rights_policy_base64.as_ref().unwrap())
                .unwrap(),
        )
        .unwrap();
        let body = PoolMintShareStatementV2::new(
            *descriptor.pool(),
            issuer,
            key,
            seal.content_access_id(),
            seal.chain_id(),
            *seal.contract_address().as_bytes(),
        )
        .unwrap();
        let signature = minter.sign(&body.canonical_bytes().unwrap());
        let share = SignedPoolMintShareV2::new(body, signature.to_bytes().to_vec()).unwrap();
        let mut folders = asset.shared_content.lock().unwrap();
        let folder = folders.get_mut(&package.metadata_cid).unwrap();
        let mut doc: Value = serde_json::from_slice(&folder["metadata.json"]).unwrap();
        doc["asset"]["protections"][0]["pool_mint_share_base64"] =
            json!(b64.encode(share.canonical_bytes().unwrap()));
        folder.insert("metadata.json".into(), serde_json::to_vec(&doc).unwrap());
    }
    let carrier = Arc::new(Describe(descriptor, AtomicUsize::new(0)));
    buyer.registry.set_carrier_invoker(carrier.clone()).await;
    let item = ViewerChainAsset {
        ledger: package.ledger.clone(),
        token_id: package.token_id.clone(),
        metadata_uri: None,
    };
    reset_mock_chain_raw_requests();
    (asset, buyer, item, carrier)
}

async fn resolve(
    buyer: &AdoptionBuyer,
    item: &ViewerChainAsset,
) -> Result<String, UnlistedItemError> {
    resolve_and_adopt_unlisted_item(
        &gateway_state_for_buyer(buyer),
        MOCK_MANAGED_EVM_ADDRESS,
        item,
        8453,
        crate::auth::now_ts(),
    )
    .await
}

#[tokio::test]
async fn no_access_does_no_discovery_work() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, mut item, carrier) = fixture(true).await;
    set_mock_protected_content_purchase_access_denied();
    let before = buyer.content.requests();
    for id in 1..=10 {
        item.token_id = format!("0x{id:x}");
        assert!(matches!(
            resolve(&buyer, &item).await,
            Err(UnlistedItemError::NoAccess)
        ));
    }
    assert_eq!(buyer.content.requests(), before);
    assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
    assert_head_reads(10);
}

fn assert_head_reads(expected_items: usize) {
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_item_access"),
        expected_items
    );
    assert!(mock_chain_raw_requests()
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r["op"] == "resolve_protected_content_item_access")
        .all(|r| r["block"] == "latest"));
}

#[tokio::test]
async fn legacy_item_is_pool_unresolved() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, carrier) = fixture(false).await;
    let result = resolve(&buyer, &item).await;
    assert!(
        matches!(result, Err(UnlistedItemError::PoolUnresolved)),
        "{result:?}"
    );
    assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cached_miss_checks_each_wallet_without_repeating_discovery() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, carrier) = fixture(false).await;
    assert_eq!(
        viewer(&buyer, &item, true).await,
        Err(PublicWebViewerError::PoolUnresolved)
    );
    let before = buyer.content.requests();
    set_mock_protected_content_purchase_access_denied();
    assert_eq!(
        viewer_as(
            &buyer,
            &item,
            true,
            "0x2222222222222222222222222222222222222222"
        )
        .await,
        Err(PublicWebViewerError::Forbidden)
    );
    set_mock_protected_content_purchase_access_granted_at_head_only();
    assert_eq!(
        viewer(&buyer, &item, true).await,
        Err(PublicWebViewerError::PoolUnresolved)
    );
    assert_head_reads(3);
    assert_eq!(buyer.content.requests(), before);
    assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rate_limit_refuses_eleventh_discovery() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, _) = fixture(true).await;
    set_mock_protected_content_purchase_access_denied();
    for _ in 0..10 {
        assert!(matches!(
            resolve(&buyer, &item).await,
            Err(UnlistedItemError::NoAccess)
        ));
    }
    assert!(matches!(
        resolve(&buyer, &item).await,
        Err(UnlistedItemError::RateLimited)
    ));
}

#[tokio::test]
async fn concurrent_requests_for_one_item_discover_once() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, carrier) = fixture(true).await;
    let (a, b) = tokio::join!(resolve(&buyer, &item), resolve(&buyer, &item));
    assert_eq!(a.unwrap(), b.unwrap());
    assert_eq!(
        carrier.1.load(Ordering::SeqCst),
        1,
        "one describe suffices for adoption"
    );
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_item_access"),
        2
    );
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase_access"),
        1
    );
}

#[tokio::test]
async fn adopts_and_returns_mint_id() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, carrier) = fixture(true).await;
    let mint = resolve(&buyer, &item).await.unwrap();
    let dir = buyer.runtime.path();
    let listing = crate::protected_content_runtime::load_runtime_custody_listing(
        dir,
        crate::protected_content_runtime::parse_mint_id_hex(&mint).unwrap(),
    )
    .unwrap()
    .unwrap();
    assert!(matches!(
        listing.origin,
        crate::protected_content_runtime::RuntimeCustodyListingOrigin::Granted { .. }
    ));
    assert_no_buyer_purchase_records(&buyer);
    assert!(crate::custody_pool_resolver::known_pool_descriptors(dir).is_empty());
    assert_eq!(
        crate::custody_pool_resolver::resolved_pool_descriptors(dir),
        vec![carrier.0.clone()]
    );
}

#[tokio::test]
async fn saved_grant_finds_holders_in_its_resolved_pool() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, item, carrier) = fixture(true).await;
    resolve(&buyer, &item).await.unwrap();
    let dir = buyer.runtime.path();
    assert!(crate::custody_pool_resolver::known_pool_descriptors(dir).is_empty());
    let pool = crate::protected_content_runtime::runtime_listing_custody_pool_of_cid(
        dir,
        &asset.package.content_cid,
    )
    .expect("saved listing names the content folder");
    let now = crate::auth::now_ts();
    let descriptor = carrier.0.verify(now).unwrap();
    let members: Vec<_> = descriptor
        .members()
        .iter()
        .map(|member| member.route().peer_did())
        .collect();
    assert_eq!(
        crate::custody_pool_descriptor::pool_copy_holders(dir, pool, now),
        members
    );
}

use crate::api::gateway_public_web_viewer::{
    CustodySessionScope, PublicWebViewerBackend, PublicWebViewerError,
};

async fn viewer(
    buyer: &AdoptionBuyer,
    item: &ViewerChainAsset,
    enabled: bool,
) -> Result<String, PublicWebViewerError> {
    viewer_as(buyer, item, enabled, MOCK_MANAGED_EVM_ADDRESS).await
}

async fn viewer_as(
    buyer: &AdoptionBuyer,
    item: &ViewerChainAsset,
    enabled: bool,
    wallet: &str,
) -> Result<String, PublicWebViewerError> {
    GatewayPublicWebViewerBackend::for_gateway(&gateway_state_for_buyer(buyer), enabled)
        .resolve_custody_mint(
            CustodySessionScope {
                wallet,
                mint_id: None,
            },
            item,
            8453,
            crate::auth::now_ts(),
        )
        .await
}

#[tokio::test]
async fn unlisted_item_stays_not_listed_when_setting_off() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, carrier) = fixture(true).await;
    assert_eq!(
        viewer(&buyer, &item, false).await,
        Err(PublicWebViewerError::NotListedHere)
    );
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_item_access"),
        0
    );
    assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn unlisted_item_is_adopted_when_setting_on() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, _) = fixture(true).await;
    set_mock_protected_content_purchase_access_granted_at_head_only();
    let mint = viewer(&buyer, &item, true).await.unwrap();
    assert_eq!(viewer(&buyer, &item, true).await.unwrap(), mint);
    assert_head_reads(2);
    set_mock_protected_content_purchase_access_denied();
    let before = buyer.content.requests();
    assert_eq!(
        viewer(&buyer, &item, true).await,
        Err(PublicWebViewerError::Forbidden)
    );
    assert_head_reads(3);
    assert_eq!(buyer.content.requests(), before);
    assert_no_buyer_purchase_records(&buyer);
}
#[tokio::test]
async fn no_access_refused_before_discovery() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, carrier) = fixture(true).await;
    set_mock_protected_content_purchase_access_denied();
    let before = buyer.content.requests();
    assert_eq!(
        viewer(&buyer, &item, true).await,
        Err(PublicWebViewerError::Forbidden)
    );
    assert_eq!(buyer.content.requests(), before);
    assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn pool_unresolved_answers_503_with_retry_hint() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (_asset, buyer, item, _) = fixture(false).await;
    let error = viewer(&buyer, &item, true).await.unwrap_err();
    assert_eq!(error, PublicWebViewerError::PoolUnresolved);
    let response = error.response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "60");
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "pool_unresolved");
    assert!(body["hint"].is_string());
}

async fn marketplace_open(asset: &TwoRuntimeMarketAsset, buyer: &AdoptionBuyer) -> Value {
    post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({"item":adoption_buy_offer_body(&asset.package)["item"]}),
    )
    .await
    .1
}

#[tokio::test]
async fn marketplace_open_discovers_unknown_pool() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, _, carrier) = fixture(true).await;
    set_mock_protected_content_purchase_access_granted_at_head_only();
    let result = marketplace_open(&asset, &buyer).await;
    assert_head_reads(1);
    assert_eq!(result["status"], "ok", "{result}");
    assert_eq!(result["data"]["acquisition"], "granted");
    assert!(carrier.1.load(Ordering::SeqCst) > 0);
    assert!(crate::custody_pool_resolver::known_pool_descriptors(buyer.runtime.path()).is_empty());
}

#[tokio::test]
async fn reopening_a_held_copy_is_never_rate_limited() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, _, _) = fixture(true).await;
    set_mock_protected_content_purchase_access_granted_at_head_only();
    // More opens in one minute than the viewer's ten discoveries a wallet.
    for open in 0..12 {
        let result = marketplace_open(&asset, &buyer).await;
        assert_eq!(result["status"], "ok", "open {open}: {result}");
    }
}

#[tokio::test]
async fn marketplace_open_still_custody_elsewhere_when_undiscoverable() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, _, _) = fixture(true).await;
    struct Offline;
    #[async_trait::async_trait]
    impl ProviderCarrierInvoker for Offline {
        async fn invoke_carrier_provider(
            &self,
            _: &ProviderCarrierRoute,
            _: &ProviderInvocation,
            _: Value,
        ) -> Result<Value, ProviderError> {
            Err(ProviderError::Provider("offline".into()))
        }
    }
    buyer.registry.set_carrier_invoker(Arc::new(Offline)).await;
    let result = marketplace_open(&asset, &buyer).await;
    assert_eq!(result["code"], "custody_elsewhere", "{result}");
    set_mock_protected_content_purchase_access_denied();
    let before = buyer.content.requests();
    let denied = marketplace_open(&asset, &buyer).await;
    assert_eq!(denied["code"], "no_access", "{denied}");
    assert_eq!(buyer.content.requests(), before);
    assert_nothing_granted_was_written(&buyer, &asset.package);
}

#[tokio::test]
async fn marketplace_open_denied_before_metadata() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, _, carrier) = fixture(true).await;
    set_mock_protected_content_purchase_access_denied();
    let before = buyer.content.requests();
    let result = marketplace_open(&asset, &buyer).await;
    assert_eq!(result["code"], "no_access", "{result}");
    assert_head_reads(1);
    assert_eq!(buyer.content.requests(), before);
    assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
}

enum PrivateRead {
    Hit,
    NoHolder,
    Stall,
}

struct MarketMetadataStore {
    private: PrivateRead,
    content: Arc<TwoRuntimeContentProvider>,
    folder: String,
    bytes: Option<Vec<u8>>,
    reads: AtomicUsize,
}

#[async_trait::async_trait]
impl Provider for MarketMetadataStore {
    async fn handle(&self, _: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        unreachable!()
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec![]
    }

    fn name(&self) -> &'static str {
        "market-metadata-store"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        if request["op"] != "runtime_public_cat"
            && (request["op"] != "fetch" || request["cid"] != self.folder)
        {
            return self.content.send_raw(request).await;
        }
        assert_eq!(request["cid"], self.folder);
        assert_eq!(request["path"], "metadata.json");
        if request["op"] == "fetch" {
            if matches!(self.private, PrivateRead::Stall) {
                std::future::pending::<()>().await;
            }
            return Ok(json!({"status":"error","code":"fetch_failed",
                "message":"availability fetch failed (carrier_fetch_unavailable)"}));
        }
        assert_eq!(request["op"], "runtime_public_cat");
        assert_eq!(request["max_bytes"], 256 * 1024);
        if matches!(self.private, PrivateRead::Stall) {
            assert!((1..=8_000).contains(&request["timeout_ms"].as_u64().unwrap()));
        }
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(match &self.bytes {
            Some(bytes) => {
                json!({"status":"ok","data":{"data":base64::engine::general_purpose::STANDARD.encode(bytes)}})
            }
            None => json!({"status":"error","code":"not_found"}),
        })
    }
}

async fn metadata_store(
    buyer: &AdoptionBuyer,
    asset: &TwoRuntimeMarketAsset,
    private: PrivateRead,
    bytes: Option<Vec<u8>>,
) -> Arc<MarketMetadataStore> {
    metadata_store_with_consent(buyer, asset, private, bytes, true).await
}

async fn enable_public_metadata_consent(data_dir: &std::path::Path) {
    let guard = crate::public_metadata_consent::acquire_public_state_lock(
        data_dir,
        crate::public_metadata_consent::STATE_LOCK_BUDGET,
    )
    .await
    .unwrap();
    crate::public_metadata_consent::write_consent(
        data_dir,
        crate::public_metadata_consent::ConsentState::Enabled,
        "principal:test",
        &guard,
    )
    .unwrap();
}

async fn metadata_store_with_consent(
    buyer: &AdoptionBuyer,
    asset: &TwoRuntimeMarketAsset,
    private: PrivateRead,
    bytes: Option<Vec<u8>>,
    consent_enabled: bool,
) -> Arc<MarketMetadataStore> {
    if consent_enabled {
        enable_public_metadata_consent(buyer.runtime.path()).await;
    }
    let store = Arc::new(MarketMetadataStore {
        private,
        content: buyer.content.clone(),
        folder: asset.package.metadata_cid.clone(),
        bytes,
        reads: AtomicUsize::new(0),
    });
    if !matches!(store.private, PrivateRead::Hit) {
        buyer
            .registry
            .unregister_sub_provider("content")
            .await
            .unwrap();
        buyer
            .registry
            .register_sub_provider("content", store.clone())
            .await
            .unwrap();
    }
    buyer
        .registry
        .register_runtime_provider_target(
            crate::public_ipfs_store::PUBLIC_IPFS_TARGET,
            store.clone(),
        )
        .await
        .unwrap();
    store
}

#[tokio::test]
async fn public_ipfs_fallback_reaches_pool_after_no_holder() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, item, carrier) = fixture(true).await;
    let bytes =
        asset.shared_content.lock().unwrap()[&asset.package.metadata_cid]["metadata.json"].clone();
    let store = metadata_store(&buyer, &asset, PrivateRead::NoHolder, Some(bytes)).await;
    viewer(&buyer, &item, true).await.unwrap();
    assert_eq!(store.reads.load(Ordering::SeqCst), 1);
    assert_eq!(carrier.1.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn public_ipfs_fallback_refused_without_explicit_consent() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, item, carrier) = fixture(true).await;
    let bytes =
        asset.shared_content.lock().unwrap()[&asset.package.metadata_cid]["metadata.json"].clone();
    let store =
        metadata_store_with_consent(&buyer, &asset, PrivateRead::NoHolder, Some(bytes), false)
            .await;
    assert_eq!(
        viewer(&buyer, &item, true).await,
        Err(PublicWebViewerError::PoolUnresolved)
    );
    assert_eq!(store.reads.load(Ordering::SeqCst), 0);
    assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn public_ipfs_fallback_skips_private_hits() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, item, _) = fixture(true).await;
    let store = metadata_store(&buyer, &asset, PrivateRead::Hit, None).await;
    viewer(&buyer, &item, true).await.unwrap();
    assert_eq!(store.reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn public_ipfs_fallback_missing_or_oversized_keeps_pool_unresolved() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    for (oversized, down) in [(false, false), (true, false), (false, true)] {
        let (asset, buyer, item, carrier) = fixture(true).await;
        let bytes = oversized.then(|| {
            let mut bytes = asset.shared_content.lock().unwrap()[&asset.package.metadata_cid]
                ["metadata.json"]
                .clone();
            bytes.resize(256 * 1024 + 1, b' ');
            bytes
        });
        let store = metadata_store(&buyer, &asset, PrivateRead::NoHolder, bytes).await;
        if down {
            buyer
                .registry
                .unregister_runtime_provider_target(crate::public_ipfs_store::PUBLIC_IPFS_TARGET)
                .await
                .unwrap();
        }
        assert_eq!(
            viewer(&buyer, &item, true).await,
            Err(PublicWebViewerError::PoolUnresolved)
        );
        assert_eq!(store.reads.load(Ordering::SeqCst), usize::from(!down));
        assert_eq!(carrier.1.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn stalled_carrier_leaves_time_for_public_metadata_and_pool_lookup() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, item, carrier) = fixture(true).await;
    let bytes =
        asset.shared_content.lock().unwrap()[&asset.package.metadata_cid]["metadata.json"].clone();
    let store = metadata_store(&buyer, &asset, PrivateRead::Stall, Some(bytes)).await;
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    viewer(&buyer, &item, true).await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(store.reads.load(Ordering::SeqCst), 1);
    assert_eq!(carrier.1.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stalled_carrier_and_public_miss_preserve_the_timeout() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, _, _) = fixture(true).await;
    let store = metadata_store(&buyer, &asset, PrivateRead::Stall, None).await;
    tokio::time::pause();
    let result = verify_market_item_binding(
        &gateway_state_for_buyer(&buyer),
        &MarketListingStart::TokenUri(format!("ipfs://{}", asset.package.metadata_cid)),
    )
    .await;
    assert!(
        matches!(result, Err(MarketListingRefusal::Unavailable(reason)) if reason == "market listing folder read timed out")
    );
    assert_eq!(store.reads.load(Ordering::SeqCst), 1);
}

/// Only metadata is local. The manifest must come from a ticketless pool peer.
struct PoolContent {
    cid: String,
    availability: crate::carrier::CarrierAvailabilityProvider,
    files: Arc<TwoRuntimeContentProvider>,
    describe: Arc<Describe>,
    peers: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Provider for PoolContent {
    async fn handle(&self, _: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        unreachable!()
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["content"]
    }

    fn name(&self) -> &'static str {
        "pool-content"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        if request["op"] == "fetch" && request["cid"] == self.cid {
            return self.availability.send_raw(request).await;
        }
        self.files.send_raw(request).await
    }
}

#[async_trait::async_trait]
impl ProviderCarrierInvoker for PoolContent {
    async fn invoke_carrier_provider(
        &self,
        route: &ProviderCarrierRoute,
        invocation: &ProviderInvocation,
        envelope: Value,
    ) -> Result<Value, ProviderError> {
        if invocation.op != "fetch" {
            return self
                .describe
                .invoke_carrier_provider(route, invocation, envelope)
                .await;
        }
        let ProviderCarrierRoute::PeerDid { peer_did, .. } = route else {
            panic!("expected a pool member")
        };
        assert_eq!(invocation.request["cid"], self.cid);
        assert_eq!(
            invocation.request["path"],
            crate::content::CONTENT_OBJECT_MANIFEST_PATH
        );
        self.peers.lock().unwrap().push(peer_did.clone());
        self.files.send_raw(&invocation.request).await
    }
}

#[tokio::test]
async fn unlisted_manifest_comes_from_the_item_pool_without_announcements() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let (asset, buyer, item, describe) = fixture(true).await;
    let cid = asset.package.content_cid.clone();
    let home = buyer.runtime.path();
    let descriptor = describe.0.verify(crate::auth::now_ts()).unwrap();
    let content = Arc::new(PoolContent {
        availability: crate::carrier::tests::unannounced_availability(home, &buyer.registry, &cid)
            .await,
        cid,
        files: buyer.content.clone(),
        describe,
        peers: Default::default(),
    });
    buyer
        .registry
        .unregister_sub_provider("content")
        .await
        .unwrap();
    buyer
        .registry
        .register_sub_provider("content", content.clone())
        .await
        .unwrap();
    buyer.registry.set_carrier_invoker(content.clone()).await;
    resolve(&buyer, &item).await.unwrap();
    assert_eq!(content.peers.lock().unwrap().len(), 1);
    // The viewer reads the saved item outside the adoption task-local scope.
    crate::content::fetch_content_object_manifest(&buyer.registry, &content.cid)
        .await
        .unwrap();
    let peers = content.peers.lock().unwrap();
    assert_eq!(peers.len(), 2);
    assert!(peers.iter().all(|peer| descriptor
        .members()
        .iter()
        .any(|m| m.route().peer_did() == peer)));
}
