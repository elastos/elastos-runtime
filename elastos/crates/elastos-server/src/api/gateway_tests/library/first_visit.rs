//! Public web viewer E2E proof through disposable custody and decrypt
//! processes after the creator Home goes offline.

use super::*;
use crate::api::gateway::gateway_public_web_viewer_backend::GatewayPublicWebViewerBackend;
use crate::api::gateway_public_web_viewer::{
    tests::read_public_viewer_visit, CustodyPartRequest, PublicWebViewerConfig, ViewerChainAsset,
};
use crate::protected_content_runtime::tests::{
    connect_viewer_test_pool, runtime_custody_gateway_media_parts_for_test,
};

fn assert_no_buyer_purchase_records(buyer: &AdoptionBuyer) {
    let root = buyer.runtime.path().join("protected-content");
    for directory in ["runtime-purchases", "market-purchases"] {
        assert!(
            !root.join(directory).try_exists().unwrap(),
            "public viewer gateway wrote {directory}"
        );
    }
}

fn gateway_state_for_buyer(buyer: &AdoptionBuyer) -> GatewayState {
    GatewayState {
        provider_registry: Some(buyer.registry.clone()),
        collaboration_chat_product_port: None,
        collaboration_presence_product_port: None,
        carrier_endpoint: None,
        collaboration_discovery_service: None,
        browser_internet: Default::default(),
        walletconnect: Default::default(),
        identity_manager: std::sync::Arc::new(std::sync::OnceLock::new()),
        cache_dir: buyer.runtime.path().to_path_buf(),
        data_dir: buyer.runtime.path().to_path_buf(),
    }
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn minimal_epub_fixture() -> Vec<u8> {
    let files: &[(&str, &[u8])] = &[
        ("mimetype", b"application/epub+zip"),
        (
            "META-INF/container.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>"#,
        ),
        (
            "OEBPS/content.opf",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="3.0">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:uuid:11111111-1111-1111-1111-111111111111</dc:identifier><dc:title>Book Proof</dc:title><dc:language>en</dc:language></metadata>
  <manifest><item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/></manifest>
  <spine><itemref idref="ch1"/></spine>
</package>"#,
        ),
        (
            "OEBPS/ch1.xhtml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Chapter 1</title></head><body><h1>Chapter 1</h1><p>Protected EPUB proof.</p></body></html>"#,
        ),
    ];
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let len = data.len() as u32;
        let offset = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[tokio::test]
async fn public_viewer_reads_every_part_through_disposable_pool_nodes() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let pdf = b"%PDF-1.4\nfirst visit\n%%EOF\n".as_slice();
    let epub = minimal_epub_fixture();
    for (name, source) in [
        ("paid.pdf", pdf),
        ("paid.epub", epub.as_slice()),
        ("paid.mp4", b"media".as_slice()),
    ] {
        reset_mock_chain_raw_requests();
        reset_mock_protected_content_chain_mode();
        reset_mock_protected_content_purchase_fixture();
        set_mock_protected_content_purchase_native();

        let asset = publish_two_runtime_market_file(name, source).await;
        let owner_id = elastos_protected_content_contracts::Digest32::new(
            hex::decode(&asset.package.mint_id)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let record = crate::protected_content_runtime::load_runtime_custody_listing(
            asset._runtime_a.path(),
            owner_id,
        )
        .unwrap()
        .unwrap();
        let crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
            listing_uri,
            ..
        } = record.origin
        else {
            panic!("fixture must publish a local creator listing");
        };

        let buyer = adoption_buyer_on(&asset, BuyerPool::None).await;
        let creator = elastos_identity::load_existing_did(asset._runtime_a.path())
            .unwrap()
            .0;
        let (descriptor, _) = keep_market_pool_with_minter(
            &asset,
            &buyer,
            crate::auth::now_ts(),
            creator.verifying_key(),
        )
        .await;

        // Import the verified listing onto the independent gateway Home
        // (2.1.0 Add listing flow, without buying or saving purchase records).
        let lookup = buyer
            .app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri("/api/apps/marketplace/listing")
                    .header("x-elastos-home-token", &buyer.market_token)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"start":{"token_uri":listing_uri}})).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lookup.status(), StatusCode::OK);
        let (status, imported) = post_library(
            buyer.app.clone(),
            &buyer.market_token,
            "import_runtime_custody",
            json!({"listing_uri": listing_uri}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{imported}");
        assert_eq!(imported["status"], "ok", "{imported}");
        assert_no_buyer_purchase_records(&buyer);

        connect_viewer_test_pool(
            &asset.process_fixture,
            &descriptor,
            &buyer.registry,
            buyer.content.clone(),
        )
        .await;
        let item = ViewerChainAsset {
            ledger: asset.package.ledger.clone(),
            token_id: asset.package.token_id.clone(),
            metadata_uri: None,
        };
        let parts = if name.ends_with(".pdf") || name.ends_with(".epub") {
            vec![(
                CustodyPartRequest::ObjectChunk { chunk_index: 0 },
                source.to_vec(),
            )]
        } else {
            runtime_custody_gateway_media_parts_for_test()
                .into_iter()
                .map(|(track, index, bytes)| {
                    let rendition = Some(track);
                    let part = match index {
                        None => CustodyPartRequest::MediaInit { rendition },
                        Some(index) => CustodyPartRequest::MediaSegment { rendition, index },
                    };
                    (part, bytes)
                })
                .collect()
        };

        // Take the creator Home offline before the public viewer opens the item.
        drop(creator);
        drop(asset.registry_a);
        asset._runtime_a.close().unwrap();

        // Recreate the stateless public viewer across two independent visits.
        for _ in 0..2 {
            let backend = GatewayPublicWebViewerBackend::new(
                buyer.runtime.path().to_path_buf(),
                Some(buyer.registry.clone()),
            );
            let config = PublicWebViewerConfig {
                enabled: true,
                allowed_web_origins: vec!["https://base.ela.city".into()],
                ..Default::default()
            };
            let viewer =
                crate::api::gateway_public_web_viewer::router(config, std::sync::Arc::new(backend))
                    .unwrap();
            let app = crate::api::gateway::gateway_router_with_public_viewer(
                gateway_state_for_buyer(&buyer),
                "http://localhost:61180".to_owned(),
                viewer,
            );
            read_public_viewer_visit(app, &item, &parts).await;
            assert_no_buyer_purchase_records(&buyer);
        }
    }
}

#[path = "unlisted.rs"]
mod unlisted;
