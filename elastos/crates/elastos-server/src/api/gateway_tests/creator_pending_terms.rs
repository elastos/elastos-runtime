use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::library::{
    enable_protected_content, post_library, protected_content_gateway_mock_test_guard,
    put_library_upload, set_mock_wallet_transaction_default,
};
use super::*;

#[tokio::test]
async fn creator_publish_saves_terms_when_quorum_unavailable_and_resumes_when_home_returns() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_content_publish_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider(
            "content",
            TwoRuntimeContentProvider::new(
                0x21,
                Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
            ),
        )
        .await
        .unwrap();
    registry
        .register_sub_provider("ipfs", Arc::new(MockPinRecordingIpfsProvider::default()))
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "object",
            Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();

    let plaintext = b"%PDF-1.4\npending-terms-quorum-test\n";
    let second_home_online = Arc::new(AtomicBool::new(false));
    crate::protected_content_runtime::tests::install_toggleable_object_escrow_for_test(
        dir.path(),
        &registry,
        plaintext,
        Arc::clone(&second_home_online),
    )
    .await;

    let creator = passkey_authority_with_profile_role_credential(
        dir.path(),
        "creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-creator-pending-terms",
    );
    let creator_token = app_token_for_authority(dir.path(), CREATOR_CAPSULE_ID, &creator);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let app = gateway_router(state.clone());

    let root = crate::auth::principal_localhost_root(&creator.principal_id);
    let uri = format!("{root}/Creator/quorum-test.pdf");
    let source_storage =
        if crate::auth::load_principal_root_protection(dir.path(), &creator.principal_id, &root)
            .unwrap()
            .is_some()
        {
            "protected_principal_root"
        } else {
            "plain_localhost_root"
        };
    let (upload_status, _, upload) =
        put_library_upload(app.clone(), &creator_token, &uri, plaintext).await;
    assert_eq!(upload_status, StatusCode::OK, "{upload}");

    let publish_body = json!({
        "uri": uri,
        "protection": {
            "mode": "runtime_custody",
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x3",
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
            "listing": {
                "title": "Saved Terms Listing",
                "description": "Preserved across < 2 Homes escrow outage",
                "category": "document",
                "tags": ["resilient"]
            }
        }
    });
    let (_, failed) = post_library(app.clone(), &creator_token, "publish", publish_body).await;
    assert_eq!(failed["status"], "error", "{failed}");
    assert_eq!(
        failed["attempt_conflict"]["reason"], "custody_saved",
        "{failed}"
    );
    let tx_approvals = wallet_provider
        .provider
        .approvals
        .lock()
        .await
        .iter()
        .filter(|approval| approval["intent"] == "transaction_intent")
        .count();
    assert_eq!(
        tx_approvals, 0,
        "failed escrow must raise 0 wallet approvals"
    );

    let saved = crate::protected_content_runtime::pending_terms::load(
        dir.path(),
        &creator.principal_id,
        &uri,
        source_storage,
    )
    .unwrap()
    .expect("pending terms must be persisted before escrow fails");
    assert_eq!(saved.desired_terms.copies(), "0x3");
    assert_eq!(
        saved.listing.as_ref().map(|l| l.title.as_str()),
        Some("Saved Terms Listing")
    );

    let authority =
        runtime_wallet_authority_for_app_token(dir.path(), CREATOR_CAPSULE_ID, &creator_token);
    let unfinished = crate::api::gateway::runtime_custody_unfinished_mint_via_gateway(
        &state,
        &authority,
        &creator.principal_id,
        &uri,
        source_storage,
    )
    .await
    .unwrap();
    let crate::api::gateway::RuntimeCustodyUnfinishedMintOutcome::Unfinished(entry) = unfinished
    else {
        panic!("expected recoverable unfinished entry, got {unfinished:?}");
    };
    assert_eq!(entry["stage"], "escrow_incomplete", "{entry}");
    assert_eq!(entry["resume"], "recorded_terms", "{entry}");
    assert_eq!(entry["terms"]["copies"], "0x3", "{entry}");

    second_home_online.store(true, Ordering::SeqCst);
    let (_, resumed) = post_library(
        app.clone(),
        &creator_token,
        "publish",
        json!({
            "uri": uri,
            "protection": { "mode": "runtime_custody_resume" }
        }),
    )
    .await;
    assert_eq!(
        resumed["message"],
        "Runtime custody creator mint is pending exact Wallet or Chain settlement",
        "{resumed}"
    );
    let tx_approvals = wallet_provider
        .provider
        .approvals
        .lock()
        .await
        .iter()
        .filter(|approval| approval["intent"] == "transaction_intent")
        .count();
    assert_eq!(
        tx_approvals, 1,
        "resuming saved terms must raise 1 wallet approval once escrow completes"
    );
    let mint = crate::protected_content_runtime::runtime_custody_open_mint_for_source(
        dir.path(),
        &creator.principal_id,
        &uri,
        source_storage,
    )
    .unwrap()
    .expect("open mint must exist after resumed escrow");
    assert_eq!(
        mint.creator_state().unwrap().desired_terms().copies(),
        "0x3"
    );
    assert!(
        crate::protected_content_runtime::pending_terms::load(
            dir.path(),
            &creator.principal_id,
            &uri,
            source_storage,
        )
        .unwrap()
        .is_none(),
        "pending_terms must be cleared once creator state binds"
    );
}
