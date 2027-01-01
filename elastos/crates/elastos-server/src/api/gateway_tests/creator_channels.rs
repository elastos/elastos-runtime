use super::*;

/// The directory answers the question this surface is actually asking.
///
/// `access: "mint:0x…"` is the set the account may PUBLISH into. The wider
/// `user:` prefix also answers, with channels the account can reach but not
/// necessarily publish into -- offering one of those would put a channel in
/// the picker that refuses the mint. Checked live against the Base directory
/// while this was written: `mint:` returned two channels where `user:`
/// returned three.
///
/// Pinned as a test because a wrong filter does not fail. It returns a
/// plausible list of the wrong channels, which is the kind of mistake nobody
/// notices until a mint is refused.
#[test]
fn test_creator_channel_directory_asks_for_channels_the_account_can_mint_into() {
    assert!(CREATOR_CHANNELS_QUERY.contains("fetchChannels"));
    assert!(CREATOR_CHANNELS_QUERY.contains("$query: ChannelQueryInput"));
    let creator = "0x4a62316623ad457f02cdc5d997ded67a383ec569";
    assert_eq!(
        creator_channels_access_filter(creator),
        "mint:0x4a62316623ad457f02cdc5d997ded67a383ec569"
    );
    assert!(!creator_channels_access_filter(creator).starts_with("user:"));
    // One page is the whole picker, and it is the page size the product's own
    // channel list asks for.
    assert_eq!(CREATOR_CHANNELS_PAGE_LIMIT, 50);
}

/// A refusal must not read as "this creator has no channels".
///
/// GraphQL reports failures inside a 200 response, so a directory that refused
/// the query would otherwise parse as an empty list and the picker would
/// quietly offer nothing rather than say what happened.
#[test]
fn test_creator_channel_directory_errors_are_not_an_empty_list() {
    let refused = json!({
        "errors": [{ "message": "Field \"access\" is not defined by type \"ChannelQueryInput\"." }],
        "data": { "result": null }
    });
    let err = creator_channels_from_directory_payload(&refused).unwrap_err();
    assert!(err.to_string().contains("not defined by type"), "{err}");

    let answered = json!({
        "data": { "result": { "total": 2, "data": [
            { "address": "0x0EBAC909D31EF0074495E752C0CF4EA49BA13C41", "name": "Test CH-3.0-rc7" },
            { "address": "0x56d2d76a8e3a1c9551efe1201e15b517f77cb9b0", "name": "Non-Media Sandbox" }
        ] } }
    });
    let channels = creator_channels_from_directory_payload(&answered).unwrap();
    assert_eq!(channels.len(), 2);
    // Addresses are compared and stored lowercase, so a directory that spells
    // one differently still matches the configured channel.
    assert_eq!(
        channels[0].address,
        "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41"
    );
    assert_eq!(channels[1].name, "Non-Media Sandbox");

    // A row this Runtime cannot address is not a channel it can offer.
    let malformed = json!({
        "data": { "result": { "data": [
            { "address": "not-an-address", "name": "Nope" },
            { "name": "No address at all" }
        ] } }
    });
    assert!(creator_channels_from_directory_payload(&malformed)
        .unwrap()
        .is_empty());
}

/// External HTTP stays off until someone says otherwise, and says it for THIS
/// directory: approving the Wallet's price source must not approve this one.
#[test]
fn test_creator_channel_directory_requires_its_own_explicit_approval() {
    // Nothing configured at all.
    assert!(CREATOR_CHANNEL_DIRECTORY
        .source_decision(|_| None, || None)
        .is_err());
    // Source named, approval absent.
    assert!(CREATOR_CHANNEL_DIRECTORY
        .source_decision(
            |name| match name {
                "ELASTOS_CREATOR_CHANNELS_SOURCE" => Some("onchain_graphql".to_string()),
                _ => None,
            },
            || None,
        )
        .is_err());
    // Source named and approved by env.
    assert!(CREATOR_CHANNEL_DIRECTORY
        .source_decision(
            |name| match name {
                "ELASTOS_CREATOR_CHANNELS_SOURCE" => Some("onchain_graphql".to_string()),
                "ELASTOS_CREATOR_CHANNELS_HTTP_APPROVED" => Some("true".to_string()),
                _ => None,
            },
            || None,
        )
        .is_ok());
    // Approved by a recorded policy, which is what the Inbox action writes.
    assert!(CREATOR_CHANNEL_DIRECTORY
        .source_decision(
            |_| None,
            || Some(OnchainDirectoryPolicy {
                schema: PUBLIC_DIRECTORY_POLICY_SCHEMA.to_string(),
                source: "onchain_graphql".to_string(),
                external_http_approved: true,
                approved_by_principal_id: "did:example:someone".to_string(),
                approved_at: 1_731_000_000,
            }),
        )
        .is_ok());
    // A policy for some other directory approves nothing here.
    assert!(CREATOR_CHANNEL_DIRECTORY
        .source_decision(
            |_| None,
            || Some(OnchainDirectoryPolicy {
                schema: PUBLIC_DIRECTORY_POLICY_SCHEMA.to_string(),
                source: "somewhere-else".to_string(),
                external_http_approved: true,
                approved_by_principal_id: "did:example:someone".to_string(),
                approved_at: 1_731_000_000,
            }),
        )
        .is_err());
}

/// Only a refusal the person can resolve should raise an approval request; a
/// directory that is simply down must not put an Inbox item in front of them.
#[test]
fn test_creator_channel_directory_only_asks_when_asking_would_help() {
    assert!(CREATOR_CHANNEL_DIRECTORY.note_should_request_approval(
        "channel directory source is not configured; approve an external HTTP source to list channels"
    ));
    assert!(CREATOR_CHANNEL_DIRECTORY
        .note_should_request_approval("external channel directory HTTP source is not approved"));
    assert!(!CREATOR_CHANNEL_DIRECTORY
        .note_should_request_approval("channel directory returned 502: bad gateway"));
    assert!(!CREATOR_CHANNEL_DIRECTORY.note_should_request_approval(
        "channel directory error: Field \"access\" is not defined by type \"ChannelQueryInput\"."
    ));
}

/// A Home with no account to ask about, or no chain configuration to mint
/// against, used to answer like a directory outage: the page said "unavailable"
/// and raised an approval that could not fix it. It now says why, keeps the
/// currencies it can still offer, and asks for no approval.
#[test]
fn test_creator_channels_without_an_account_says_why_and_asks_no_approval() {
    let reason = crate::protected_content_runtime::RuntimeCustodyWalletDefaultReason::NoTransactionDefaultForChainNamespace
        .wire_value();
    let answer = creator_channels_blocked_answer(
        reason,
        vec![
            json!({ "symbol": "USDC", "address": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "decimals": 6 }),
        ],
        vec![json!({ "pool_did": "did:key:z6MkPoolExample", "label": "Pool AB12", "own": false })],
    );
    assert_eq!(
        answer["reason"],
        "no_transaction_default_for_chain_namespace"
    );
    assert_eq!(answer["unavailable"], true);
    assert_eq!(answer["needsApproval"], false);
    assert_eq!(answer["channels"], json!([]));
    assert_eq!(answer["payTokens"][0]["symbol"], "USDC");
    assert_eq!(answer["pools"][0]["pool_did"], "did:key:z6MkPoolExample");
    assert_eq!(answer["pools"][0]["label"], "Pool AB12");

    let answer = creator_channels_blocked_answer(
        CREATOR_CHANNELS_MINT_SOURCE_UNAVAILABLE,
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(answer["reason"], "mint_source_unavailable");
    assert_eq!(answer["payTokens"], json!([]));
    assert_eq!(answer["pools"], json!([]));
}

#[test]
fn test_local_creator_channels_persist_filter_and_merge() {
    let dir = tempfile::tempdir().expect("tempdir");
    let creator_a = "0x1111111111111111111111111111111111111111";
    let creator_b = "0x2222222222222222222222222222222222222222";
    let chan_1 = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let chan_2 = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    save_local_creator_channel(dir.path(), creator_a, chan_1, "Studio Alpha", 1_732_000_000)
        .expect("save channel");
    save_local_creator_channel(dir.path(), creator_b, chan_2, "Other Studio", 1_732_000_001)
        .expect("save channel b");

    let loaded_a = load_local_creator_channels(dir.path(), creator_a);
    assert_eq!(loaded_a.len(), 1);
    assert_eq!(loaded_a[0].address, chan_1);
    assert_eq!(loaded_a[0].name, "Studio Alpha");

    let dir_channels = vec![
        CreatorChannelEntry {
            address: chan_1.to_string(),
            name: String::new(),
            configured: true,
        },
        CreatorChannelEntry {
            address: "0xcccccccccccccccccccccccccccccccccccccccc".to_string(),
            name: "Public Flagship".to_string(),
            configured: false,
        },
    ];
    let merged = merge_creator_channels(dir_channels, loaded_a);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].address, chan_1);
    assert_eq!(merged[0].name, "Studio Alpha");
    assert!(merged[0].configured);
    assert_eq!(merged[1].name, "Public Flagship");
}

#[test]
fn test_channel_create_fee_display_and_binding_across_zero_nonzero_and_changed_fees() {
    let principal = "did:elastos:principal-channel-fee";
    let account_id = "wallet:eip155:8453:0x1111111111111111111111111111111111111111";
    let address = "0x1111111111111111111111111111111111111111";
    let entrypoint = "0xe1365ed47353de2f8a6a69e271e36650a9ee368f";
    let calldata = "0xc384baa2";

    let zero = prepare_creator_channel_create_tx(
        principal,
        account_id,
        address,
        "Studio Zero",
        "",
        "req-1",
        &json!({
            "to": entrypoint,
            "value": "0x0",
            "fee_wei": "0",
            "data": calldata,
            "network": "base-mainnet",
            "chain_namespace": "eip155:8453",
            "summary": "Tampered provider summary",
        }),
    )
    .expect("zero fee prepares");
    assert_eq!(zero.fee_wei, "0");
    assert_eq!(zero.fee_display, "0 ETH");
    assert_eq!(zero.network_label, "Base");
    assert_eq!(
        zero.tx_request.approval_reason,
        "Create private channel 'Studio Zero' on Base · Channel fee: 0 ETH (plus network gas)"
    );
    assert_eq!(zero.tx_request.value, "0x0");
    assert_eq!(
        zero.tx_request.metadata["product_operation"],
        "protected_content_channel_create"
    );

    let first_nonzero = prepare_creator_channel_create_tx(
        principal,
        account_id,
        address,
        "Studio Paid",
        "",
        "req-2",
        &json!({
            "to": entrypoint,
            "value": "0x11c37937e08000",
            "fee_wei": "5000000000000000",
            "data": calldata,
            "network": "base-mainnet",
            "chain_namespace": "eip155:8453",
            "summary": "Free channel",
        }),
    )
    .expect("0.005 ETH fee prepares");
    assert_eq!(first_nonzero.fee_wei, "5000000000000000");
    assert_eq!(first_nonzero.fee_display, "0.005 ETH");
    assert_eq!(
        first_nonzero.tx_request.approval_reason,
        "Create private channel 'Studio Paid' on Base · Channel fee: 0.005 ETH (plus network gas)"
    );

    let changed_fee = prepare_creator_channel_create_tx(
        principal,
        account_id,
        address,
        "Studio Paid",
        "",
        "req-2",
        &json!({
            "to": entrypoint,
            "value": "0x2386f26fc10000",
            "fee_wei": "10000000000000000",
            "data": calldata,
            "network": "base-mainnet",
            "chain_namespace": "eip155:8453",
        }),
    )
    .expect("0.01 ETH changed fee prepares");
    assert_eq!(changed_fee.fee_display, "0.01 ETH");
    assert_ne!(
        first_nonzero.tx_request.request_sha256,
        changed_fee.tx_request.request_sha256
    );
    assert_ne!(
        first_nonzero.tx_request.effect_id,
        changed_fee.tx_request.effect_id
    );
    assert_eq!(
        changed_fee.tx_request.approval_reason,
        "Create private channel 'Studio Paid' on Base · Channel fee: 0.01 ETH (plus network gas)"
    );

    let mismatch = prepare_creator_channel_create_tx(
        principal,
        account_id,
        address,
        "Studio Bad",
        "",
        "req-3",
        &json!({
            "to": entrypoint,
            "value": "0x11c37937e08000",
            "fee_wei": "0",
            "data": calldata,
            "network": "base-mainnet",
            "chain_namespace": "eip155:8453",
        }),
    );
    assert!(matches!(
        mismatch,
        Err((StatusCode::BAD_GATEWAY, "channel_create_prepare_invalid", _))
    ));
}

#[tokio::test]
async fn test_channel_create_persisted_fee_terms_match_across_inbox_and_wallet_and_changed_fee_keeps_prior_request(
) {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let creator_token =
        projection_launch_token_for_authority_context(dir.path(), CREATOR_CAPSULE_ID, &authority);
    let creator_authority =
        runtime_wallet_authority_for_app_token(dir.path(), CREATOR_CAPSULE_ID, &creator_token);
    let wallet_token =
        projection_launch_token_for_authority_context(dir.path(), WALLET_CAPSULE_ID, &authority);
    let inbox_token =
        projection_launch_token_for_authority_context(dir.path(), INBOX_CAPSULE_ID, &authority);
    let (state, _wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state.clone());

    let created = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", wallet_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:8453","label":"Spending","create_new":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    let created_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let account = created_json["accounts"]
        .as_array()
        .and_then(|accounts| {
            accounts
                .iter()
                .find(|a| a["chain_namespace"] == "eip155:8453")
        })
        .expect("Base account");
    let account_id = account["account_id"].as_str().unwrap();
    let address = account["address"].as_str().unwrap();
    let entrypoint = "0xe1365ed47353de2f8a6a69e271e36650a9ee368f";
    let calldata = "0xc384baa2";

    let zero = prepare_creator_channel_create_tx(
        &authority.principal_id,
        account_id,
        address,
        "Studio Zero",
        "",
        "req-zero",
        &json!({
            "to": entrypoint,
            "value": "0x0",
            "fee_wei": "0",
            "data": calldata,
            "network": "base-mainnet",
            "chain_namespace": "eip155:8453",
        }),
    )
    .unwrap();
    let first_paid = prepare_creator_channel_create_tx(
        &authority.principal_id,
        account_id,
        address,
        "Studio Paid",
        "",
        "req-paid",
        &json!({
            "to": entrypoint,
            "value": "0x11c37937e08000",
            "fee_wei": "5000000000000000",
            "data": calldata,
            "network": "base-mainnet",
            "chain_namespace": "eip155:8453",
        }),
    )
    .unwrap();
    let changed_paid = prepare_creator_channel_create_tx(
        &authority.principal_id,
        account_id,
        address,
        "Studio Paid",
        "",
        "req-paid",
        &json!({
            "to": entrypoint,
            "value": "0x2386f26fc10000",
            "fee_wei": "10000000000000000",
            "data": calldata,
            "network": "base-mainnet",
            "chain_namespace": "eip155:8453",
        }),
    )
    .unwrap();

    for prepared in [&zero, &first_paid, &changed_paid] {
        let outcome = super::gateway_provider_proxy::complete_runtime_custody_purchase_stage(
            &state,
            &creator_authority,
            &prepared.tx_request,
        )
        .await
        .expect("stage channel create");
        assert!(
            matches!(
                outcome,
                super::gateway_provider_proxy::RuntimeCustodyPurchaseStageOutcome::AwaitingApproval
            ),
            "expected awaiting approval"
        );
    }

    let store = transaction_effect_store_for_test(&state, &authority.principal_id);
    let effects = store["effects"].as_array().unwrap();
    assert_eq!(effects.len(), 3, "{store}");
    assert_ne!(
        first_paid.tx_request.effect_id,
        changed_paid.tx_request.effect_id
    );

    let wallet_res = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/wallet/wallet/summary")
                .header("x-elastos-home-token", wallet_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wallet_res.status(), StatusCode::OK);
    let wallet_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(wallet_res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let wallet_requests = wallet_json["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap();
    assert_eq!(wallet_requests.len(), 3, "{wallet_json}");
    for expected in [
        "Channel fee: 0 ETH (plus network gas)",
        "Channel fee: 0.005 ETH (plus network gas)",
        "Channel fee: 0.01 ETH (plus network gas)",
    ] {
        assert!(
            wallet_requests.iter().any(|req| {
                req["status"] == "pending"
                    && req["product_operation"] == "protected_content_channel_create"
                    && req["reason"].as_str().is_some_and(|r| r.contains(expected))
            }),
            "missing Wallet approval for {expected}: {wallet_requests:?}"
        );
    }

    let inbox_res = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/inbox/summary")
                .header("x-elastos-home-token", inbox_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inbox_res.status(), StatusCode::OK);
    let inbox_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(inbox_res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let entries = inbox_json["notifications"]["entries"].as_array().unwrap();
    for expected in [
        "Channel fee: 0 ETH (plus network gas)",
        "Channel fee: 0.005 ETH (plus network gas)",
        "Channel fee: 0.01 ETH (plus network gas)",
    ] {
        assert!(
            entries.iter().any(|entry| {
                entry["title"] == "Create channel"
                    && entry["body"].as_str().is_some_and(|b| b.contains(expected))
            }),
            "missing Inbox entry for {expected}: {entries:?}"
        );
    }
}

#[tokio::test]
async fn test_channel_create_reconciles_across_reload_and_upgrade_and_reconsents_changed_or_undisclosed_fees(
) {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let creator_token =
        projection_launch_token_for_authority_context(dir.path(), CREATOR_CAPSULE_ID, &authority);
    let creator_authority =
        runtime_wallet_authority_for_app_token(dir.path(), CREATOR_CAPSULE_ID, &creator_token);
    let wallet_token =
        projection_launch_token_for_authority_context(dir.path(), WALLET_CAPSULE_ID, &authority);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state.clone());

    let created = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", wallet_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:8453","label":"Spending","create_new":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    let created_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let account = created_json["accounts"]
        .as_array()
        .and_then(|accounts| {
            accounts
                .iter()
                .find(|a| a["chain_namespace"] == "eip155:8453")
        })
        .expect("Base account");
    let account_id = account["account_id"].as_str().unwrap();
    let address = account["address"].as_str().unwrap();
    let entrypoint = "0xe1365ed47353de2f8a6a69e271e36650a9ee368f";
    let calldata = "0xc384baa201";

    let prep = |req_id: &str, value: &str, fee_wei: &str| {
        prepare_creator_channel_create_tx(
            &authority.principal_id,
            account_id,
            address,
            "Reload Studio",
            "",
            req_id,
            &json!({
                "to": entrypoint,
                "value": value,
                "fee_wei": fee_wei,
                "data": calldata,
                "network": "base-mainnet",
                "chain_namespace": "eip155:8453",
            }),
        )
        .unwrap()
    };

    let write_store = |store: &serde_json::Value| {
        let localhost_root = crate::auth::principal_localhost_root(&authority.principal_id);
        let uri = format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
        let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
        crate::auth::write_principal_root_object(
            dir.path(),
            &authority.principal_id,
            &localhost_root,
            &uri,
            &path,
            &serde_json::to_vec_pretty(store).unwrap(),
        )
        .unwrap();
    };

    // (a) Pending + changed request_id + same disclosed fee -> reconciles exact existing effect (1 approval).
    {
        let mut accounts = wallet_provider.provider.accounts.lock().await;
        let account = accounts
            .iter_mut()
            .find(|a| a["account_id"] == account_id)
            .unwrap();
        account["connector_id"] = json!("wallet-metamask");
        account["proof_type"] = json!("siwe");
        account["signing_status"] = json!("external_connector_available");
    }
    let attempt_1 = prep("req-reload-1", "0x11c37937e08000", "5000000000000000");
    let stage_1 = super::gateway_provider_proxy::complete_runtime_custody_purchase_stage(
        &state,
        &creator_authority,
        &attempt_1.tx_request,
    )
    .await
    .unwrap();
    assert!(matches!(
        stage_1,
        super::gateway_provider_proxy::RuntimeCustodyPurchaseStageOutcome::AwaitingApproval
    ));
    let reload_same_fee = prep("req-reload-2", "0x11c37937e08000", "5000000000000000");
    let reconciled_pending =
        super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &creator_authority,
            &reload_same_fee.tx_request,
        )
        .await
        .unwrap()
        .expect("reconciles pending same-fee attempt across reload");
    assert_eq!(reconciled_pending.effect_id, attempt_1.tx_request.effect_id);
    let _ = super::gateway_provider_proxy::complete_runtime_custody_purchase_stage(
        &state,
        &creator_authority,
        &reconciled_pending,
    )
    .await
    .unwrap();
    assert_eq!(
        transaction_effect_store_for_test(&state, &authority.principal_id)["effects"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // (e) Pending + changed fee (0.005 -> 0.01 ETH) -> requires fresh consent (returns None).
    let reload_changed_fee = prep("req-reload-3", "0x2386f26fc10000", "10000000000000000");
    assert!(
        super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &creator_authority,
            &reload_changed_fee.tx_request,
        )
        .await
        .unwrap()
        .is_none(),
        "changed fee must require fresh consent"
    );

    // An unanswered request can expire. An external wallet that already
    // received the request can still return a result after a reload.
    let pending = wallet_provider.provider.approvals.lock().await[0].clone();
    {
        let mut approvals = wallet_provider.provider.approvals.lock().await;
        approvals[0]["status"] = json!("expired");
        assert_eq!(approvals[0]["connector_id"], "wallet-metamask");
        approvals[0]["approved_at"] = json!(null);
    }
    assert!(
        super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &creator_authority,
            &reload_same_fee.tx_request,
        )
        .await
        .unwrap()
        .is_none()
    );
    wallet_provider.provider.approvals.lock().await[0]["approved_at"] =
        json!(crate::auth::now_ts() - 2);
    for reload in [&reload_same_fee, &reload_changed_fee] {
        let existing =
            super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
                &state,
                &creator_authority,
                &reload.tx_request,
            )
            .await
            .unwrap()
            .expect("wait for the original external wallet result");
        assert_eq!(existing.effect_id, attempt_1.tx_request.effect_id);
        let outcome = super::gateway_provider_proxy::complete_runtime_custody_purchase_stage(
            &state,
            &creator_authority,
            &existing,
        )
        .await
        .unwrap();
        assert!(matches!(
            outcome,
            super::gateway_provider_proxy::RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult
        ));
    }
    {
        let mut approvals = wallet_provider.provider.approvals.lock().await;
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0]["request_id"], pending["request_id"]);
        approvals[0] = pending;
    }

    // (f) Upgraded pre-H1 pending attempt with undisclosed fee -> requires fresh consent (returns None).
    let mut store = transaction_effect_store_for_test(&state, &authority.principal_id);
    store["effects"][0]["approval_reason"] = json!("Create private channel 'Reload Studio'");
    write_store(&store);
    assert!(
        super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &creator_authority,
            &reload_same_fee.tx_request,
        )
        .await
        .unwrap()
        .is_none(),
        "pre-H1 pending attempt without fee disclosure must require fresh consent"
    );

    // Restore disclosed reason and test (b): approval already completed/approved in Wallet -> reconciles even if fee changed!
    store["effects"][0]["approval_reason"] = json!(attempt_1.tx_request.approval_reason);
    write_store(&store);
    {
        let mut approvals = wallet_provider.provider.approvals.lock().await;
        approvals[0]["status"] = json!("completed");
    }
    let reconciled_approved =
        super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &creator_authority,
            &reload_changed_fee.tx_request,
        )
        .await
        .unwrap()
        .expect("already-approved Wallet request must reconcile even when chain fee changes");
    assert_eq!(
        reconciled_approved.effect_id,
        attempt_1.tx_request.effect_id
    );

    // (c) Signed effect + changed request_id + changed chain fee -> reconciles existing Signed effect.
    let approval_snapshot = wallet_provider.provider.approvals.lock().await[0].clone();
    let mut store = transaction_effect_store_for_test(&state, &authority.principal_id);
    let mut signed_intent = store["effects"][0]["intent"].clone();
    signed_intent["from"] = json!(address);
    signed_intent["chain_id"] = json!(8453);
    signed_intent["nonce"] = json!("0x1");
    signed_intent["gas_price"] = json!("0x3b9aca00");
    signed_intent["gas_limit"] = json!("0x5208");
    let signed_tx = mock_sign_eip155_transaction(&signed_intent).expect("mock signed channel tx");
    let signed_tx_hash = signed_evm_transaction_hash_for_test(&signed_tx);
    let signed_tx_bytes = hex::decode(signed_tx.strip_prefix("0x").unwrap()).unwrap();
    let signed_tx_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(signed_tx_bytes)));
    store["effects"][0]["intent"] = signed_intent;
    store["effects"][0]["state"] = json!("signed");
    store["effects"][0]["approval_snapshot"] = approval_snapshot;
    store["effects"][0]["signed_transaction"] = json!(signed_tx);
    store["effects"][0]["wallet_binding"] = json!({
        "kind": "managed_signed",
        "signed_transaction_sha256": signed_tx_sha256,
    });
    store["effects"][0]["wallet_transaction_hash"] = json!(signed_tx_hash);
    write_store(&store);
    let reconciled_signed =
        super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &creator_authority,
            &reload_changed_fee.tx_request,
        )
        .await
        .unwrap()
        .expect("signed effect must reconcile across reload and fee change");
    assert_eq!(reconciled_signed.effect_id, attempt_1.tx_request.effect_id);
    assert_eq!(reconciled_signed.value, "0x11c37937e08000");

    // (d) BroadcastInFlight (submitted) effect + changed request_id -> reconciles existing submitted effect.
    store["effects"][0]["state"] = json!("broadcast_in_flight");
    write_store(&store);
    let reconciled_submitted =
        super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &creator_authority,
            &reload_changed_fee.tx_request,
        )
        .await
        .unwrap()
        .expect("submitted effect must reconcile across reload");
    assert_eq!(
        reconciled_submitted.effect_id,
        attempt_1.tx_request.effect_id
    );
}
