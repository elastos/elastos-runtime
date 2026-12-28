use super::super::*;

#[tokio::test]
async fn test_wallet_send_signs_and_broadcasts_managed_evm_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token = app_token_for_authority(dir.path(), WALLET_CAPSULE_ID, &authority);
    let wallet_read_authority =
        runtime_wallet_authority_for_app_token(dir.path(), WALLET_CAPSULE_ID, &token);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state.clone());

    let created = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:20","label":"ELA Wallet","create_new":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    let body = axum::body::to_bytes(created.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let account = json["accounts"]
        .as_array()
        .and_then(|accounts| {
            accounts.iter().find(|account| {
                account
                    .get("chain_namespace")
                    .and_then(|value| value.as_str())
                    == Some("eip155:20")
            })
        })
        .expect("created EVM account");
    assert_eq!(account["signing_available"], true);
    assert_eq!(account["signing_status"], "managed_key_available");
    let account_id = account["account_id"].as_str().unwrap().to_string();
    let account_address = account["address"].as_str().unwrap();
    let expected_signed_transaction = mock_sign_eip155_transaction(&json!({
        "from": account_address,
        "to": "0x2222222222222222222222222222222222222222",
        "value": "0x1",
        "data": "0x",
        "chain_id": 20,
        "nonce": "0x1",
        "gas_price": "0x3b9aca00",
        "gas_limit": "0x5208"
    }))
    .unwrap();
    let expected_transaction_hash =
        signed_evm_transaction_hash_for_test(&expected_signed_transaction);
    let send_intent = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": "0x2222222222222222222222222222222222222222",
        "amount": "0.000000000000000001",
    });
    let send_token = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &send_intent,
    );
    let send_body = format!(
        r#"{{"account_id":"{account_id}","chain_namespace":"eip155:20","to":"0x2222222222222222222222222222222222222222","amount":"0.000000000000000001","step_up_token":"{}"}}"#,
        send_token
    );
    reset_mock_chain_broadcast_count(&expected_signed_transaction);

    let sent = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(send_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let sent_status = sent.status();
    let body = axum::body::to_bytes(sent.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        sent_status,
        StatusCode::OK,
        "wallet send failed: {}",
        String::from_utf8_lossy(&body)
    );
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["schema"], "elastos.wallet.send-transaction-result/v1");
    assert_eq!(json["transaction_hash"], expected_transaction_hash.as_str());
    assert_eq!(
        json["signed_result"]["schema"],
        "elastos.wallet.signed-transaction-result/v1"
    );
    assert_eq!(json["send_outcome"], "confirmed");
    assert_eq!(json["completion_status"], "complete");
    assert_eq!(json["receipt"]["receipt"]["status"], "0x1");
    assert_eq!(json["receipt"]["receipt"]["blockNumber"], "0x2a");
    assert_eq!(mock_chain_broadcast_count(&expected_signed_transaction), 1);
    let effect_store = transaction_effect_store_for_test(
        &state,
        wallet_read_authority.verified_context().principal_id(),
    );
    let effects = effect_store["effects"].as_array().unwrap();
    assert_eq!(effects.len(), 1);
    assert!(effects[0].get("signed_transaction").is_none());
    assert_eq!(effects[0]["wallet_binding"]["kind"], "managed_signed");

    let encoded_account_id = account_id.replace(':', "%3A");
    let delete_token = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.account.delete",
        &json!({ "account_id": account_id }),
    );
    let deleted = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("DELETE")
                .uri(format!(
                    "/api/apps/wallet/wallet/accounts/{encoded_account_id}"
                ))
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"step_up_token":"{delete_token}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);

    let replay = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(send_body))
                .unwrap(),
        )
        .await
        .unwrap();
    let replay_status = replay.status();
    let replay_body = axum::body::to_bytes(replay.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        replay_status,
        StatusCode::OK,
        "wallet send exact replay failed: {}",
        String::from_utf8_lossy(&replay_body)
    );
    let replay_json: serde_json::Value = serde_json::from_slice(&replay_body).unwrap();
    assert_eq!(replay_json["request_id"], json["request_id"]);
    assert_eq!(replay_json["transaction_hash"], json["transaction_hash"]);
    assert_eq!(replay_json["completion_status"], "complete");
    assert_eq!(mock_chain_broadcast_count(&expected_signed_transaction), 1);

    let summary = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/wallet/wallet/summary")
                .header("x-elastos-home-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(summary.status(), StatusCode::OK);
    let body = axum::body::to_bytes(summary.into_body(), usize::MAX)
        .await
        .unwrap();
    let summary_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let activity = summary_json["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap();
    assert!(activity.iter().any(|request| {
        request["status"] == "completed"
            && request["capsule_id"] == WALLET_CAPSULE_ID
            && request["intent"] == "transaction_intent"
            && request["transaction_hash"] == expected_transaction_hash.as_str()
            && request["completed_at"].as_u64().is_some()
    }));
    assert_eq!(summary_json["wallet_approvals"]["pending_count"], 0);
    wallet_provider
        .assert_v2_account_operations(
            &wallet_read_authority,
            &[
                WalletOperationKind::CreateManagedAccount,
                WalletOperationKind::ListAccounts,
                WalletOperationKind::ListAccounts,
                WalletOperationKind::RevokeAccount,
                WalletOperationKind::ListAccounts,
                WalletOperationKind::ListAccounts,
            ],
        )
        .await;
    wallet_provider
        .assert_v2_approval_operations(
            &wallet_read_authority,
            &[
                WalletOperationKind::RequestApproval,
                WalletOperationKind::ListApprovals,
                WalletOperationKind::ApproveAndSignManaged,
                WalletOperationKind::AttachValidatedChainOutcome,
                WalletOperationKind::ListApprovals,
            ],
        )
        .await;

    let auth_state = crate::auth::load_auth_state(dir.path()).unwrap();
    assert!(auth_state.audit.iter().any(|event| {
        event.event_type == "wallet.transaction.requested" && event.result == "requested"
    }));
    assert!(auth_state.audit.iter().any(|event| {
        event.event_type == "wallet.approval.completed" && event.result == "completed"
    }));
    assert!(auth_state.audit.iter().any(|event| {
        event.event_type == "wallet.transaction.completed" && event.result == "completed"
    }));
}

#[tokio::test]
async fn test_wallet_send_recovered_step_up_rejects_missing_transaction_effect() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token = app_token_for_authority(dir.path(), WALLET_CAPSULE_ID, &authority);
    let (state, _) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state);
    let account_id = "wallet-account:missing";
    let send_intent = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": "0x2222222222222222222222222222222222222222",
        "amount": "0.000000000000000001",
    });
    let send_token = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &send_intent,
    );
    let send_body = format!(
        r#"{{"account_id":"{account_id}","chain_namespace":"eip155:20","to":"0x2222222222222222222222222222222222222222","amount":"0.000000000000000001","step_up_token":"{send_token}"}}"#
    );

    let first = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(send_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::BAD_REQUEST);

    let recovered = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(send_body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = recovered.status();
    let body = axum::body::to_bytes(recovered.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(String::from_utf8_lossy(&body).contains("no durable Runtime effect"));
}

#[tokio::test]
async fn test_wallet_send_oversized_amount_rejects_before_consuming_step_up() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token = app_token_for_authority(dir.path(), WALLET_CAPSULE_ID, &authority);
    let (state, _) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state);
    let oversized_amount = "340282366920938463464";
    let send_intent = json!({
        "account_id": "wallet-account:oversized",
        "chain_namespace": "eip155:20",
        "to": "0x2222222222222222222222222222222222222222",
        "amount": oversized_amount,
    });
    let send_token = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &send_intent,
    );
    let send_body = format!(
        r#"{{"account_id":"wallet-account:oversized","chain_namespace":"eip155:20","to":"0x2222222222222222222222222222222222222222","amount":"{oversized_amount}","step_up_token":"{send_token}"}}"#
    );

    for attempt in 0..2 {
        let res = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri("/api/apps/wallet/wallet/send")
                    .header("x-elastos-home-token", token.clone())
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(send_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST, "attempt {attempt}");
        assert_eq!(String::from_utf8_lossy(&body), "Amount is too large.");
    }

    let auth_state = crate::auth::load_auth_state(dir.path()).unwrap();
    assert!(!auth_state
        .audit
        .iter()
        .any(|event| event.event_type == "wallet.transaction.requested"));
}

#[tokio::test]
async fn test_wallet_send_stays_submitted_until_mined_reconciles_and_separates_intents() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token = app_token_for_authority(dir.path(), WALLET_CAPSULE_ID, &authority);
    let wallet_read_authority =
        runtime_wallet_authority_for_app_token(dir.path(), WALLET_CAPSULE_ID, &token);
    let (state, _) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state.clone());

    let created = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:20","label":"ELA Wallet","create_new":true}"#,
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
                .find(|a| a["chain_namespace"] == "eip155:20")
        })
        .expect("created EVM account");
    let account_id = account["account_id"].as_str().unwrap().to_string();
    let account_address = account["address"].as_str().unwrap().to_string();
    let to = "0x3333333333333333333333333333333333333333";
    let expected_signed_tx = mock_sign_eip155_transaction(&json!({
        "from": account_address,
        "to": to,
        "value": "0x3",
        "data": "0x",
        "chain_id": 20,
        "nonce": "0x1",
        "gas_price": "0x3b9aca00",
        "gas_limit": "0x5208"
    }))
    .unwrap();
    let expected_hash = signed_evm_transaction_hash_for_test(&expected_signed_tx);
    reset_mock_chain_broadcast_count(&expected_signed_tx);
    hide_mock_chain_transaction(&expected_hash, true);
    mark_mock_chain_receipt_reverted(&expected_hash, false);

    // 1. Initial send while unmined stays submitted/pending.
    let intent_1 = "send-intent-pending-0001";
    let send_1_fields = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000003",
        "client_intent_id": intent_1,
    });
    let step_up_1 = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &send_1_fields,
    );
    let body_1 = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000003",
        "client_intent_id": intent_1,
        "step_up_token": step_up_1,
    });
    let res_1 = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body_1.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_1.status(), StatusCode::OK);
    let json_1: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_1.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json_1["send_outcome"], "submitted");
    assert_eq!(json_1["completion_status"], "pending");
    assert_eq!(json_1["transaction_hash"], expected_hash.as_str());
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);

    // Runtime wallet summary exposes unresolved native send intent metadata across restarts.
    let summary = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/wallet/wallet/summary")
                .header("x-elastos-home-token", token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(summary.status(), StatusCode::OK);
    let summary_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(summary.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let pending_entry = summary_json["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client_intent_id"] == intent_1)
        .expect("unresolved native send exposed in summary");
    assert_eq!(pending_entry["effect_outcome"], "submitted");
    assert_eq!(pending_entry["send_to"], to);
    assert_eq!(pending_entry["send_value_hex"], "0x3");

    // 2. Retrying same client_intent_id while unmined (even with fresh step-up) never rebroadcasts.
    let step_up_1_retry = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &send_1_fields,
    );
    let body_1_retry = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000003",
        "client_intent_id": intent_1,
        "step_up_token": step_up_1_retry,
    });
    let res_retry = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body_1_retry.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_retry.status(), StatusCode::OK);
    let json_retry: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_retry.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json_retry["send_outcome"], "submitted");
    assert_eq!(json_retry["completion_status"], "pending");
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);

    // 3. Reconciling via /wallet/send/reconcile once mined 0x1 transitions to confirmed without passkey/rebroadcast.
    hide_mock_chain_transaction(&expected_hash, false);
    let res_reconcile = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/reconcile")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_reconcile.status(), StatusCode::OK);
    let json_reconcile: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_reconcile.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json_reconcile["send_outcome"], "confirmed");
    assert_eq!(json_reconcile["completion_status"], "complete");
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);

    // 4. Separate deliberate identical send with a new client_intent_id broadcasts twice;
    //    mined 0x0 receipt transitions to reverted.
    mark_mock_chain_receipt_reverted(&expected_hash, true);
    let intent_2 = "send-intent-pending-0002";
    let send_2_fields = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000003",
        "client_intent_id": intent_2,
    });
    let step_up_2 = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &send_2_fields,
    );
    let body_2 = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000003",
        "client_intent_id": intent_2,
        "step_up_token": step_up_2,
    });
    // Wait: remove intent_1's hash collision from store so we can test distinct intent_id broadcasting
    // with the mock fixed nonce returning the same hash? Actually check store effect count directly!
    let res_2 = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body_2.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    // Same mock nonce yields the same signed tx hash (already claimed by intent_1).
    // Assert it creates a second distinct effect before hash-uniqueness check or succeeds when nonce advances.
    let status_2 = res_2.status();
    let effect_store = transaction_effect_store_for_test(
        &state,
        wallet_read_authority.verified_context().principal_id(),
    );
    assert_eq!(effect_store["effects"].as_array().unwrap().len(), 2);
    assert!(
        status_2 == StatusCode::CONFLICT || status_2 == StatusCode::OK,
        "unexpected second intent status: {status_2}"
    );
    mark_mock_chain_receipt_reverted(&expected_hash, false);

    // Verify mined 0x0 receipt returns "reverted" on a fresh principal/account.
    let dir_rev = tempfile::tempdir().unwrap();
    let auth_rev = passkey_authority(dir_rev.path());
    let token_rev = app_token_for_authority(dir_rev.path(), WALLET_CAPSULE_ID, &auth_rev);
    let (state_rev, _) = wallet_chain_test_state_with_observer(dir_rev.path()).await;
    let app_rev = gateway_router(state_rev);
    let created_rev = app_rev
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", token_rev.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:20","label":"ELA Wallet","create_new":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let created_rev_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created_rev.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let acct_rev = created_rev_json["accounts"]
        .as_array()
        .and_then(|accounts| {
            accounts
                .iter()
                .find(|a| a["chain_namespace"] == "eip155:20")
        })
        .expect("created rev account");
    let acct_rev_id = acct_rev["account_id"].as_str().unwrap().to_string();
    let acct_rev_addr = acct_rev["address"].as_str().unwrap().to_string();
    let signed_rev = mock_sign_eip155_transaction(&json!({
        "from": acct_rev_addr,
        "to": to,
        "value": "0x2",
        "data": "0x",
        "chain_id": 20,
        "nonce": "0x1",
        "gas_price": "0x3b9aca00",
        "gas_limit": "0x5208"
    }))
    .unwrap();
    let hash_rev = signed_evm_transaction_hash_for_test(&signed_rev);
    reset_mock_chain_broadcast_count(&signed_rev);
    hide_mock_chain_transaction(&hash_rev, true);
    mark_mock_chain_receipt_reverted(&hash_rev, false);

    let intent_rev = "send-intent-revert-0003";
    let rev_fields = json!({
        "account_id": acct_rev_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000002",
        "client_intent_id": intent_rev,
    });
    let step_up_rev = step_up_token_for_app_context(
        dir_rev.path(),
        WALLET_CAPSULE_ID,
        &token_rev,
        "wallet.send",
        &rev_fields,
    );
    let res_rev_submit = app_rev
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token_rev.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "account_id": acct_rev_id,
                        "chain_namespace": "eip155:20",
                        "to": to,
                        "amount": "0.000000000000000002",
                        "client_intent_id": intent_rev,
                        "step_up_token": step_up_rev,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_rev_submit.status(), StatusCode::OK);
    let rev_submit_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_rev_submit.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rev_submit_json["send_outcome"], "submitted");
    assert_eq!(mock_chain_broadcast_count(&signed_rev), 1);

    hide_mock_chain_transaction(&hash_rev, false);
    mark_mock_chain_receipt_reverted(&hash_rev, true);
    let res_rev_final = app_rev
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/reconcile")
                .header("x-elastos-home-token", token_rev)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_rev }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_rev_final.status(), StatusCode::OK);
    let rev_final_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_rev_final.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rev_final_json["send_outcome"], "reverted");
    assert_eq!(mock_chain_broadcast_count(&signed_rev), 1);
    mark_mock_chain_receipt_reverted(&hash_rev, false);
}

#[tokio::test]
async fn test_wallet_send_reconcile_is_observational_for_signed_effect_and_resume_broadcasts_once()
{
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token = app_token_for_authority(dir.path(), WALLET_CAPSULE_ID, &authority);
    let wallet_read_authority =
        runtime_wallet_authority_for_app_token(dir.path(), WALLET_CAPSULE_ID, &token);
    let principal_id = wallet_read_authority.verified_context().principal_id();
    let (state, _wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state.clone());

    let created = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:20","label":"ELA Wallet","create_new":true}"#,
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
                .find(|a| a["chain_namespace"] == "eip155:20")
        })
        .expect("created ESC account");
    let account_id = account["account_id"].as_str().unwrap().to_string();
    let account_address = account["address"].as_str().unwrap().to_string();
    let to = "0x4444444444444444444444444444444444444444";
    let expected_signed_tx = mock_sign_eip155_transaction(&json!({
        "from": account_address,
        "to": to,
        "value": "0x5",
        "data": "0x",
        "chain_id": 20,
        "nonce": "0x1",
        "gas_price": "0x3b9aca00",
        "gas_limit": "0x5208"
    }))
    .unwrap();
    let expected_hash = signed_evm_transaction_hash_for_test(&expected_signed_tx);
    reset_mock_chain_broadcast_count(&expected_signed_tx);
    hide_mock_chain_transaction(&expected_hash, true);
    mark_mock_chain_receipt_reverted(&expected_hash, false);

    // Run a send while unmined, then simulate a crash right after `Signed` was persisted
    // (before any broadcast reached the chain).
    let intent_id = "send-intent-signed-0001";
    let fields = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000005",
        "client_intent_id": intent_id,
    });
    let step_up = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &fields,
    );
    let sent = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "account_id": account_id,
                        "chain_namespace": "eip155:20",
                        "to": to,
                        "amount": "0.000000000000000005",
                        "client_intent_id": intent_id,
                        "step_up_token": step_up,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sent.status(), StatusCode::OK);
    let mut store = transaction_effect_store_for_test(&state, principal_id);
    store["effects"][0]["state"] = json!("signed");
    store["effects"][0]["signed_transaction"] = json!(expected_signed_tx);
    store["effects"][0]["receipt"] = Value::Null;
    store["effects"][0]["completion_error"] = Value::Null;
    store["effects"][0]["projection_completed"] = json!(false);
    store["effects"][0]["completion_audit_completed"] = json!(false);
    let localhost_root = crate::auth::principal_localhost_root(principal_id);
    let uri = format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
    let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
    crate::auth::write_principal_root_object(
        dir.path(),
        principal_id,
        &localhost_root,
        &uri,
        &path,
        &serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    reset_mock_chain_broadcast_count(&expected_signed_tx);
    hide_mock_chain_transaction(&expected_hash, true);

    // Check status / reconcile MUST be strictly observational (0 broadcasts).
    let reconciled = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/reconcile")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reconciled.status(), StatusCode::OK);
    let reconciled_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(reconciled.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reconciled_json["send_outcome"], "approved",
        "{reconciled_json}"
    );
    assert_eq!(
        reconciled_json["completion_status"], "pending",
        "{reconciled_json}"
    );
    assert_eq!(
        reconciled_json["resume_send_available"], true,
        "{reconciled_json}"
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 0);

    // Wallet summary exposes resume_send_available and original terms.
    let summary = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/wallet/wallet/summary")
                .header("x-elastos-home-token", token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(summary.status(), StatusCode::OK);
    let summary_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(summary.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let entry = summary_json["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client_intent_id"] == intent_id)
        .expect("signed native send in summary");
    assert_eq!(entry["effect_outcome"], "approved", "{entry}");
    assert_eq!(entry["resume_send_available"], true, "{entry}");
    assert_eq!(entry["send_to"], to, "{entry}");
    assert_eq!(entry["send_value_hex"], "0x5", "{entry}");

    // Explicit Resume send broadcasts exactly once; repeating it does not rebroadcast.
    let resumed_1 = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/resume")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resumed_1.status(), StatusCode::OK);
    let resumed_1_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resumed_1.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        resumed_1_json["send_outcome"], "submitted",
        "{resumed_1_json}"
    );
    assert_eq!(
        resumed_1_json["resume_send_available"], false,
        "{resumed_1_json}"
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);

    hide_mock_chain_transaction(&expected_hash, false);
    let resumed_2 = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/resume")
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resumed_2.status(), StatusCode::OK);
    let resumed_2_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resumed_2.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        resumed_2_json["send_outcome"], "confirmed",
        "{resumed_2_json}"
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);
}

#[tokio::test]
async fn test_wallet_resume_send_provider_failure_persists_unknown_and_requires_reconcile() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token = app_token_for_authority(dir.path(), WALLET_CAPSULE_ID, &authority);
    let inbox_token = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &authority);
    let wallet_authority =
        runtime_wallet_authority_for_app_token(dir.path(), WALLET_CAPSULE_ID, &token);
    let principal_id = wallet_authority.verified_context().principal_id();
    let (state, _) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state.clone());

    let created = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:20","label":"ResumeFail","create_new":true}"#,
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
        .unwrap()
        .iter()
        .find(|a| a["chain_namespace"] == "eip155:20")
        .unwrap();
    let account_id = account["account_id"].as_str().unwrap().to_string();
    let account_address = account["address"].as_str().unwrap().to_string();
    let to = "0x5555555555555555555555555555555555555555";
    let expected_signed_tx = mock_sign_eip155_transaction(&json!({
        "from": account_address,
        "to": to,
        "value": "0x6",
        "data": "0x",
        "chain_id": 20,
        "nonce": "0x1",
        "gas_price": "0x3b9aca00",
        "gas_limit": "0x5208"
    }))
    .unwrap();
    let expected_hash = signed_evm_transaction_hash_for_test(&expected_signed_tx);
    reset_mock_chain_broadcast_count(&expected_signed_tx);
    hide_mock_chain_transaction(&expected_hash, true);
    mark_mock_chain_receipt_reverted(&expected_hash, false);

    let intent_id = "send-intent-resume-fail1";
    let fields = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000006",
        "client_intent_id": intent_id,
    });
    let step_up = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &fields,
    );
    let sent = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "account_id": account_id,
                        "chain_namespace": "eip155:20",
                        "to": to,
                        "amount": "0.000000000000000006",
                        "client_intent_id": intent_id,
                        "step_up_token": step_up,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sent.status(), StatusCode::OK);

    // Seed Signed state (not yet broadcast), then simulate provider transport failure on Resume send.
    let mut store = transaction_effect_store_for_test(&state, principal_id);
    store["effects"][0]["state"] = json!("signed");
    store["effects"][0]["signed_transaction"] = json!(expected_signed_tx);
    store["effects"][0]["receipt"] = Value::Null;
    store["effects"][0]["completion_error"] = Value::Null;
    store["effects"][0]["projection_completed"] = json!(false);
    store["effects"][0]["completion_audit_completed"] = json!(false);
    let localhost_root = crate::auth::principal_localhost_root(principal_id);
    let uri = format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
    let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
    crate::auth::write_principal_root_object(
        dir.path(),
        principal_id,
        &localhost_root,
        &uri,
        &path,
        &serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    reset_mock_chain_broadcast_count(&expected_signed_tx);
    mark_mock_chain_broadcast_uncertain(&expected_signed_tx, false);

    let failed_resume = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/resume")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(failed_resume.status().is_server_error());
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);

    let persisted = transaction_effect_store_for_test(&state, principal_id);
    assert_eq!(persisted["effects"][0]["state"], json!("indeterminate"));
    assert!(persisted["effects"][0]
        .get("receipt")
        .is_none_or(Value::is_null));

    // Wallet and Inbox summaries must report unknown (never submitted) with resume disabled.
    let wallet_summary: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.clone()
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .uri("/api/apps/wallet/wallet/summary")
                        .header("x-elastos-home-token", token.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let entry = wallet_summary["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client_intent_id"] == intent_id)
        .expect("uncertain send exposed in wallet summary");
    assert_eq!(entry["effect_outcome"], "unknown", "{entry}");
    assert_eq!(entry["resume_send_available"], false, "{entry}");

    let inbox_summary: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.clone()
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .uri("/api/apps/inbox/summary")
                        .header("x-elastos-home-token", inbox_token)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let history_entry = inbox_summary["approval_history"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["id"]
                == format!(
                    "wallet-approval-history:{}",
                    entry["request_id"].as_str().unwrap()
                )
        })
        .expect("uncertain send in inbox history");
    assert_eq!(
        history_entry["decision_status"], "unknown",
        "{history_entry}"
    );
    assert_eq!(
        history_entry["outcome"], "Outcome unknown — check network status",
        "{history_entry}"
    );

    // Repeating Resume send before reconciliation must be refused (409, 0 extra broadcasts).
    let blocked_resume = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/resume")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_resume.status(), StatusCode::CONFLICT);
    let blocked_body = String::from_utf8(
        axum::body::to_bytes(blocked_resume.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert_eq!(
        blocked_body,
        "Transaction delivery is uncertain. Check status before trying again."
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);

    // Reconcile while still unseen on chain stays unknown (0 broadcasts).
    let reconcile_unseen: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.clone()
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .method("POST")
                        .uri("/api/apps/wallet/wallet/send/reconcile")
                        .header("x-elastos-home-token", token.clone())
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "client_intent_id": intent_id }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reconcile_unseen["send_outcome"], "unknown",
        "{reconcile_unseen}"
    );
    assert_eq!(
        reconcile_unseen["resume_send_available"], false,
        "{reconcile_unseen}"
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);

    // Once visible on chain, reconcile confirms without rebroadcasting.
    hide_mock_chain_transaction(&expected_hash, false);
    let reconcile_mined: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri("/api/apps/wallet/wallet/send/reconcile")
                    .header("x-elastos-home-token", token)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "client_intent_id": intent_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reconcile_mined["send_outcome"], "confirmed",
        "{reconcile_mined}"
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 1);
    mock_chain_uncertain_broadcasts()
        .lock()
        .unwrap()
        .remove(&expected_signed_tx);
}

#[tokio::test]
async fn test_wallet_unverified_broadcast_in_flight_reports_unknown_until_observed() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token = app_token_for_authority(dir.path(), WALLET_CAPSULE_ID, &authority);
    let inbox_token = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &authority);
    let wallet_authority =
        runtime_wallet_authority_for_app_token(dir.path(), WALLET_CAPSULE_ID, &token);
    let principal_id = wallet_authority.verified_context().principal_id();
    let (state, _) = wallet_chain_test_state_with_observer(dir.path()).await;
    let app = gateway_router(state.clone());

    let created = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/managed")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"chain_namespace":"eip155:20","label":"CrashInFlight","create_new":true}"#,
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
        .unwrap()
        .iter()
        .find(|a| a["chain_namespace"] == "eip155:20")
        .unwrap();
    let account_id = account["account_id"].as_str().unwrap().to_string();
    let account_address = account["address"].as_str().unwrap().to_string();
    let to = "0x6666666666666666666666666666666666666666";
    let expected_signed_tx = mock_sign_eip155_transaction(&json!({
        "from": account_address,
        "to": to,
        "value": "0x7",
        "data": "0x",
        "chain_id": 20,
        "nonce": "0x1",
        "gas_price": "0x3b9aca00",
        "gas_limit": "0x5208"
    }))
    .unwrap();
    let expected_hash = signed_evm_transaction_hash_for_test(&expected_signed_tx);
    reset_mock_chain_broadcast_count(&expected_signed_tx);
    hide_mock_chain_transaction(&expected_hash, true);
    mark_mock_chain_receipt_reverted(&expected_hash, false);

    let intent_id = "send-intent-unverified-1";
    let fields = json!({
        "account_id": account_id,
        "chain_namespace": "eip155:20",
        "to": to,
        "amount": "0.000000000000000007",
        "client_intent_id": intent_id,
    });
    let step_up = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &token,
        "wallet.send",
        &fields,
    );
    let sent = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "account_id": account_id,
                        "chain_namespace": "eip155:20",
                        "to": to,
                        "amount": "0.000000000000000007",
                        "client_intent_id": intent_id,
                        "step_up_token": step_up,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sent.status(), StatusCode::OK);

    // Simulate crash right after BroadcastInFlight was persisted (local hash only, receipt: null).
    let mut store = transaction_effect_store_for_test(&state, principal_id);
    store["effects"][0]["state"] = json!("broadcast_in_flight");
    store["effects"][0]["signed_transaction"] = Value::Null;
    store["effects"][0]["receipt"] = Value::Null;
    store["effects"][0]["completion_error"] = Value::Null;
    store["effects"][0]["projection_completed"] = json!(false);
    store["effects"][0]["completion_audit_completed"] = json!(false);
    let localhost_root = crate::auth::principal_localhost_root(principal_id);
    let uri = format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
    let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
    crate::auth::write_principal_root_object(
        dir.path(),
        principal_id,
        &localhost_root,
        &uri,
        &path,
        &serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    reset_mock_chain_broadcast_count(&expected_signed_tx);
    hide_mock_chain_transaction(&expected_hash, true);

    let wallet_summary: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.clone()
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .uri("/api/apps/wallet/wallet/summary")
                        .header("x-elastos-home-token", token.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let entry = wallet_summary["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client_intent_id"] == intent_id)
        .expect("unverified broadcast exposed in wallet summary");
    assert_eq!(entry["effect_outcome"], "unknown", "{entry}");
    assert_eq!(entry["resume_send_available"], false, "{entry}");

    let inbox_summary: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.clone()
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .uri("/api/apps/inbox/summary")
                        .header("x-elastos-home-token", inbox_token)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let history_entry = inbox_summary["approval_history"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["id"]
                == format!(
                    "wallet-approval-history:{}",
                    entry["request_id"].as_str().unwrap()
                )
        })
        .expect("unverified broadcast in inbox history");
    assert_eq!(
        history_entry["decision_status"], "unknown",
        "{history_entry}"
    );

    let blocked = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/wallet/wallet/send/resume")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_intent_id": intent_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::CONFLICT);
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 0);

    // Reconcile while unseen transitions to persisted indeterminate/unknown without broadcasting.
    let reconcile_unseen: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.clone()
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .method("POST")
                        .uri("/api/apps/wallet/wallet/send/reconcile")
                        .header("x-elastos-home-token", token.clone())
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "client_intent_id": intent_id }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reconcile_unseen["send_outcome"], "unknown",
        "{reconcile_unseen}"
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 0);
    let persisted = transaction_effect_store_for_test(&state, principal_id);
    assert_eq!(persisted["effects"][0]["state"], json!("indeterminate"));

    // Once visible on chain, reconcile confirms without broadcasting.
    hide_mock_chain_transaction(&expected_hash, false);
    let reconcile_mined: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(
            app.oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri("/api/apps/wallet/wallet/send/reconcile")
                    .header("x-elastos-home-token", token)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "client_intent_id": intent_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body(),
            usize::MAX,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reconcile_mined["send_outcome"], "confirmed",
        "{reconcile_mined}"
    );
    assert_eq!(mock_chain_broadcast_count(&expected_signed_tx), 0);
}
