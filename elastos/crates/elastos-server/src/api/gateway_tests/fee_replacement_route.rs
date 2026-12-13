use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use elastos_runtime::provider::{
    Provider, ProviderError, ProviderRegistry, ResourceRequest, ResourceResponse,
};
use elastos_wallet_contract::VerifiedWalletInvocationContext;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::library::enable_protected_content;
use super::*;

const ROUTE: &str = "/api/apps/protected-content/fee-replacement";
const ORIGINAL_HASH: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const REPLACEMENT_HASH: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const SENDER: &str = "0x0000000000000000000000000000000000000011";
const DESTINATION: &str = "0x0000000000000000000000000000000000000022";

struct MockFeeReplacementChainProvider {
    observe_original_present: bool,
    requests: StdMutex<Vec<Value>>,
}

#[async_trait]
impl Provider for MockFeeReplacementChainProvider {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider("raw ops only".to_string()))
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["chain"]
    }

    fn name(&self) -> &'static str {
        "mock-fee-replacement-chain"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        self.requests.lock().unwrap().push(request.clone());
        match request.get("op").and_then(Value::as_str) {
            Some("observe_protected_content_transaction") => {
                if !self.observe_original_present {
                    return Ok(json!({
                        "status": "error",
                        "code": "protected_content_transaction_evidence_pending",
                        "message": "fewer than two sources observed original"
                    }));
                }
                Ok(json!({
                    "status": "ok",
                    "data": {
                        "schema": "elastos.chain.protected-content-transaction-observation/v1",
                        "network": "esc-mainnet",
                        "chain_id": 20,
                        "hash": ORIGINAL_HASH,
                        "from": SENDER,
                        "to": DESTINATION,
                        "nonce": "0x5",
                        "value": "0x3",
                        "input": "0x1234",
                        "gas": "0x10000",
                        "transaction_type": "legacy",
                        "access_list": [],
                        "fee": { "kind": "gas_price", "gas_price": "0xa" }
                    }
                }))
            }
            Some("verify_protected_content_fee_replacement") => {
                let candidate = request
                    .get("replacement_hash")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !candidate.eq_ignore_ascii_case(REPLACEMENT_HASH) {
                    return Ok(json!({
                        "status": "error",
                        "code": "invalid_protected_content_fee_replacement",
                        "message": "candidate rejected"
                    }));
                }
                Ok(json!({
                    "status": "ok",
                    "data": {
                        "schema": "elastos.chain.protected-content-fee-replacement/v1",
                        "network": "esc-mainnet",
                        "original_hash": ORIGINAL_HASH,
                        "receipt": {
                            "transactionHash": REPLACEMENT_HASH,
                            "status": "0x1",
                            "blockNumber": "0x2a",
                            "blockHash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        },
                        "replacement": {
                            "schema": "elastos.chain.protected-content-transaction-observation/v1",
                            "network": "esc-mainnet",
                            "chain_id": 20,
                            "hash": REPLACEMENT_HASH,
                            "from": SENDER,
                            "to": DESTINATION,
                            "nonce": "0x5",
                            "value": "0x3",
                            "input": "0x1234",
                            "gas": "0x10000",
                            "transaction_type": "legacy",
                            "access_list": [],
                            "fee": { "kind": "gas_price", "gas_price": "0x10" }
                        }
                    }
                }))
            }
            other => Err(ProviderError::Provider(format!(
                "unexpected chain op {other:?}"
            ))),
        }
    }
}

fn seed_external_effect(
    data_dir: &std::path::Path,
    authority_ctx: &VerifiedWalletInvocationContext,
) -> String {
    let effect_id = format!("transaction-effect:sha256:{}", "f".repeat(64));
    let localhost_root = crate::auth::principal_localhost_root(authority_ctx.principal_id());
    let path = rooted_localhost_fs_path(
        data_dir,
        &format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json"),
    )
    .unwrap();
    let now = crate::auth::now_ts();
    let store = json!({
        "schema": "elastos.runtime.transaction-effect-store/v2",
        "principal_id": authority_ctx.principal_id(),
        "effects": [{
            "schema": "elastos.runtime.transaction-effect/v1",
            "effect_id": effect_id,
            "source": NATIVE_TRANSACTION_SOURCE,
            "authority": {
                "principal_id": authority_ctx.principal_id(),
                "session_id": authority_ctx.session_id(),
                "proof_binding_id": authority_ctx.proof_binding_id(),
                "grant_id": authority_ctx.grant_id(),
                "actor": authority_ctx.actor(),
                "launch_id": authority_ctx.launch_id(),
            },
            "request_sha256": "1".repeat(64),
            "request_binding": {
                "metadata": { "product_operation": "protected_content_purchase_buy" }
            },
            "approval_request_id": "wallet-request:external-1",
            "wallet_request_sha256": format!("request:sha256:{}", "2".repeat(64)),
            "approval_expires_at": now.saturating_add(600),
            "approval_reason": "Buy protected content",
            "account_id": format!("wallet:eip155:20:{SENDER}"),
            "address": SENDER,
            "chain_namespace": "eip155:20",
            "network": "esc-mainnet",
            "intent": {
                "to": DESTINATION,
                "value": "0x3",
                "data": "0x1234",
            },
            "state": "indeterminate",
            "wallet_binding": {
                "kind": "external_connector",
                "connector_id": "wallet-metamask",
                "originating_address": SENDER,
            },
            "wallet_transaction_hash": ORIGINAL_HASH,
            "requested_audit_completed": true,
            "projection_completed": false,
            "completion_audit_completed": false,
            "created_at": now,
            "updated_at": now,
        }]
    });
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    crate::auth::store_test_principal_root_protection(data_dir, authority_ctx.principal_id());
    crate::auth::write_principal_root_object(
        data_dir,
        authority_ctx.principal_id(),
        &localhost_root,
        &format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json"),
        &path,
        &serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    effect_id
}

#[tokio::test]
async fn fee_replacement_route_drives_dropped_original_and_rejects_unauthorized() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let chain = Arc::new(MockFeeReplacementChainProvider {
        observe_original_present: false,
        requests: StdMutex::new(Vec::new()),
    });
    let registry = Arc::new(ProviderRegistry::new());
    registry
        .register(Arc::clone(&chain) as Arc<dyn Provider>)
        .await;
    let mut state = super::test_state(dir.path());
    state.provider_registry = Some(registry);
    let owner = passkey_authority_with_name(dir.path(), Some("Owner"));
    let market_token = app_token_for_authority(dir.path(), MARKETPLACE_CAPSULE_ID, &owner);
    let req_authority =
        runtime_wallet_authority_for_app_token(dir.path(), MARKETPLACE_CAPSULE_ID, &market_token);
    let effect_id = seed_external_effect(dir.path(), req_authority.verified_context());
    let app = gateway_router(state);

    // 1. Unauthenticated request is refused before touching chain provider.
    let unauth = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "http://localhost:61180")
                .method("POST")
                .uri(ROUTE)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "effect_id": effect_id, "replacement_hash": REPLACEMENT_HASH })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::FORBIDDEN);
    assert!(chain.requests.lock().unwrap().is_empty());

    // 2. Same-hash replacement is rejected immediately.
    let same_hash = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(ROUTE)
                .header("x-elastos-home-token", market_token.as_str())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "effect_id": effect_id, "replacement_hash": ORIGINAL_HASH })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(same_hash.status(), StatusCode::CONFLICT);

    // 3. Dropped-original fee replacement verifies via expected_intent mode and returns verified.
    let verified = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(ROUTE)
                .header("x-elastos-home-token", market_token.as_str())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "effect_id": effect_id, "replacement_hash": REPLACEMENT_HASH })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verified.status(), StatusCode::OK);
    let body = axum::body::to_bytes(verified.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json_body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json_body["status"], "verified");

    let recorded = chain.requests.lock().unwrap();
    assert_eq!(recorded[0]["op"], "observe_protected_content_transaction");
    assert_eq!(
        recorded[1]["op"],
        "verify_protected_content_fee_replacement"
    );
    assert!(recorded[1]["expected_intent"].is_object());
    assert!(recorded[1]["original"].is_null());

    let localhost_root = crate::auth::principal_localhost_root(&owner.principal_id);
    let rel_path = ".AppData/ElastOS/Runtime/transaction-effects-v2.json";
    let store_uri = format!("{localhost_root}/{rel_path}");
    let store_path = rooted_localhost_fs_path(dir.path(), &store_uri).unwrap();
    let persisted: Value = serde_json::from_slice(
        &crate::auth::read_principal_root_object(
            dir.path(),
            &owner.principal_id,
            &localhost_root,
            &store_uri,
            &store_path,
        )
        .unwrap(),
    )
    .unwrap();
    let saved_effect = persisted["effects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["effect_id"] == effect_id)
        .unwrap();
    assert_eq!(saved_effect["state"], "receipt_confirmed");
    assert!(saved_effect["receipt"].is_null());
    assert_eq!(
        saved_effect["external_fee_recovery"]["replacement"]["replacement"]["hash"],
        REPLACEMENT_HASH
    );
}

#[tokio::test]
async fn fee_replacement_route_allows_same_app_after_relaunch_and_new_session() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let chain = Arc::new(MockFeeReplacementChainProvider {
        observe_original_present: false,
        requests: StdMutex::new(Vec::new()),
    });
    let registry = Arc::new(ProviderRegistry::new());
    registry
        .register(Arc::clone(&chain) as Arc<dyn Provider>)
        .await;
    let mut state = super::test_state(dir.path());
    state.provider_registry = Some(registry);
    let owner = passkey_authority_with_name(dir.path(), Some("Owner"));
    let market_token = app_token_for_authority(dir.path(), MARKETPLACE_CAPSULE_ID, &owner);
    let current_authority =
        runtime_wallet_authority_for_app_token(dir.path(), MARKETPLACE_CAPSULE_ID, &market_token);
    let current = current_authority.verified_context();
    let earlier_context = VerifiedWalletInvocationContext::new(
        current.principal_id(),
        "earlier-session",
        current.proof_binding_id().map(ToString::to_string),
        "earlier-grant",
        MARKETPLACE_CAPSULE_ID,
        "earlier-launch",
    )
    .unwrap();
    let effect_id = seed_external_effect(dir.path(), &earlier_context);

    let response = gateway_router(state)
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(ROUTE)
                .header("x-elastos-home-token", market_token.as_str())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "effect_id": effect_id, "replacement_hash": REPLACEMENT_HASH })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json_body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json_body["status"], "verified");
}

#[tokio::test]
async fn fee_replacement_route_refuses_hash_reuse_and_different_effect_authority() {
    for refused in ["wallet", "replacement", "actor"] {
        let dir = tempfile::tempdir().unwrap();
        enable_protected_content(dir.path());
        let chain = Arc::new(MockFeeReplacementChainProvider {
            observe_original_present: false,
            requests: StdMutex::new(Vec::new()),
        });
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register(Arc::clone(&chain) as Arc<dyn Provider>)
            .await;
        let mut state = super::test_state(dir.path());
        state.provider_registry = Some(registry);
        let owner = passkey_authority_with_name(dir.path(), Some("Owner"));
        let token = app_token_for_authority(dir.path(), MARKETPLACE_CAPSULE_ID, &owner);
        let req_authority =
            runtime_wallet_authority_for_app_token(dir.path(), MARKETPLACE_CAPSULE_ID, &token);
        let token_context = req_authority.verified_context();
        let context = VerifiedWalletInvocationContext::new(
            token_context.principal_id(),
            token_context.session_id(),
            token_context.proof_binding_id().map(ToString::to_string),
            token_context.grant_id(),
            if refused == "actor" {
                CREATOR_CAPSULE_ID
            } else {
                token_context.actor()
            },
            token_context.launch_id(),
        )
        .unwrap();
        let effect_id = seed_external_effect(dir.path(), &context);
        let root = crate::auth::principal_localhost_root(&owner.principal_id);
        let uri = format!("{root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
        let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
        let read_store = || {
            crate::auth::read_principal_root_object(
                dir.path(),
                &owner.principal_id,
                &root,
                &uri,
                &path,
            )
            .unwrap()
        };
        if matches!(refused, "wallet" | "replacement") {
            let mut store: Value = serde_json::from_slice(&read_store()).unwrap();
            let mut holder = store["effects"][0].clone();
            holder["effect_id"] = json!(format!("transaction-effect:sha256:{}", "e".repeat(64)));
            holder["approval_request_id"] = json!("wallet-request:holder");
            holder["wallet_transaction_hash"] = json!(REPLACEMENT_HASH);
            if refused == "replacement" {
                let original = format!("0x{}", "3".repeat(64));
                holder["wallet_transaction_hash"] = json!(original);
                let response = chain
                    .send_raw(&json!({
                        "op": "verify_protected_content_fee_replacement",
                        "replacement_hash": REPLACEMENT_HASH,
                    }))
                    .await
                    .unwrap();
                let mut evidence = response["data"].clone();
                evidence["original_hash"] = json!(original);
                holder["external_fee_recovery"] = json!({ "replacement": evidence });
                chain.requests.lock().unwrap().clear();
            }
            store["effects"].as_array_mut().unwrap().push(holder);
            crate::auth::write_principal_root_object(
                dir.path(),
                &owner.principal_id,
                &root,
                &uri,
                &path,
                &serde_json::to_vec_pretty(&store).unwrap(),
            )
            .unwrap();
        }
        let before = read_store();
        let response = gateway_router(state)
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri(ROUTE)
                    .header("x-elastos-home-token", token.as_str())
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "effect_id": effect_id, "replacement_hash": REPLACEMENT_HASH,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let hash_reuse = matches!(refused, "wallet" | "replacement");
        assert_eq!(
            response.status(),
            if hash_reuse {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::FORBIDDEN
            },
            "{refused}"
        );
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        if hash_reuse {
            assert_eq!(
                body["message"],
                "This transaction hash belongs to another Wallet attempt."
            );
        }
        assert!(chain.requests.lock().unwrap().is_empty(), "{refused}");
        assert_eq!(read_store(), before, "{refused}");
    }
}
