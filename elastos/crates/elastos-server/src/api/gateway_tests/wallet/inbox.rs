use super::super::*;

/// Inbox signs only with a built-in wallet, so a request for an external
/// wallet account must not offer Approve there. It stays a pending wallet
/// approval, so Home's toast and Wallet badge still count it. A request
/// Runtime raised itself names no app to open.
#[test]
fn test_inbox_wallet_approval_offers_passkey_approval_only_for_built_in_wallets() {
    let request =
        |request_id: &str, capsule_id: &str, proof_type: &str, connector_id: Option<&str>| {
            SystemWalletApprovalSummary {
                wallet_outcome: None,
                effect_outcome: None,
                approval_decision: None,
                decision_status: None,
                history_outcome: None,
                product_operation: None,
                playback_item_title: None,
                requesting_app_name: None,
                requesting_origin: None,
                request_id: request_id.to_string(),
                status: "pending".to_string(),
                intent: "publish_envelope".to_string(),
                capsule_id: capsule_id.to_string(),
                resource: "elastos://content/publish".to_string(),
                reason: "Open protected content".to_string(),
                account_id: format!("wallet:{request_id}"),
                chain_namespace: String::new(),
                address: "0xabc".to_string(),
                proof_type: proof_type.to_string(),
                connector_id: connector_id.map(str::to_string),
                review: None,
                created_at: 10,
                expires_at: 20,
                completed_at: None,
                approved_at: None,
                transaction_hash: None,
                client_intent_id: None,
                send_to: None,
                send_value_hex: None,
                send_network: None,
                resume_send_available: None,
            }
        };
    let mut notifications = HomeNotificationsSummary::default();
    append_wallet_approval_notifications(
        &mut notifications,
        vec![
            request("built-in", "documents", "managed_evm", None),
            request("external", "runtime", "siwe", Some("metamask")),
        ],
        false,
    );
    let entries = serde_json::to_value(&notifications.entries).unwrap();

    assert_eq!(entries[0]["passkey_approval"], true);
    assert_eq!(
        entries[0]["action_ref"]["action_id"],
        "wallet-approve-request:built-in"
    );
    assert!(
        entries[1].get("passkey_approval").is_none(),
        "an external wallet request is approved in Wallet, not Inbox: {}",
        entries[1]
    );
    assert_eq!(
        entries[1]["action_ref"]["action_id"],
        "wallet-review-request:external"
    );
    assert_eq!(entries[0]["source_app"], "documents");
    assert_eq!(
        entries[1]["source_app"], "",
        "Runtime is not an app Inbox can open"
    );
    assert_eq!(
        entries[1]["body"],
        "runtime requests wallet approval for Open protected content."
    );
}

#[tokio::test]
async fn test_inbox_approves_wallet_requests_through_runtime_wallet_signing() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let token =
        projection_launch_token_for_authority_context(dir.path(), INBOX_CAPSULE_ID, &authority);
    let wallet_authority =
        runtime_wallet_authority_for_app_token(dir.path(), INBOX_CAPSULE_ID, &token);
    let provider = MockWalletProvider {
        challenges: TokioMutex::default(),
        bitcoin_challenges: TokioMutex::default(),
        accounts: TokioMutex::default(),
        approvals: TokioMutex::new(vec![json!({
            "request_id": "wallet-approval:test",
            "status": "pending",
            "intent": "publish_envelope",
            "capsule_id": "documents",
            "resource": "elastos://content/publish",
            "reason": "Publish document revision",
            "account_id": "wallet:eip155:20:0xabc",
            "address": "0xabc",
            "proof_type": "managed_evm",
            "payload_hash": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "principal_id": authority.principal_id.clone(),
            "session_id": authority.session_id.clone(),
            "created_at": 10,
            "expires_at": 20
        })]),
        defaults: TokioMutex::default(),
        ..MockWalletProvider::default()
    };
    let (state, wallet_provider) =
        wallet_test_state_with_recording_provider(dir.path(), provider).await;
    let app = gateway_router(state);

    let summary = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/inbox/summary")
                .header("x-elastos-home-token", token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(summary.status(), StatusCode::OK);
    let summary_body = axum::body::to_bytes(summary.into_body(), usize::MAX)
        .await
        .unwrap();
    let summary_json: serde_json::Value = serde_json::from_slice(&summary_body).unwrap();
    assert_eq!(summary_json["notifications"]["attention_count"], 1);
    assert_eq!(
        home_entries_of_kind(&summary_json["notifications"], "wallet_approval_request")[0]
            ["action_ref"]["action_id"],
        "wallet-approve-request:wallet-approval:test"
    );
    assert_eq!(
        home_entries_of_kind(&summary_json["notifications"], "wallet_approval_request")[0]
            ["action_ref"]["app"],
        WALLET_CAPSULE_ID
    );
    assert_eq!(
        home_entries_of_kind(&summary_json["notifications"], "wallet_approval_request")[0]
            ["source_app"],
        "documents"
    );
    assert_eq!(
        home_entries_of_kind(&summary_json["notifications"], "wallet_approval_request")[0]
            ["passkey_approval"],
        true,
        "a built-in wallet request is approvable in Inbox with a passkey"
    );

    let missing_fresh_token = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/inbox/actions")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"action_id":"wallet-approve-request:wallet-approval:test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_fresh_token.status(), StatusCode::FORBIDDEN);
    let missing_body = axum::body::to_bytes(missing_fresh_token.into_body(), usize::MAX)
        .await
        .unwrap();
    let missing_text = String::from_utf8(missing_body.to_vec()).unwrap();
    assert!(missing_text.contains("fresh passkey verification is required"));

    let approval_token = step_up_token_for_app_context(
        dir.path(),
        INBOX_CAPSULE_ID,
        &token,
        "wallet.approve",
        &json!({
            "request_id": "wallet-approval:test",
            "reason": "Approved in Inbox",
        }),
    );
    let approved = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/inbox/actions")
                .header("x-elastos-home-token", token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"action_id":"wallet-approve-request:wallet-approval:test","step_up_token":"{}"}}"#,
                    approval_token
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::OK);
    let approved_body = axum::body::to_bytes(approved.into_body(), usize::MAX)
        .await
        .unwrap();
    let approved_json: serde_json::Value = serde_json::from_slice(&approved_body).unwrap();
    assert_eq!(
        approved_json["message"].as_str().unwrap(),
        "Approved and signed by built-in wallet."
    );
    let auth_state = crate::auth::load_auth_state(dir.path()).unwrap();
    let event = auth_state
        .audit
        .iter()
        .find(|event| {
            event.event_type == "wallet.approval.completed"
                && event.challenge_id.as_deref() == Some("wallet-approval:test")
        })
        .expect("wallet approval completion audit event");
    assert_eq!(event.capsule_id.as_deref(), Some(INBOX_CAPSULE_ID));
    wallet_provider
        .assert_v2_approval_operations(
            &wallet_authority,
            &[
                WalletOperationKind::ListApprovals,
                WalletOperationKind::ListApprovals,
                WalletOperationKind::ListApprovals,
                WalletOperationKind::ApproveAndSignManaged,
            ],
        )
        .await;
}

#[test]
fn test_capsule_capability_requests_render_as_inbox_notifications() {
    let mut notifications = HomeNotificationsSummary::default();
    append_runtime_capability_notifications(
        &mut notifications,
        vec![RuntimeCapabilityPendingRequest {
            request_id: "cap-1".to_string(),
            resource: "elastos://content/publish".to_string(),
            action: "execute".to_string(),
            requested_at: 42,
        }],
    );

    assert_eq!(notifications.unread_count, 1);
    assert_eq!(notifications.attention_count, 1);
    assert_eq!(notifications.entries[0].kind, "capability_request");
    assert_eq!(notifications.entries[0].source_app, SYSTEM_CAPSULE_ID);
    assert_eq!(
        notifications.entries[0]
            .action_ref
            .as_ref()
            .map(|action_ref| action_ref.action_id.as_str()),
        Some("capability-approve-request:cap-1")
    );
    assert!(notifications.entries[0]
        .body
        .contains("elastos://content/publish"));
}

/// A local Runtime that keeps capability requests until the shell grants or
/// denies them, as `/api/capability/*` does.
#[derive(Clone, Default)]
struct CapabilityRuntime {
    pending: Arc<TokioMutex<Vec<String>>>,
    granted: Arc<TokioMutex<Vec<String>>>,
    denied: Arc<TokioMutex<Vec<String>>>,
}

impl CapabilityRuntime {
    async fn start(data_dir: &std::path::Path) -> Self {
        let runtime = Self::default();
        let app = Router::new()
            .route("/api/health", get(fake_runtime_health))
            .route(
                "/api/auth/attach",
                post(|AxumJson(body): AxumJson<Value>| async move {
                    assert_eq!(body["secret"], "capability-attach");
                    AxumJson(json!({ "token": format!("{}-token", body["scope"].as_str().unwrap()) }))
                }),
            )
            .route(
                "/api/capability/request",
                post(
                    |AxumState(runtime): AxumState<CapabilityRuntime>,
                     AxumJson(body): AxumJson<Value>| async move {
                        let request_id = body["request_id"].as_str().unwrap().to_string();
                        runtime.pending.lock().await.push(request_id.clone());
                        AxumJson(json!({ "request_id": request_id, "status": "pending" }))
                    },
                ),
            )
            .route(
                "/api/capability/pending",
                get(
                    |AxumState(runtime): AxumState<CapabilityRuntime>, headers: HeaderMap| async move {
                        assert_eq!(headers["authorization"], "Bearer shell-token");
                        let requests = runtime
                            .pending
                            .lock()
                            .await
                            .iter()
                            .map(|request_id| {
                                json!({
                                    "request_id": request_id,
                                    "resource": "elastos://content/publish",
                                    "action": "execute",
                                    "requested_at": 42,
                                })
                            })
                            .collect::<Vec<_>>();
                        AxumJson(json!({ "requests": requests }))
                    },
                ),
            )
            .route(
                "/api/capability/grant",
                post(
                    |AxumState(runtime): AxumState<CapabilityRuntime>,
                     AxumJson(body): AxumJson<Value>| async move {
                        let request_id = body["request_id"].as_str().unwrap().to_string();
                        runtime.pending.lock().await.retain(|id| id != &request_id);
                        runtime.granted.lock().await.push(request_id);
                        AxumJson(json!({ "status": "granted" }))
                    },
                ),
            )
            .route(
                "/api/capability/deny",
                post(
                    |AxumState(runtime): AxumState<CapabilityRuntime>,
                     AxumJson(body): AxumJson<Value>| async move {
                        let request_id = body["request_id"].as_str().unwrap().to_string();
                        runtime.pending.lock().await.retain(|id| id != &request_id);
                        runtime.denied.lock().await.push(request_id);
                        AxumJson(json!({ "status": "denied" }))
                    },
                ),
            )
            .with_state(runtime.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let coords = json!({
            "api_url": api_url,
            "attach_secret": "capability-attach",
            "pid": std::process::id(),
            "runtime_kind": crate::runtime_control::RUNTIME_KIND_OPERATOR,
            "binary_sha256": "",
            "policy_sha256": "",
        });
        std::fs::write(
            crate::runtime_control::home_runtime_coord_path(data_dir),
            serde_json::to_vec_pretty(&coords).unwrap(),
        )
        .unwrap();
        runtime
    }

    /// Files a request the way a running capsule asks the Runtime for access.
    async fn file_request(&self, data_dir: &std::path::Path, request_id: &str) {
        let coords = load_live_runtime_coords(data_dir).await.unwrap();
        reqwest::Client::new()
            .post(format!("{}/api/capability/request", coords.api_url))
            .json(&json!({ "request_id": request_id }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
}

async fn inbox_capability_action(app: &Router, token: &str, action_id: &str) -> StatusCode {
    app.clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/inbox/actions")
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"action_id":"{action_id}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

async fn get_json(app: &Router, origin: &'static str, uri: &str, token: &str) -> Value {
    let response = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", origin)
                .uri(uri)
                .header("x-elastos-home-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn capability_entry_count(summary: &Value) -> usize {
    summary["notifications"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["kind"] == "capability_request")
        .count()
}

#[tokio::test]
async fn test_inbox_capability_requests_answer_only_to_admin() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let admin = passkey_authority_with_name(dir.path(), Some("admin"));
    let guest = passkey_authority_with_name_role(
        dir.path(),
        Some("guest"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let admin_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &admin);
    let guest_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &guest);
    let runtime = CapabilityRuntime::start(dir.path()).await;
    runtime.file_request(dir.path(), "cap-1").await;

    assert_eq!(
        inbox_capability_action(&app, &guest_inbox, "capability-approve-request:cap-1").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        inbox_capability_action(&app, &guest_inbox, "capability-deny-request:cap-1").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(*runtime.pending.lock().await, vec!["cap-1".to_string()]);
    assert!(runtime.granted.lock().await.is_empty());
    assert!(runtime.denied.lock().await.is_empty());

    let admin_summary = get_json(&app, "null", "/api/apps/inbox/summary", &admin_inbox).await;
    assert_eq!(capability_entry_count(&admin_summary), 1);
    assert_eq!(
        inbox_capability_action(&app, &admin_inbox, "capability-approve-request:cap-1").await,
        StatusCode::OK
    );
    assert_eq!(*runtime.granted.lock().await, vec!["cap-1".to_string()]);
    assert!(runtime.pending.lock().await.is_empty());

    runtime.file_request(dir.path(), "cap-2").await;
    assert_eq!(
        inbox_capability_action(&app, &admin_inbox, "capability-deny-request:cap-2").await,
        StatusCode::OK
    );
    assert_eq!(*runtime.denied.lock().await, vec!["cap-2".to_string()]);
}

#[tokio::test]
async fn test_inbox_and_home_list_capability_requests_only_for_admin() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let admin = passkey_authority_with_name(dir.path(), Some("admin"));
    let guest = passkey_authority_with_name_role(
        dir.path(),
        Some("guest"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let admin_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &admin);
    let guest_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &guest);
    let home_origin = "http://localhost:61180";
    let runtime = CapabilityRuntime::start(dir.path()).await;

    let events_uri = "/api/apps/home/events?wait_ms=0";
    let guest_before = get_json(&app, home_origin, events_uri, &guest.home_token).await;
    let admin_before = get_json(&app, home_origin, events_uri, &admin.home_token).await;
    runtime.file_request(dir.path(), "cap-1").await;

    let guest_inbox_summary = get_json(&app, "null", "/api/apps/inbox/summary", &guest_inbox).await;
    assert_eq!(capability_entry_count(&guest_inbox_summary), 0);
    let guest_home = get_json(
        &app,
        home_origin,
        "/api/apps/home/summary",
        &guest.home_token,
    )
    .await;
    assert_eq!(capability_entry_count(&guest_home), 0);
    let guest_after = get_json(&app, home_origin, events_uri, &guest.home_token).await;
    assert_eq!(guest_after["cursor"], guest_before["cursor"]);

    let admin_inbox_summary = get_json(&app, "null", "/api/apps/inbox/summary", &admin_inbox).await;
    assert_eq!(capability_entry_count(&admin_inbox_summary), 1);
    let admin_home = get_json(
        &app,
        home_origin,
        "/api/apps/home/summary",
        &admin.home_token,
    )
    .await;
    assert_eq!(capability_entry_count(&admin_home), 1);
    let admin_after = get_json(&app, home_origin, events_uri, &admin.home_token).await;
    assert_ne!(admin_after["cursor"], admin_before["cursor"]);
}

#[tokio::test]
async fn test_capability_request_from_guest_launched_capsule_waits_for_admin() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let admin = passkey_authority_with_name(dir.path(), Some("admin"));
    let guest = passkey_authority_with_name_role(
        dir.path(),
        Some("guest"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let admin_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &admin);
    let guest_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &guest);
    let runtime = CapabilityRuntime::start(dir.path()).await;
    // The Runtime records no principal on a capability request, so the one a
    // capsule from the Guest's own session files is still the admin's to answer.
    runtime.file_request(dir.path(), "cap-guest").await;

    assert_eq!(
        inbox_capability_action(&app, &guest_inbox, "capability-approve-request:cap-guest").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(*runtime.pending.lock().await, vec!["cap-guest".to_string()]);
    assert_eq!(
        inbox_capability_action(&app, &admin_inbox, "capability-approve-request:cap-guest").await,
        StatusCode::OK
    );
    assert_eq!(*runtime.granted.lock().await, vec!["cap-guest".to_string()]);
}

#[tokio::test]
async fn test_wallet_approval_journey_creates_request_reviews_in_inbox_and_signs() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let system_token = authority.system_token.clone();
    let inbox_token =
        projection_launch_token_for_authority_context(dir.path(), INBOX_CAPSULE_ID, &authority);
    let wallet_token =
        projection_launch_token_for_authority_context(dir.path(), WALLET_CAPSULE_ID, &authority);
    let documents_token =
        projection_launch_token_for_authority_context(dir.path(), DOCUMENTS_CAPSULE_ID, &authority);
    let documents_wallet_authority =
        runtime_wallet_authority_for_app_token(dir.path(), DOCUMENTS_CAPSULE_ID, &documents_token);
    let home_token = authority.home_token.clone();
    let state = wallet_test_state(dir.path()).await;
    let app = gateway_router(state.clone());

    let managed = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/system/wallet/managed")
                .header("x-elastos-home-token", system_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"chain_namespace":"eip155:20"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(managed.status(), StatusCode::OK);
    let managed_body = axum::body::to_bytes(managed.into_body(), usize::MAX)
        .await
        .unwrap();
    let managed_json: serde_json::Value = serde_json::from_slice(&managed_body).unwrap();
    assert_eq!(managed_json["linked_count"], 1);

    let account_id = managed_json["accounts"][0]["account_id"].as_str().unwrap();
    let default_response = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/system/wallet/default")
                .header("x-elastos-home-token", system_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"account_id":"{account_id}","chain_namespace":"eip155:20","intent":"capability_grant"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(default_response.status(), StatusCode::OK);

    let request_json = runtime_wallet_data(
        &state,
        &documents_wallet_authority,
        WalletProviderOperationV2::RequestApproval {
            account_id: account_id.to_string(),
            chain_namespace: "eip155:20".to_string(),
            intent: "capability_grant".to_string(),
            resource: "elastos://wallet/eip155:20/sign/capability_grant".to_string(),
            reason: "Documents publish approval".to_string(),
            payload: json!({
                "schema": "elastos.wallet.capability-request/v1",
                "requested_by": "documents",
            }),
            expires_at: crate::auth::now_ts().saturating_add(WALLET_APPROVAL_REQUEST_TTL_SECS),
        },
    )
    .await
    .unwrap();
    let request_id = request_json["approval_request"]["request_id"]
        .as_str()
        .unwrap();

    let home = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "http://localhost:61180")
                .uri("/api/apps/home/summary")
                .header("x-elastos-home-token", home_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    let home_body = axum::body::to_bytes(home.into_body(), usize::MAX)
        .await
        .unwrap();
    let home_json: serde_json::Value = serde_json::from_slice(&home_body).unwrap();
    assert_eq!(home_json["notifications"]["attention_count"], 1);
    assert_eq!(
        home_entries_of_kind(&home_json["notifications"], "wallet_approval_request")[0]
            ["action_ref"]["action_id"],
        format!("wallet-approve-request:{request_id}")
    );

    let inbox = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/inbox/summary")
                .header("x-elastos-home-token", inbox_token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inbox.status(), StatusCode::OK);
    let inbox_body = axum::body::to_bytes(inbox.into_body(), usize::MAX)
        .await
        .unwrap();
    let inbox_json: serde_json::Value = serde_json::from_slice(&inbox_body).unwrap();
    assert_eq!(inbox_json["notifications"]["attention_count"], 1);
    assert_eq!(
        home_entries_of_kind(&inbox_json["notifications"], "wallet_approval_request")[0]
            ["action_ref"]["action_id"],
        format!("wallet-approve-request:{request_id}")
    );
    assert_eq!(
        home_entries_of_kind(&inbox_json["notifications"], "wallet_approval_request")[0]
            ["source_app"],
        "documents"
    );

    let approval_token = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &wallet_token,
        "wallet.approve",
        &json!({
            "request_id": request_id,
            "reason": "Approved in Wallet",
        }),
    );
    let approved = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(format!(
                    "/api/apps/wallet/wallet/managed-approvals/{}/approve",
                    request_id.replace(':', "%3A")
                ))
                .header("x-elastos-home-token", wallet_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"reason":"Approved in Wallet","step_up_token":"{}"}}"#,
                    approval_token
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::OK);
    let approved_body = axum::body::to_bytes(approved.into_body(), usize::MAX)
        .await
        .unwrap();
    let approved_json: serde_json::Value = serde_json::from_slice(&approved_body).unwrap();
    assert_eq!(
        approved_json["note"].as_str().unwrap(),
        "Approved and signed by built-in wallet."
    );

    let approvals = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/system/wallet/approvals")
                .header("x-elastos-home-token", system_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approvals.status(), StatusCode::OK);
    let approvals_body = axum::body::to_bytes(approvals.into_body(), usize::MAX)
        .await
        .unwrap();
    let approvals_json: serde_json::Value = serde_json::from_slice(&approvals_body).unwrap();
    assert_eq!(approvals_json["pending_count"], 0);

    let auth_state = crate::auth::load_auth_state(dir.path()).unwrap();
    let event = auth_state
        .audit
        .iter()
        .find(|event| {
            event.event_type == "wallet.approval.completed"
                && event.challenge_id.as_deref() == Some(request_id)
        })
        .expect("wallet approval completion audit event");
    assert_eq!(event.result, "completed");
    assert_eq!(
        event.principal_id.as_deref(),
        Some(authority.principal_id.as_str())
    );
    assert!(!event.signature.as_deref().unwrap_or_default().is_empty());
    assert!(event
        .signer_did
        .as_deref()
        .unwrap_or_default()
        .starts_with("did:key:"));
}

#[tokio::test]
async fn test_btc_wallet_approval_journey_reviews_in_inbox_and_signs() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let system_token = authority.system_token.clone();
    let inbox_token =
        projection_launch_token_for_authority_context(dir.path(), INBOX_CAPSULE_ID, &authority);
    let wallet_token =
        projection_launch_token_for_authority_context(dir.path(), WALLET_CAPSULE_ID, &authority);
    let documents_token =
        projection_launch_token_for_authority_context(dir.path(), DOCUMENTS_CAPSULE_ID, &authority);
    let documents_wallet_authority =
        runtime_wallet_authority_for_app_token(dir.path(), DOCUMENTS_CAPSULE_ID, &documents_token);
    let home_token = authority.home_token.clone();
    let state = wallet_test_state(dir.path()).await;
    let app = gateway_router(state.clone());
    let btc_namespace = "bip122:000000000019d6689c085ae165831e93";

    let managed = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/system/wallet/managed")
                .header("x-elastos-home-token", system_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"chain_namespace":"{btc_namespace}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(managed.status(), StatusCode::OK);
    let managed_body = axum::body::to_bytes(managed.into_body(), usize::MAX)
        .await
        .unwrap();
    let managed_json: serde_json::Value = serde_json::from_slice(&managed_body).unwrap();
    assert_eq!(managed_json["linked_count"], 1);
    let account = &managed_json["accounts"][0];
    assert_eq!(account["chain_namespace"], btc_namespace);
    assert_eq!(account["proof_type"], "managed_btc_p2wpkh");
    let account_id = account["account_id"].as_str().unwrap();
    let address = account["address"].as_str().unwrap();

    let default_response = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/system/wallet/default")
                .header("x-elastos-home-token", system_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"account_id":"{account_id}","chain_namespace":"{btc_namespace}","intent":"bitcoin_bip322_proof"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(default_response.status(), StatusCode::OK);

    let challenge = runtime_wallet_data(
        &state,
        &documents_wallet_authority,
        WalletProviderOperationV2::BitcoinChallenge {
            domain: "localhost".to_string(),
            uri: "https://localhost/apps/home/".to_string(),
            address: address.to_string(),
            network: elastos_wallet_contract::PublicNetwork::new("btc-mainnet").unwrap(),
            resources: vec![
                format!("elastos://principal/{}", authority.principal_id),
                "elastos://wallet/account/link".to_string(),
            ],
        },
    )
    .await
    .unwrap();
    let message = challenge["message"].as_str().unwrap();
    let request_json = runtime_wallet_data(
        &state,
        &documents_wallet_authority,
        WalletProviderOperationV2::RequestApproval {
            account_id: account_id.to_string(),
            chain_namespace: btc_namespace.to_string(),
            intent: "bitcoin_bip322_proof".to_string(),
            resource: "elastos://wallet/proof/bip322/sign".to_string(),
            reason: "Prove Bitcoin account ownership".to_string(),
            payload: json!({
                "schema": "elastos.wallet.bitcoin_bip322_request/v1",
                "wallet_intent": "bitcoin_bip322_proof",
                "network": "btc-mainnet",
                "address": address,
                "message": message,
            }),
            expires_at: crate::auth::now_ts().saturating_add(WALLET_APPROVAL_REQUEST_TTL_SECS),
        },
    )
    .await
    .unwrap();
    let request_id = request_json["approval_request"]["request_id"]
        .as_str()
        .unwrap();
    assert_eq!(
        request_json["approval_request"]["intent"],
        "bitcoin_bip322_proof"
    );
    assert_eq!(
        request_json["approval_request"]["proof_type"],
        "managed_btc_p2wpkh"
    );

    let home = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "http://localhost:61180")
                .uri("/api/apps/home/summary")
                .header("x-elastos-home-token", home_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    let home_body = axum::body::to_bytes(home.into_body(), usize::MAX)
        .await
        .unwrap();
    let home_json: serde_json::Value = serde_json::from_slice(&home_body).unwrap();
    assert_eq!(home_json["notifications"]["attention_count"], 1);
    assert_eq!(
        home_entries_of_kind(&home_json["notifications"], "wallet_approval_request")[0]["title"],
        "Confirm this Bitcoin account is yours"
    );
    assert_eq!(
        home_entries_of_kind(&home_json["notifications"], "wallet_approval_request")[0]
            ["action_ref"]["action_id"],
        format!("wallet-approve-request:{request_id}")
    );

    let inbox = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/inbox/summary")
                .header("x-elastos-home-token", inbox_token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inbox.status(), StatusCode::OK);
    let inbox_body = axum::body::to_bytes(inbox.into_body(), usize::MAX)
        .await
        .unwrap();
    let inbox_json: serde_json::Value = serde_json::from_slice(&inbox_body).unwrap();
    assert_eq!(
        home_entries_of_kind(&inbox_json["notifications"], "wallet_approval_request")[0]["title"],
        "Confirm this Bitcoin account is yours"
    );

    let approval_token = step_up_token_for_app_context(
        dir.path(),
        WALLET_CAPSULE_ID,
        &wallet_token,
        "wallet.approve",
        &json!({
            "request_id": request_id,
            "reason": "Approved in Wallet",
        }),
    );
    let approved = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(format!(
                    "/api/apps/wallet/wallet/managed-approvals/{}/approve",
                    request_id.replace(':', "%3A")
                ))
                .header("x-elastos-home-token", wallet_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"reason":"Approved in Wallet","step_up_token":"{}"}}"#,
                    approval_token
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::OK);
    let approved_body = axum::body::to_bytes(approved.into_body(), usize::MAX)
        .await
        .unwrap();
    let approved_json: serde_json::Value = serde_json::from_slice(&approved_body).unwrap();
    assert_eq!(
        approved_json["note"].as_str().unwrap(),
        "Approved and signed by built-in wallet."
    );

    let approvals = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/system/wallet/approvals")
                .header("x-elastos-home-token", system_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approvals.status(), StatusCode::OK);
    let approvals_body = axum::body::to_bytes(approvals.into_body(), usize::MAX)
        .await
        .unwrap();
    let approvals_json: serde_json::Value = serde_json::from_slice(&approvals_body).unwrap();
    assert_eq!(approvals_json["pending_count"], 0);

    let auth_state = crate::auth::load_auth_state(dir.path()).unwrap();
    let event = auth_state
        .audit
        .iter()
        .find(|event| {
            event.event_type == "wallet.approval.completed"
                && event.challenge_id.as_deref() == Some(request_id)
        })
        .expect("BTC wallet approval completion audit event");
    assert_eq!(event.result, "completed");
    assert_eq!(
        event.principal_id.as_deref(),
        Some(authority.principal_id.as_str())
    );
    assert!(!event.signature.as_deref().unwrap_or_default().is_empty());
    assert!(event
        .signer_did
        .as_deref()
        .unwrap_or_default()
        .starts_with("did:key:"));
}

#[tokio::test]
async fn test_inbox_reject_resolved_wallet_request_returns_bad_request() {
    for surface in [INBOX_CAPSULE_ID, WALLET_CAPSULE_ID, SYSTEM_CAPSULE_ID] {
        for (status, expected) in [
            (
                "completed",
                if surface == INBOX_CAPSULE_ID {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                },
            ),
            ("approved", StatusCode::OK),
            ("pending", StatusCode::OK),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let authority = passkey_authority(dir.path());
            let token = app_token_for_authority(dir.path(), surface, &authority);
            let provider = MockWalletProvider {
                challenges: TokioMutex::default(),
                bitcoin_challenges: TokioMutex::default(),
                accounts: TokioMutex::default(),
                approvals: TokioMutex::new(vec![json!({
                    "request_id": "wallet-approval:resolved",
                    "principal_id": authority.principal_id,
                    "status": status,
                    "connector_id":"wallet-walletconnect", "approved_at":if status == "pending" { None } else { Some(now_ts()-1) },
                    "intent": "transaction_intent", "requested_by_actor":"browser",
                    "resource":"elastos://transaction", "reason":"Sent", "account_id":"fixture",
                    "address":"0xabc", "created_at":now_ts()-2, "expires_at":now_ts()+300
                })]),
                defaults: TokioMutex::default(),
                approvals_unavailable: TokioMutex::default(),
                reject_behaviour: TokioMutex::default(),
            };
            let state = wallet_test_state_with_provider(dir.path(), provider).await;
            let app = gateway_router(state);
            let uri = if surface == INBOX_CAPSULE_ID {
                "/api/apps/inbox/actions".to_string()
            } else {
                format!("/api/apps/{surface}/wallet/approvals/wallet-approval:resolved/reject")
            };
            let input = if surface == INBOX_CAPSULE_ID {
                json!({"action_id":"wallet-reject-request:wallet-approval:resolved"})
            } else {
                json!({"reason":"Reject from stale card"})
            };
            let response = app
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .method("POST")
                        .uri(uri)
                        .header("x-elastos-home-token", token)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(input.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{status}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            if status == "approved" {
                assert!(String::from_utf8_lossy(&body).contains("Request dismissed."));
                if surface != INBOX_CAPSULE_ID {
                    let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(response["receipt_status"], "dismissed");
                }
            }
            if expected == StatusCode::OK {
                let auth = crate::auth::load_auth_state(dir.path()).unwrap();
                let event = auth
                    .audit
                    .iter()
                    .find(|event| event.challenge_id.as_deref() == Some("wallet-approval:resolved"))
                    .unwrap();
                assert_eq!(
                    event.event_type,
                    if status == "approved" {
                        "wallet.approval.dismissed"
                    } else {
                        "wallet.approval.rejected"
                    },
                    "{surface} {status}"
                );
                assert_eq!(
                    event.result,
                    if status == "approved" {
                        "dismissed"
                    } else {
                        "rejected"
                    }
                );
                assert_eq!(
                    event.reason.as_str(),
                    if status == "approved" {
                        "Wallet approval dismissed through Runtime authority"
                    } else {
                        "Wallet approval rejected through Runtime authority"
                    }
                );
            }
            if expected != StatusCode::OK {
                assert!(String::from_utf8(body.to_vec())
                    .unwrap()
                    .contains("cannot be rejected"));
            }
        }
    }
}

#[test]
fn test_wallet_activity_summary_preserves_approval_and_late_receipt() {
    let mut request = json!({"request_id":"fixture", "status":"rejected", "intent":"transaction_intent",
        "requested_by_actor":"browser", "resource":"elastos://transaction", "reason":"Dismissed",
        "account_id":"fixture", "address":"0xabc", "created_at":10, "expires_at":20,
        "connector_id":"wallet-walletconnect"});
    assert!(
        serde_json::to_value(system_wallet_approval_summary(&request).unwrap())
            .unwrap()
            .get("approved_at")
            .is_none()
    );
    request["approved_at"] = json!(15);
    request["completed_at"] = json!(25);
    request["signed_result"] = json!({"transaction_hash":format!("0x{}", "a".repeat(64))});
    let summary = serde_json::to_value(system_wallet_approval_summary(&request).unwrap()).unwrap();
    assert_eq!(summary["status"], "rejected");
    assert_eq!(summary["approved_at"], 15);
    assert_eq!(summary["completed_at"], 25);
    assert_eq!(
        summary["transaction_hash"],
        request["signed_result"]["transaction_hash"]
    );
}

#[tokio::test]
async fn test_external_walletconnect_unmined_tx_stays_pending_in_wallet_and_inbox_http_until_mined()
{
    for (mined_status, expected_wallet, expected_inbox_status, expected_inbox_outcome) in [
        ("0x1", "confirmed", "completed", "Transaction confirmed"),
        ("0x0", "reverted", "failed", "Transaction reverted"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let authority = passkey_authority(dir.path());
        let wallet_token = projection_launch_token_for_authority_context(
            dir.path(),
            WALLET_CAPSULE_ID,
            &authority,
        );
        let inbox_token =
            projection_launch_token_for_authority_context(dir.path(), INBOX_CAPSULE_ID, &authority);
        let now = crate::auth::now_ts();
        let hash = format!("0x{}", "ab".repeat(32));
        let request_id = "wallet-approval:wc-unmined-http";
        let from_addr = "0x1111111111111111111111111111111111111111";
        let to_addr = "0x2222222222222222222222222222222222222222";
        let effect_id = format!("transaction-effect:sha256:{}", "a".repeat(64));
        let principal_id = authority.principal_id.clone();

        let provider = MockWalletProvider {
            challenges: TokioMutex::default(),
            bitcoin_challenges: TokioMutex::default(),
            accounts: TokioMutex::default(),
            approvals: TokioMutex::new(vec![json!({
                "request_id": request_id,
                "status": "completed",
                "intent": "transaction_intent",
                "capsule_id": CREATOR_CAPSULE_ID,
                "requested_by_actor": CREATOR_CAPSULE_ID,
                "resource": "elastos://chain/base-mainnet/broadcast_transaction",
                "reason": "Creator mint approval",
                "account_id": format!("wallet:eip155:8453:{from_addr}"),
                "chain_namespace": "eip155:8453",
                "address": from_addr,
                "proof_type": "walletconnect",
                "connector_id": "wallet-walletconnect",
                "payload_hash": format!("sha256:{}", "b".repeat(64)),
                "principal_id": principal_id,
                "session_id": authority.session_id,
                "created_at": now,
                "approved_at": now,
                "completed_at": now,
                "expires_at": now.saturating_add(600),
                "signed_result": {
                    "schema": "elastos.wallet.external-transaction-result/v1",
                    "connector_id": "wallet-walletconnect",
                    "transaction_hash": hash,
                },
            })]),
            defaults: TokioMutex::default(),
            ..MockWalletProvider::default()
        };
        let (state, _) = wallet_test_state_with_recording_provider(dir.path(), provider).await;
        let app = gateway_router(state.clone());

        let write_effect = |receipt: serde_json::Value| {
            let store = json!({
                "schema": "elastos.runtime.transaction-effect-store/v2",
                "principal_id": principal_id,
                "effects": [{
                    "schema": "elastos.runtime.transaction-effect/v1",
                    "effect_id": effect_id,
                    "source": "native_wallet",
                    "authority": {
                        "principal_id": principal_id,
                        "session_id": authority.session_id,
                        "grant_id": authority.grant_id,
                        "actor": CREATOR_CAPSULE_ID,
                        "launch_id": "launch:wc-http",
                    },
                    "request_sha256": "b".repeat(64),
                    "request_binding": {
                        "method": "wallet_send",
                        "metadata": { "product_operation": "protected_content_creator_mint" }
                    },
                    "approval_request_id": request_id,
                    "wallet_request_sha256": format!("request:sha256:{}", "c".repeat(64)),
                    "approval_expires_at": now.saturating_add(600),
                    "approval_reason": "Creator mint approval",
                    "account_id": format!("wallet:eip155:8453:{from_addr}"),
                    "address": from_addr,
                    "chain_namespace": "eip155:8453",
                    "network": "base-mainnet",
                    "intent": { "to": to_addr, "value": "0x0", "data": "0x1234" },
                    "state": "complete",
                    "wallet_binding": {
                        "kind": "external_connector",
                        "connector_id": "wallet-walletconnect",
                        "originating_address": from_addr,
                    },
                    "wallet_transaction_hash": hash,
                    "receipt": receipt,
                    "requested_audit_completed": true,
                    "projection_completed": true,
                    "completion_audit_completed": true,
                    "created_at": now,
                    "updated_at": now,
                }]
            });
            let localhost_root = crate::auth::principal_localhost_root(&principal_id);
            let uri =
                format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
            let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            crate::auth::write_principal_root_object(
                dir.path(),
                &principal_id,
                &localhost_root,
                &uri,
                &path,
                &serde_json::to_vec_pretty(&store).unwrap(),
            )
            .unwrap();
        };

        // 1. Mempool-only observation: visible on chain, no mined receipt yet.
        write_effect(json!({
            "network": "base-mainnet",
            "hash": hash,
            "transaction": {
                "hash": hash,
                "from": from_addr,
                "to": to_addr,
                "value": "0x0",
                "input": "0x1234",
                "chainId": "0x2105",
                "type": "0x2",
                "v": "0x1",
            }
        }));

        let wallet_res = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .uri("/api/apps/wallet/wallet/summary")
                    .header("x-elastos-home-token", wallet_token.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wallet_res.status(), StatusCode::OK, "{mined_status}");
        let wallet_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(wallet_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let wallet_entry = wallet_json["wallet_approvals"]["approval_requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["request_id"] == request_id)
            .expect("WalletConnect tx present in wallet summary");
        assert_eq!(
            wallet_entry["effect_outcome"], "submitted",
            "{wallet_entry}"
        );

        let inbox_res = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .uri("/api/apps/inbox/summary")
                    .header("x-elastos-home-token", inbox_token.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inbox_res.status(), StatusCode::OK, "{mined_status}");
        let inbox_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(inbox_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            inbox_json["notifications"]["pending_count"], 0,
            "{inbox_json}"
        );
        let history_id = format!("wallet-approval-history:{request_id}");
        let inbox_entry = inbox_json["approval_history"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == history_id)
            .expect("WalletConnect tx present in inbox approval_history");
        assert_eq!(inbox_entry["decision_status"], "approved", "{inbox_entry}");
        assert_eq!(
            inbox_entry["outcome"], "Approved — awaiting network confirmation",
            "{inbox_entry}"
        );

        // 2. Mined receipt arrives ("0x1" confirmed or "0x0" reverted).
        write_effect(json!({
            "network": "base-mainnet",
            "hash": hash,
            "transaction": {
                "hash": hash,
                "from": from_addr,
                "to": to_addr,
                "value": "0x0",
                "input": "0x1234",
                "chainId": "0x2105",
                "type": "0x2",
                "v": "0x1",
            },
            "receipt": {
                "transactionHash": hash,
                "blockNumber": "0x21",
                "status": mined_status,
            }
        }));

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
        assert_eq!(wallet_res.status(), StatusCode::OK, "{mined_status}");
        let wallet_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(wallet_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let wallet_entry = wallet_json["wallet_approvals"]["approval_requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["request_id"] == request_id)
            .expect("WalletConnect tx present in wallet summary after mining");
        assert_eq!(
            wallet_entry["effect_outcome"], expected_wallet,
            "{wallet_entry}"
        );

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
        assert_eq!(inbox_res.status(), StatusCode::OK, "{mined_status}");
        let inbox_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(inbox_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inbox_entry = inbox_json["approval_history"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == history_id)
            .expect("WalletConnect tx present in inbox approval_history after mining");
        assert_eq!(
            inbox_entry["decision_status"], expected_inbox_status,
            "{inbox_entry}"
        );
        assert_eq!(
            inbox_entry["outcome"], expected_inbox_outcome,
            "{inbox_entry}"
        );
    }
}

#[tokio::test]
async fn test_wallet_and_inbox_history_unify_decisions_and_require_confirmation_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let wallet_token =
        projection_launch_token_for_authority_context(dir.path(), WALLET_CAPSULE_ID, &authority);
    let inbox_token =
        projection_launch_token_for_authority_context(dir.path(), INBOX_CAPSULE_ID, &authority);
    let now = crate::auth::now_ts();
    let principal_id = authority.principal_id.clone();
    let from_addr = "0x1111111111111111111111111111111111111111";
    let to_addr = "0x2222222222222222222222222222222222222222";
    let hash_late = format!("0x{}", "11".repeat(32));
    let hash_only = format!("0x{}", "22".repeat(32));
    let late_effect_id = format!("transaction-effect:sha256:{}", "d".repeat(64));

    let make_approval = |id: &str,
                         status: &str,
                         approved_at: Option<u64>,
                         tx_hash: Option<&str>,
                         wallet_outcome: Option<&str>| {
        let mut rec = json!({
            "request_id": id,
            "status": status,
            "intent": "transaction_intent",
            "capsule_id": CREATOR_CAPSULE_ID,
            "requested_by_actor": CREATOR_CAPSULE_ID,
            "resource": "elastos://chain/base-mainnet/broadcast_transaction",
            "reason": format!("Test {id}"),
            "account_id": format!("wallet:eip155:8453:{from_addr}"),
            "chain_namespace": "eip155:8453",
            "address": from_addr,
            "proof_type": "walletconnect",
            "connector_id": "wallet-walletconnect",
            "payload_hash": format!("sha256:{}", "b".repeat(64)),
            "principal_id": principal_id,
            "session_id": authority.session_id,
            "created_at": now,
            "completed_at": now,
            "expires_at": now.saturating_add(600),
        });
        if let Some(ts) = approved_at {
            rec["approved_at"] = json!(ts);
        }
        if let Some(h) = tx_hash {
            rec["signed_result"] = json!({
                "schema": "elastos.wallet.external-transaction-result/v1",
                "connector_id": "wallet-walletconnect",
                "transaction_hash": h,
            });
        }
        if let Some(wo) = wallet_outcome {
            rec["wallet_outcome"] = json!(wo);
        }
        rec
    };

    let provider = MockWalletProvider {
        challenges: TokioMutex::default(),
        bitcoin_challenges: TokioMutex::default(),
        accounts: TokioMutex::default(),
        approvals: TokioMutex::new(vec![
            make_approval("req-refused", "rejected", None, None, None),
            make_approval("req-dismissed-no-hash", "rejected", Some(now), None, None),
            make_approval(
                "req-dismissed-late",
                "rejected",
                Some(now),
                Some(&hash_late),
                None,
            ),
            make_approval("req-expired-before", "expired", None, None, None),
            make_approval("req-expired-after", "expired", Some(now), None, None),
            make_approval(
                "req-hash-only",
                "completed",
                Some(now),
                Some(&hash_only),
                None,
            ),
        ]),
        defaults: TokioMutex::default(),
        ..MockWalletProvider::default()
    };
    let (state, _) = wallet_test_state_with_recording_provider(dir.path(), provider).await;
    let app = gateway_router(state.clone());

    let fetch_pair = |app: Router| async {
        let w = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .uri("/api/apps/wallet/wallet/summary")
                    .header("x-elastos-home-token", wallet_token.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(w.status(), StatusCode::OK);
        let w_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(w.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let i = app
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .uri("/api/apps/inbox/summary")
                    .header("x-elastos-home-token", inbox_token.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(i.status(), StatusCode::OK);
        let i_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(i.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        (w_json, i_json)
    };

    let assert_unified = |w_json: &serde_json::Value,
                          i_json: &serde_json::Value,
                          id: &str,
                          expected_approval_decision: &str,
                          expected_decision_status: &str,
                          expected_outcome: &str,
                          expected_effect_outcome: Option<&str>| {
        let w_entry = w_json["wallet_approvals"]["approval_requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["request_id"] == id)
            .unwrap_or_else(|| panic!("missing {id} in wallet"));
        let hist_id = format!("wallet-approval-history:{id}");
        let i_entry = i_json["approval_history"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == hist_id)
            .unwrap_or_else(|| panic!("missing {hist_id} in inbox"));
        assert_eq!(
            w_entry["approval_decision"], expected_approval_decision,
            "{w_entry}"
        );
        assert_eq!(
            i_entry["approval_decision"], expected_approval_decision,
            "{i_entry}"
        );
        assert_eq!(
            w_entry["decision_status"], expected_decision_status,
            "{w_entry}"
        );
        assert_eq!(
            i_entry["decision_status"], expected_decision_status,
            "{i_entry}"
        );
        assert_eq!(w_entry["history_outcome"], expected_outcome, "{w_entry}");
        assert_eq!(i_entry["outcome"], expected_outcome, "{i_entry}");
        assert_eq!(
            w_entry.get("effect_outcome").and_then(Value::as_str),
            expected_effect_outcome,
            "{w_entry}"
        );
    };

    let (w_json, i_json) = fetch_pair(app.clone()).await;
    assert_unified(
        &w_json,
        &i_json,
        "req-refused",
        "declined",
        "declined",
        "Declined — no transaction sent",
        None,
    );
    assert_unified(
        &w_json,
        &i_json,
        "req-dismissed-no-hash",
        "dismissed",
        "dismissed",
        "Dismissed — check your wallet before retrying",
        None,
    );
    assert_unified(
        &w_json,
        &i_json,
        "req-dismissed-late",
        "dismissed",
        "dismissed",
        "Dismissed, but your wallet reported it as sent — awaiting confirmation",
        Some("submitted"),
    );
    assert_unified(
        &w_json,
        &i_json,
        "req-expired-before",
        "expired",
        "expired",
        "Expired before approval — no transaction sent",
        None,
    );
    assert_unified(
        &w_json,
        &i_json,
        "req-expired-after",
        "expired",
        "expired",
        "Expired after handoff — check your wallet before retrying",
        None,
    );
    assert_unified(
        &w_json,
        &i_json,
        "req-hash-only",
        "approved",
        "approved",
        "Submitted — awaiting confirmation",
        Some("submitted"),
    );

    // Transition the dismissed late-hash request through mined 0x1 (confirmed) and 0x0 (reverted),
    // preserving `approval_decision == "dismissed"` independently.
    let write_late_effect = |receipt_status: &str| {
        let store = json!({
            "schema": "elastos.runtime.transaction-effect-store/v2",
            "principal_id": principal_id,
            "effects": [{
                "schema": "elastos.runtime.transaction-effect/v1",
                "effect_id": late_effect_id,
                "source": "native_wallet",
                "authority": {
                    "principal_id": principal_id,
                    "session_id": authority.session_id,
                    "grant_id": authority.grant_id,
                    "actor": CREATOR_CAPSULE_ID,
                    "launch_id": "launch:dismissed-late",
                },
                "request_sha256": "e".repeat(64),
                "request_binding": { "method": "wallet_send", "metadata": {} },
                "approval_request_id": "req-dismissed-late",
                "wallet_request_sha256": format!("request:sha256:{}", "f".repeat(64)),
                "approval_expires_at": now.saturating_add(600),
                "approval_reason": "Test req-dismissed-late",
                "account_id": format!("wallet:eip155:8453:{from_addr}"),
                "address": from_addr,
                "chain_namespace": "eip155:8453",
                "network": "base-mainnet",
                "intent": { "to": to_addr, "value": "0x0", "data": "0x1234" },
                "state": "complete",
                "wallet_binding": {
                    "kind": "external_connector",
                    "connector_id": "wallet-walletconnect",
                    "originating_address": from_addr,
                },
                "wallet_transaction_hash": hash_late,
                "receipt": {
                    "network": "base-mainnet",
                    "hash": hash_late,
                    "receipt": {
                        "transactionHash": hash_late,
                        "blockNumber": "0x2a",
                        "status": receipt_status,
                    },
                },
                "requested_audit_completed": true,
                "projection_completed": true,
                "completion_audit_completed": true,
                "created_at": now,
                "updated_at": now,
            }]
        });
        let localhost_root = crate::auth::principal_localhost_root(&principal_id);
        let uri = format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
        let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        crate::auth::write_principal_root_object(
            dir.path(),
            &principal_id,
            &localhost_root,
            &uri,
            &path,
            &serde_json::to_vec_pretty(&store).unwrap(),
        )
        .unwrap();
    };

    write_late_effect("0x1");
    let (w_json, i_json) = fetch_pair(app.clone()).await;
    assert_unified(
        &w_json,
        &i_json,
        "req-dismissed-late",
        "dismissed",
        "completed",
        "Transaction confirmed (request was dismissed)",
        Some("confirmed"),
    );

    write_late_effect("0x0");
    let (w_json, i_json) = fetch_pair(app.clone()).await;
    assert_unified(
        &w_json,
        &i_json,
        "req-dismissed-late",
        "dismissed",
        "failed",
        "Transaction reverted (request was dismissed)",
        Some("reverted"),
    );

    // Also prove verified effect overrides dismissal when `signed_result.transaction_hash`
    // is absent from the Wallet approval record (backfilled from persisted effect).
    let write_no_hash_effect = |receipt_status: &str| {
        let store = json!({
            "schema": "elastos.runtime.transaction-effect-store/v2",
            "principal_id": principal_id,
            "effects": [{
                "schema": "elastos.runtime.transaction-effect/v1",
                "effect_id": late_effect_id,
                "source": "native_wallet",
                "authority": {
                    "principal_id": principal_id,
                    "session_id": authority.session_id,
                    "grant_id": authority.grant_id,
                    "actor": CREATOR_CAPSULE_ID,
                    "launch_id": "launch:dismissed-no-hash",
                },
                "request_sha256": "e".repeat(64),
                "request_binding": { "method": "wallet_send", "metadata": {} },
                "approval_request_id": "req-dismissed-no-hash",
                "wallet_request_sha256": format!("request:sha256:{}", "f".repeat(64)),
                "approval_expires_at": now.saturating_add(600),
                "approval_reason": "Test req-dismissed-no-hash",
                "account_id": format!("wallet:eip155:8453:{from_addr}"),
                "address": from_addr,
                "chain_namespace": "eip155:8453",
                "network": "base-mainnet",
                "intent": { "to": to_addr, "value": "0x0", "data": "0x1234" },
                "state": "complete",
                "wallet_binding": {
                    "kind": "external_connector",
                    "connector_id": "wallet-walletconnect",
                    "originating_address": from_addr,
                },
                "wallet_transaction_hash": hash_late,
                "receipt": {
                    "network": "base-mainnet",
                    "hash": hash_late,
                    "receipt": {
                        "transactionHash": hash_late,
                        "blockNumber": "0x2a",
                        "status": receipt_status,
                    },
                },
                "requested_audit_completed": true,
                "projection_completed": true,
                "completion_audit_completed": true,
                "created_at": now,
                "updated_at": now,
            }]
        });
        let localhost_root = crate::auth::principal_localhost_root(&principal_id);
        let uri = format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
        let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        crate::auth::write_principal_root_object(
            dir.path(),
            &principal_id,
            &localhost_root,
            &uri,
            &path,
            &serde_json::to_vec_pretty(&store).unwrap(),
        )
        .unwrap();
    };
    write_no_hash_effect("0x1");
    let (w_json, i_json) = fetch_pair(app.clone()).await;
    assert_unified(
        &w_json,
        &i_json,
        "req-dismissed-no-hash",
        "dismissed",
        "completed",
        "Transaction confirmed (request was dismissed)",
        Some("confirmed"),
    );
    let backfilled = w_json["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["request_id"] == "req-dismissed-no-hash")
        .unwrap();
    assert_eq!(backfilled["transaction_hash"], hash_late);

    write_no_hash_effect("0x0");
    let (w_json, i_json) = fetch_pair(app).await;
    assert_unified(
        &w_json,
        &i_json,
        "req-dismissed-no-hash",
        "dismissed",
        "failed",
        "Transaction reverted (request was dismissed)",
        Some("reverted"),
    );
}

#[tokio::test]
async fn test_retired_stale_nonce_renders_expired_terminal_and_hides_recovery_intent() {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority(dir.path());
    let wallet_token =
        projection_launch_token_for_authority_context(dir.path(), WALLET_CAPSULE_ID, &authority);
    let inbox_token =
        projection_launch_token_for_authority_context(dir.path(), INBOX_CAPSULE_ID, &authority);
    let now = crate::auth::now_ts();
    let request_id = "req-retired-stale-nonce";
    let from_addr = "0x1111111111111111111111111111111111111111";
    let to_addr = "0x2222222222222222222222222222222222222222";
    let effect_id = format!("transaction-effect:sha256:{}", "d".repeat(64));
    let principal_id = authority.principal_id.clone();

    let provider = MockWalletProvider {
        challenges: TokioMutex::default(),
        bitcoin_challenges: TokioMutex::default(),
        accounts: TokioMutex::default(),
        approvals: TokioMutex::new(vec![json!({
            "request_id": request_id,
            "status": "completed",
            "intent": "transaction_intent",
            "capsule_id": WALLET_CAPSULE_ID,
            "requested_by_actor": WALLET_CAPSULE_ID,
            "resource": "elastos://chain/base-mainnet/broadcast_transaction",
            "reason": "Send 0.01 ETH",
            "account_id": format!("wallet:eip155:8453:{from_addr}"),
            "chain_namespace": "eip155:8453",
            "address": from_addr,
            "proof_type": "passkey",
            "payload_hash": format!("sha256:{}", "b".repeat(64)),
            "principal_id": principal_id,
            "session_id": authority.session_id,
            "created_at": now,
            "approved_at": now,
            "completed_at": now,
            "expires_at": now.saturating_add(600),
        })]),
        defaults: TokioMutex::default(),
        ..MockWalletProvider::default()
    };
    let (state, _) = wallet_test_state_with_recording_provider(dir.path(), provider).await;
    let app = gateway_router(state.clone());

    let store = json!({
        "schema": "elastos.runtime.transaction-effect-store/v2",
        "principal_id": principal_id,
        "effects": [{
            "schema": "elastos.runtime.transaction-effect/v1",
            "effect_id": effect_id,
            "source": "native_wallet",
            "authority": {
                "principal_id": principal_id,
                "session_id": authority.session_id,
                "grant_id": authority.grant_id,
                "actor": WALLET_CAPSULE_ID,
                "launch_id": "launch:retired-stale-nonce",
            },
            "request_sha256": "e".repeat(64),
            "request_binding": {
                "method": "wallet_send",
                "metadata": { "client_intent_id": "intent-retired-1" },
            },
            "approval_request_id": request_id,
            "wallet_request_sha256": format!("request:sha256:{}", "f".repeat(64)),
            "approval_expires_at": now.saturating_add(600),
            "approval_reason": "Send 0.01 ETH",
            "account_id": format!("wallet:eip155:8453:{from_addr}"),
            "address": from_addr,
            "chain_namespace": "eip155:8453",
            "network": "base-mainnet",
            "intent": { "to": to_addr, "value": "0x2386f26fc10000", "data": "0x" },
            "state": "indeterminate",
            "wallet_binding": {
                "kind": "managed_signed",
                "signed_transaction_sha256": format!("sha256:{}", "c".repeat(64)),
            },
            "wallet_transaction_hash": format!("0x{}", "a".repeat(64)),
            "stale_nonce_retired": true,
            "requested_audit_completed": true,
            "projection_completed": false,
            "completion_audit_completed": false,
            "created_at": now,
            "updated_at": now,
        }]
    });
    let localhost_root = crate::auth::principal_localhost_root(&principal_id);
    let uri = format!("{localhost_root}/.AppData/ElastOS/Runtime/transaction-effects-v2.json");
    let path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    crate::auth::write_principal_root_object(
        dir.path(),
        &principal_id,
        &localhost_root,
        &uri,
        &path,
        &serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    assert_eq!(
        gateway_transaction_effects::approval_effect_outcomes(&state, &principal_id)
            .get(request_id)
            .copied(),
        Some(("expired", "Superseded — no transaction executed")),
        "retired effect fixture must validate and load from disk"
    );

    let w = app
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
    assert_eq!(w.status(), StatusCode::OK);
    let w_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(w.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let w_entry = w_json["wallet_approvals"]["approval_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["request_id"] == request_id)
        .unwrap();
    assert_eq!(w_entry["effect_outcome"], "expired", "{w_entry}");
    assert_eq!(w_entry["decision_status"], "expired", "{w_entry}");
    assert_eq!(
        w_entry["history_outcome"],
        "Superseded — no transaction executed",
        "{w_entry}"
    );
    assert!(
        w_entry.get("client_intent_id").is_none_or(Value::is_null),
        "retired stale nonce must not expose client_intent_id: {w_entry}"
    );
    assert!(
        w_entry
            .get("resume_send_available")
            .is_none_or(Value::is_null),
        "retired stale nonce must not expose resume_send_available: {w_entry}"
    );

    let i = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/inbox/summary")
                .header("x-elastos-home-token", inbox_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(i.status(), StatusCode::OK);
    let i_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(i.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let hist_id = format!("wallet-approval-history:{request_id}");
    let i_entry = i_json["approval_history"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == hist_id)
        .unwrap();
    assert_eq!(i_entry["decision_status"], "expired", "{i_entry}");
    assert_eq!(
        i_entry["outcome"],
        "Superseded — no transaction executed",
        "{i_entry}"
    );
}
