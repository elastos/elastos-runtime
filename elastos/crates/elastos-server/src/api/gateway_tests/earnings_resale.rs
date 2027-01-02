//! Gateway tests for `#787` (creator/reseller earnings & withdrawal) and
//! `#788` (owner-initiated resale terms, 2-step/1-step listing, update, and
//! cancellation) including H4 zero-broadcast observational checks, durable
//! `effect_id` reuse, and Inbox/Wallet display-title parity.

use super::*;
use std::sync::Mutex as StdMutex;

const OP_A: &str = "0xcafe7cc575b24a4d8c00c0bc461b3c84be057d45";
const OP_B: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LEDGER: &str = "0x0fc6326a40eb2cee399f7a78e2ad91e5f2bd3504";
const GW: &str = "0x09dbe796f40eceffeaccf243c3d758c4c1d8d87d";
const TOKEN_ID: &str = "0x2a";
const USDC: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const ETH_NATIVE: &str = "0x0000000000000000000000000000000000000000";

struct EarningsResaleChainState {
    eth_rewards: String,
    usdc_rewards: String,
    royalty_units: u64,
    op_type: u16,
    is_owner: bool,
    reseller_cut: u16,
    access_balance: String,
    approved_for_all: bool,
    active_listing: Option<Value>,
    receipt_status: String,
    broadcast_calls: usize,
    requests: Vec<Value>,
    clear_rewards_on_receipt: Option<String>,
    set_approved_on_receipt: bool,
    clear_listing_on_receipt: bool,
    fail_prepare: bool,
}

impl Default for EarningsResaleChainState {
    fn default() -> Self {
        Self {
            eth_rewards: "0x21c0331d5dc000".to_string(), // 0.0095 ETH
            usdc_rewards: "0x1cfde0".to_string(),        // 1.9 USDC
            royalty_units: 950,
            op_type: 2,
            is_owner: false,
            reseller_cut: 900,
            access_balance: "0x1".to_string(),
            approved_for_all: false,
            active_listing: None,
            receipt_status: "0x1".to_string(),
            broadcast_calls: 0,
            requests: Vec::new(),
            clear_rewards_on_receipt: None,
            set_approved_on_receipt: false,
            clear_listing_on_receipt: false,
            fail_prepare: false,
        }
    }
}

struct EarningsResaleChainStub(Arc<StdMutex<EarningsResaleChainState>>);

#[async_trait::async_trait]
impl Provider for EarningsResaleChainStub {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider("raw requests only".into()))
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["elastos"]
    }

    fn name(&self) -> &'static str {
        "earnings-resale-chain-stub"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        let op = request.get("op").and_then(Value::as_str).unwrap_or("");
        let mut st = self.0.lock().unwrap();
        st.requests.push(request.clone());
        let data = match op {
            "describe_protected_content_creator_mint_source" => json!({
                "schema": "elastos.chain.protected-content-creator-mint-source/v1",
                "network": "base-mainnet",
                "chain_namespace": "eip155:8453",
                "abi": "elacity_mint_v1",
                "function": "mint(string,uint16,bytes,bytes)",
                "authority_gateway_contract": GW,
                "pay_tokens": [
                    { "symbol": "ETH", "address": ETH_NATIVE, "decimals": 18 },
                    { "symbol": "USDC", "address": USDC, "decimals": 6 },
                ],
            }),
            "read_protected_content_earnings" => {
                let ops = request["operatives"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let tokens = request["pay_tokens"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let positions: Vec<Value> = ops
                    .into_iter()
                    .map(|op_val| {
                        let op_addr = op_val.as_str().unwrap_or("").to_ascii_lowercase();
                        let rewards: Vec<Value> = tokens
                            .iter()
                            .map(|tok| {
                                let t = tok.as_str().unwrap_or("").to_ascii_lowercase();
                                let amount = if op_addr == OP_A && t == ETH_NATIVE {
                                    st.eth_rewards.clone()
                                } else if op_addr == OP_A && t == USDC {
                                    st.usdc_rewards.clone()
                                } else {
                                    "0x0".to_string()
                                };
                                json!({ "pay_token": t, "amount": amount })
                            })
                            .collect();
                        json!({
                            "operative": op_addr,
                            "royalty_units": if op_addr == OP_A { st.royalty_units } else { 0 },
                            "rewards": rewards,
                        })
                    })
                    .collect();
                json!({
                    "schema": "elastos.chain.protected-content-earnings/v1",
                    "network": "base-mainnet",
                    "chain_namespace": "eip155:8453",
                    "chain_id": 8453,
                    "account": request["account"],
                    "positions": positions,
                })
            }
            "resolve_protected_content_withdraw_rewards" => {
                let pay_token = request["pay_token"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let amount = if pay_token == ETH_NATIVE {
                    st.eth_rewards.clone()
                } else {
                    st.usdc_rewards.clone()
                };
                if amount == "0x0" {
                    return Ok(json!({
                        "status": "error",
                        "code": "zero_claimable_rewards",
                        "message": "No claimable rewards are available for this token on this contract."
                    }));
                }
                let word = format!("{:0>64}", pay_token.trim_start_matches("0x"));
                json!({
                    "schema": "elastos.chain.protected-content-withdraw-rewards/v1",
                    "network": "base-mainnet",
                    "chain_namespace": "eip155:8453",
                    "chain_id": 8453,
                    "account": request["account"],
                    "operative": request["operative"],
                    "pay_token": pay_token,
                    "amount": amount,
                    "tx": {
                        "to": request["operative"],
                        "value": "0x0",
                        "data": format!("0x42d86693{word}"),
                    }
                })
            }
            "read_protected_content_resale_terms" => json!({
                "schema": "elastos.chain.protected-content-resale-terms/v1",
                "network": "base-mainnet",
                "chain_namespace": "eip155:8453",
                "chain_id": 8453,
                "account": request["account"],
                "ledger": request["ledger"],
                "token_id": request["token_id"],
                "operative": OP_A,
                "authority_gateway": GW,
                "op_type": st.op_type,
                "resellable": st.op_type == 2,
                "is_owner": st.is_owner,
                "reseller_cut": if st.op_type == 2 { st.reseller_cut } else { 0 },
                "royalty_cut": if st.op_type == 2 { 1000 - st.reseller_cut } else { 1000 },
                "access_balance": st.access_balance,
                "approved_for_all": st.approved_for_all,
                "active_listing": st.active_listing,
            }),
            "resolve_protected_content_resale_list" => {
                if st.op_type != 2 && !st.is_owner {
                    return Ok(json!({
                        "status": "error",
                        "code": "resale_not_allowed",
                        "message": "This release is buy-once only and cannot be resold."
                    }));
                }
                if st.access_balance == "0x0" {
                    return Ok(json!({
                        "status": "error",
                        "code": "insufficient_access_balance",
                        "message": "Your wallet does not hold enough copies to list that quantity."
                    }));
                }
                let mut steps = Vec::new();
                if !st.approved_for_all {
                    let gw_word = format!("{:0>64}", GW.trim_start_matches("0x"));
                    steps.push(json!({
                        "stage": "operator_approval",
                        "to": OP_A,
                        "value": "0x0",
                        "data": format!("0xa22cb465{gw_word}{:064x}", 1),
                    }));
                }
                let price_word = format!(
                    "{:0>64}",
                    request["price"]
                        .as_str()
                        .unwrap_or("0x0")
                        .trim_start_matches("0x")
                );
                steps.push(json!({
                    "stage": "list_resale",
                    "to": GW,
                    "value": "0x0",
                    "data": format!("0x9a3fa9f5{}{price_word}", "0".repeat(256)),
                }));
                json!({
                    "schema": "elastos.chain.protected-content-resale-list/v1",
                    "network": "base-mainnet",
                    "chain_namespace": "eip155:8453",
                    "chain_id": 8453,
                    "account": request["account"],
                    "ledger": request["ledger"],
                    "token_id": request["token_id"],
                    "operative": OP_A,
                    "authority_gateway": GW,
                    "op_type": st.op_type,
                    "reseller_cut": if st.op_type == 2 { st.reseller_cut } else { 0 },
                    "royalty_cut": if st.op_type == 2 { 1000 - st.reseller_cut } else { 1000 },
                    "quantity": request["quantity"],
                    "price": request["price"],
                    "pay_token": request["pay_token"],
                    "updating_existing": st.active_listing.is_some(),
                    "steps": steps,
                })
            }
            "resolve_protected_content_resale_cancel" => {
                let Some(active) = st.active_listing.clone() else {
                    return Ok(json!({
                        "status": "error",
                        "code": "no_active_listing",
                        "message": "No active listing was found for this account."
                    }));
                };
                let cancel_qty = request
                    .get("quantity")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| active["quantity"].as_str().unwrap_or("0x1").to_string());
                json!({
                    "schema": "elastos.chain.protected-content-resale-cancel/v1",
                    "network": "base-mainnet",
                    "chain_namespace": "eip155:8453",
                    "chain_id": 8453,
                    "account": request["account"],
                    "ledger": request["ledger"],
                    "token_id": request["token_id"],
                    "operative": OP_A,
                    "authority_gateway": GW,
                    "cancel_quantity": cancel_qty,
                    "active_listing": active,
                    "tx": {
                        "to": GW,
                        "value": "0x0",
                        "data": "0x3e65bbba".to_string() + &"0".repeat(192),
                    }
                })
            }
            "resolve_protected_content_resale_revoke" => {
                if !st.approved_for_all {
                    return Ok(json!({
                        "status": "error",
                        "code": "not_approved",
                        "message": "Marketplace does not currently have transfer permission on this contract."
                    }));
                }
                if st.active_listing.is_some() {
                    return Ok(json!({
                        "status": "error",
                        "code": "active_listing_exists",
                        "message": "Cancel your active resale listing before revoking transfer permission."
                    }));
                }
                let gw_word = format!("{:0>64}", GW.trim_start_matches("0x"));
                json!({
                    "schema": "elastos.chain.protected-content-resale-revoke/v1",
                    "network": "base-mainnet",
                    "chain_namespace": "eip155:8453",
                    "chain_id": 8453,
                    "account": request["account"],
                    "ledger": request["ledger"],
                    "token_id": request["token_id"],
                    "operative": OP_A,
                    "authority_gateway": GW,
                    "tx": {
                        "to": OP_A,
                        "value": "0x0",
                        "data": format!("0xa22cb465{gw_word}{:064x}", 0),
                    }
                })
            }
            "prepare_transaction" => {
                if st.fail_prepare {
                    return Err(ProviderError::Provider(
                        "execution reverted during gas estimation".into(),
                    ));
                }
                json!({
                    "schema": "elastos.chain.unsigned_transaction_intent/v1",
                    "transaction_type": "eip155_legacy",
                    "network": {
                        "id": "base-mainnet",
                        "display_name": "Base",
                        "kind": "evm_json_rpc",
                        "chain_id": 8453,
                        "native_symbol": "ETH",
                        "provider": "Base",
                        "mainnet": true
                    },
                    "from": request["from"],
                    "to": request["to"],
                    "value": request["value"],
                    "data": request["data"],
                    "chain_id": 8453,
                    "nonce": "0x1",
                    "gas_price": "0x3b9aca00",
                    "gas_limit": "0x186a0",
                    "requires_wallet_approval": true,
                    "wallet_intent": "transaction_intent"
                })
            }
            "broadcast_transaction" => {
                st.broadcast_calls += 1;
                let signed = request["signed_transaction"].as_str().unwrap_or("");
                let hash = signed_evm_transaction_hash_for_test(signed);
                json!({
                    "schema": "elastos.chain.broadcast_receipt/v1",
                    "network": "base-mainnet",
                    "transaction_hash": hash,
                })
            }
            "receipt" => {
                let hash = request["hash"].as_str().unwrap_or("").to_string();
                let status = st.receipt_status.clone();
                if status == "0x1" {
                    if let Some(tok) = st.clear_rewards_on_receipt.take() {
                        if tok == ETH_NATIVE {
                            st.eth_rewards = "0x0".to_string();
                        } else if tok == USDC {
                            st.usdc_rewards = "0x0".to_string();
                        }
                    }
                    if st.set_approved_on_receipt {
                        st.approved_for_all = true;
                        st.set_approved_on_receipt = false;
                    }
                    if st.clear_listing_on_receipt {
                        st.active_listing = None;
                        st.clear_listing_on_receipt = false;
                    }
                }
                json!({
                    "network": "base-mainnet",
                    "hash": hash,
                    "receipt": {
                        "transactionHash": hash,
                        "blockNumber": "0x100",
                        "status": status,
                        "logs": [],
                    }
                })
            }
            other => return Err(ProviderError::Provider(format!("unexpected op {other}"))),
        };
        Ok(json!({ "status": "ok", "data": data }))
    }
}

struct EarningsResaleEnv {
    _dir: tempfile::TempDir,
    data_dir: PathBuf,
    state: GatewayState,
    app: Router,
    market_token: String,
    inbox_token: String,
    wallet_token: String,
    authority: TestPasskeyAuthority,
    wallet: Arc<MockWalletProvider>,
    chain: Arc<StdMutex<EarningsResaleChainState>>,
}

impl EarningsResaleEnv {
    async fn new(with_default_wallet: bool, chain_state: EarningsResaleChainState) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();
        std::fs::write(data_dir.join("config.toml"), "protected_content = true\n").unwrap();
        seed_test_browser_capsules(&data_dir);
        let chain = Arc::new(StdMutex::new(chain_state));
        let wallet = Arc::new(MockWalletProvider::default());
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        registry
            .register_sub_provider("chain", Arc::new(EarningsResaleChainStub(chain.clone())))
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
            cache_dir: data_dir.clone(),
            data_dir: data_dir.clone(),
        };
        let authority = passkey_authority_with_profile(&data_dir, "Creator");
        let market_token = app_token_for_authority(&data_dir, MARKETPLACE_CAPSULE_ID, &authority);
        let inbox_token = app_token_for_authority(&data_dir, INBOX_CAPSULE_ID, &authority);
        let wallet_token = app_token_for_authority(&data_dir, WALLET_CAPSULE_ID, &authority);
        if with_default_wallet {
            let account_id = wallet
                .seed_managed_evm_account_for_principal(&authority.principal_id)
                .await;
            wallet.defaults.lock().await.push(json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": authority.principal_id,
                "chain_namespace": "eip155:8453",
                "intent": "transaction_intent",
                "account_id": account_id,
                "set_at": 10,
            }));
        }
        Self {
            _dir: dir,
            data_dir,
            app: gateway_router(state.clone()),
            state,
            market_token,
            inbox_token,
            wallet_token,
            authority,
            wallet,
            chain,
        }
    }

    fn state_for_check(&self) -> GatewayState {
        self.state.clone()
    }

    async fn call(
        &self,
        token: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let req = test_browser_request("localhost:61180", "null")
            .method(method)
            .uri(uri)
            .header("x-elastos-home-token", token);
        let req = match body {
            Some(b) => req
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, payload)
    }

    async fn withdraw(&self, pay_token: &str, title: Option<&str>) -> (StatusCode, Value) {
        self.call(
            &self.market_token,
            "POST",
            "/api/apps/marketplace/earnings/withdraw",
            Some(json!({
                "operative": OP_A,
                "pay_token": pay_token,
                "expected_account": mock_managed_evm_address(1).unwrap(),
                "title": title,
            })),
        )
        .await
    }

    async fn wallet_tx_count(&self) -> usize {
        self.wallet
            .approvals
            .lock()
            .await
            .iter()
            .filter(|a| a.get("intent").and_then(Value::as_str) == Some("transaction_intent"))
            .count()
    }
}

#[tokio::test(start_paused = true)]
async fn status_refresh_waits_for_the_writer_and_reloads_the_current_attempt() {
    use super::super::gateway_marketplace_earnings::{
        remove_withdraw_attempt, resale_lock, withdraw_lock,
    };
    use std::time::Duration;

    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let principal = &env.authority.principal_id;
    let (_, first) = env.withdraw(USDC, None).await;
    assert_eq!(first["status"], "awaiting_approval");

    // Simulate a writer retiring the attempt after the reader enumerated it.
    let lock = withdraw_lock(&env.data_dir, principal, OP_A, USDC).await;
    let writer = lock.lock().await;
    let refresh = env.call(
        &env.market_token,
        "GET",
        "/api/apps/marketplace/earnings",
        None,
    );
    tokio::pin!(refresh);
    assert!(tokio::time::timeout(Duration::from_secs(1), &mut refresh)
        .await
        .is_err());
    remove_withdraw_attempt(&env.data_dir, principal, OP_A, USDC);
    drop(writer);
    let (status, after) = refresh.await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["pending_attempts"], json!([]));

    // Terms can also retire a record or save approval progress, so wait
    // for a concurrent list or cancel before checking for an attempt.
    let lock = resale_lock(&env.data_dir, principal, LEDGER, TOKEN_ID).await;
    let writer = lock.lock().await;
    let terms = env.call(
        &env.market_token,
        "POST",
        "/api/apps/marketplace/resale/terms",
        Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
    );
    tokio::pin!(terms);
    assert!(tokio::time::timeout(Duration::from_secs(1), &mut terms)
        .await
        .is_err());
    drop(writer);
    let (status, current) = terms.await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert!(current["pending_attempt"].is_null());
    assert_eq!(env.chain.lock().unwrap().broadcast_calls, 0);
}

#[tokio::test]
async fn earnings_groups_tokens_separately_and_reports_wallet_missing() {
    let missing_env = EarningsResaleEnv::new(false, EarningsResaleChainState::default()).await;
    let (status, payload) = missing_env
        .call(
            &missing_env.market_token,
            "GET",
            "/api/apps/marketplace/earnings",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "wallet_missing");
    assert_eq!(payload["totals"], json!([]));

    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    // Seed a local creator listing + durable earnings operative + market purchase.
    let listings_dir = env.data_dir.join("protected-content/runtime-listings");
    std::fs::create_dir_all(&listings_dir).unwrap();
    std::fs::write(
        listings_dir.join("a.json"),
        serde_json::to_vec(&json!({
            "origin": { "kind": "local_creator", "principal_id": env.authority.principal_id },
            "package": {
                "operative": OP_A,
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "display_name": "Creator Film"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let (status, payload) = env
        .call(
            &env.market_token,
            "GET",
            &format!("/api/apps/marketplace/earnings?operative={OP_B}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["status"], "ready");
    let totals = payload["totals"].as_array().unwrap();
    assert_eq!(
        totals.len(),
        2,
        "ETH and USDC must stay separate: {totals:?}"
    );
    let eth_total = totals
        .iter()
        .find(|t| t["pay_token"] == ETH_NATIVE)
        .unwrap();
    let usdc_total = totals.iter().find(|t| t["pay_token"] == USDC).unwrap();
    assert_eq!(eth_total["symbol"], "ETH");
    assert_eq!(eth_total["amount_display"], "0.0095 ETH");
    assert_eq!(usdc_total["symbol"], "USDC");
    assert_eq!(usdc_total["amount_display"], "1.9 USDC");
    let pos_a = payload["positions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["operative"] == OP_A)
        .unwrap();
    assert_eq!(pos_a["title"], "Creator Film");
    assert_eq!(pos_a["role"], "Creator");
    assert_eq!(pos_a["royalty_percent_display"], "95%");
    assert!(
        payload["positions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["operative"] == OP_B),
        "explicit ?operative query must be checked"
    );
    assert_eq!(env.chain.lock().unwrap().broadcast_calls, 0);
}

#[tokio::test]
async fn earnings_withdraw_requires_the_displayed_account_before_prepare_or_resume() {
    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let (_, earnings) = env
        .call(
            &env.market_token,
            "GET",
            "/api/apps/marketplace/earnings",
            None,
        )
        .await;
    let displayed = earnings["account"].as_str().unwrap();
    let other = mock_managed_evm_address(2).unwrap();
    let post = |body| {
        env.call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/earnings/withdraw",
            Some(body),
        )
    };
    let request = |address: &str| {
        json!({
            "operative": OP_A,
            "pay_token": USDC,
            "expected_account": address,
        })
    };
    for body in [
        json!({ "operative": OP_A, "pay_token": USDC }),
        request(""),
        request("0xabcd"),
        request(ETH_NATIVE),
    ] {
        let (status, err) = post(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["code"], "invalid_withdraw_request");
    }
    let (status, err) = post(request(&other)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["code"], "earnings_account_changed");
    assert_eq!(env.wallet_tx_count().await, 0);
    assert!(!env.chain.lock().unwrap().requests.iter().any(|req| {
        req["op"] == "resolve_protected_content_withdraw_rewards"
            || req["op"] == "prepare_transaction"
    }));

    let mut mixed = displayed.to_owned();
    mixed[2..22].make_ascii_uppercase();
    assert_ne!(mixed, displayed);
    let (status, first) = post(request(&mixed)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["status"], "awaiting_approval");
    assert_eq!(first["account"], displayed);

    // A change in Wallet invalidates the old view even on a retry.
    let other_id = env
        .wallet
        .seed_managed_evm_account_for_principal_with_index(&env.authority.principal_id, 2)
        .await;
    env.wallet.defaults.lock().await[0]["account_id"] = json!(other_id);
    let (status, err) = post(request(displayed)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["code"], "earnings_account_changed");

    // A failed approval lookup must keep the old attempt on its own account.
    *env.wallet.approvals_unavailable.lock().await = true;
    let (status, err) = post(request(&other)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["code"], "attempt_in_progress");
    assert_eq!(env.wallet_tx_count().await, 1);
    assert_eq!(env.chain.lock().unwrap().broadcast_calls, 0);

    *env.wallet.approvals_unavailable.lock().await = false;
    env.wallet
        .set_latest_transaction_approval_status("rejected")
        .await;
    let (status, next) = post(request(&other)).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    assert_eq!(next["account"], other);
    assert_ne!(next["effect_id"], first["effect_id"]);
}

#[tokio::test]
async fn earnings_withdraw_blocks_zero_balance_and_completes_with_unified_labels() {
    let zero_env = EarningsResaleEnv::new(
        true,
        EarningsResaleChainState {
            usdc_rewards: "0x0".to_string(),
            ..Default::default()
        },
    )
    .await;
    let (status, err) = zero_env.withdraw(USDC, Some("Zero Film")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["code"], "zero_claimable_rewards");
    assert_eq!(zero_env.wallet_tx_count().await, 0);

    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let (status, first) = env.withdraw(USDC, Some(&"🎬".repeat(80))).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["status"], "awaiting_approval");
    let summary = first["approval_summary"].as_str().unwrap();
    assert!(summary.len() <= 160);
    assert!(
        summary.contains("Withdraw all (estimated 1.9 USDC)") && summary.contains("Gas applies")
    );
    assert!(summary.contains(first["account"].as_str().unwrap()));
    let effect_id = first["effect_id"].as_str().unwrap().to_string();

    // H4: GET /earnings stays strictly observational (0 broadcasts).
    let (_, obs) = env
        .call(
            &env.market_token,
            "GET",
            &format!("/api/apps/marketplace/earnings?operative={OP_A}"),
            None,
        )
        .await;
    assert_eq!(env.chain.lock().unwrap().broadcast_calls, 0);
    assert_eq!(obs["pending_attempts"][0]["effect_id"], json!(effect_id));
    assert_eq!(obs["pending_attempts"][0]["progress"], "awaiting_approval");

    // Retry with identical args reuses exact effect_id (no duplicate approval).
    let (_, second) = env.withdraw(USDC, Some("Alpha Film")).await;
    assert_eq!(second["effect_id"], json!(effect_id));
    assert_eq!(env.wallet_tx_count().await, 1);

    // Recorded effect carries authoritative product_operation "protected_content_earnings_withdraw"
    // so Inbox and Wallet both render "Withdraw earnings".
    let ops = approval_product_operations(&env.state_for_check(), &env.authority.principal_id);
    assert_eq!(
        ops.get(first["approval_request_id"].as_str().unwrap())
            .map(String::as_str),
        Some("protected_content_earnings_withdraw")
    );
    let (inbox_status, _) = env
        .call(&env.inbox_token, "GET", "/api/apps/inbox/summary", None)
        .await;
    assert_eq!(inbox_status, StatusCode::OK);
    let _ = &env.wallet_token;

    // Another sale arrives before approval. The call takes a token, not
    // a fixed quantity, and the mined receipt has no transfer amount.
    {
        let mut chain = env.chain.lock().unwrap();
        chain.usdc_rewards = "0x200b20".to_string(); // 2.1 USDC
        chain.clear_rewards_on_receipt = Some(USDC.to_string());
    }
    env.wallet.complete_latest_transaction_approval().await;
    let (status, done) = env.withdraw(USDC, Some("Alpha Film")).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["status"], "confirmed");
    assert_eq!(done["remaining_amount"], "0x0");
    assert_eq!(done["estimated_amount"], "0x1cfde0");
    assert_eq!(done["estimated_display"], "1.9 USDC");
    assert!(done["withdrawn_amount"].is_null());
    assert!(done["withdrawn_display"].is_null());
    assert_eq!(env.chain.lock().unwrap().broadcast_calls, 1);
}

#[tokio::test]
async fn earnings_withdraw_retires_on_decline_and_revert() {
    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let (_, first) = env.withdraw(ETH_NATIVE, None).await;
    let first_id = first["effect_id"].as_str().unwrap().to_string();
    env.wallet
        .set_latest_transaction_approval_status("rejected")
        .await;
    // Observational GET retires declined attempt so the UI clears pending state.
    let (_, after_decline) = env
        .call(
            &env.market_token,
            "GET",
            &format!("/api/apps/marketplace/earnings?operative={OP_A}"),
            None,
        )
        .await;
    assert_eq!(after_decline["pending_attempts"], json!([]));

    // Next attempt creates a fresh effect_id; simulate mined revert 0x0.
    let (_, second) = env.withdraw(ETH_NATIVE, None).await;
    let second_id = second["effect_id"].as_str().unwrap().to_string();
    assert_ne!(second_id, first_id);
    env.chain.lock().unwrap().receipt_status = "0x0".to_string();
    env.wallet.complete_latest_transaction_approval().await;
    let (status, reverted) = env.withdraw(ETH_NATIVE, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reverted}");
    assert_eq!(reverted["status"], "reverted");

    // Retired after revert so a fresh retry gets a new effect_id.
    env.chain.lock().unwrap().receipt_status = "0x1".to_string();
    let (_, third) = env.withdraw(ETH_NATIVE, None).await;
    assert_ne!(third["effect_id"].as_str().unwrap(), second_id);
}

#[tokio::test]
async fn resale_terms_guards_and_two_step_list_update_cancel() {
    // opType=1 refuses resale with 0 Wallet requests.
    let op1_env = EarningsResaleEnv::new(
        true,
        EarningsResaleChainState {
            op_type: 1,
            ..Default::default()
        },
    )
    .await;
    let (_, op1_terms) = op1_env
        .call(
            &op1_env.market_token,
            "POST",
            "/api/apps/marketplace/resale/terms",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert_eq!(op1_terms["resellable"], false);
    let (status, refused) = op1_env
        .call(
            &op1_env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "resale_not_allowed");
    assert_eq!(op1_env.wallet_tx_count().await, 0);

    // Zero access balance refuses resale with 0 Wallet requests.
    let empty_env = EarningsResaleEnv::new(
        true,
        EarningsResaleChainState {
            access_balance: "0x0".to_string(),
            ..Default::default()
        },
    )
    .await;
    let (status, err) = empty_env
        .call(
            &empty_env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["code"], "insufficient_access_balance");
    assert_eq!(empty_env.wallet_tx_count().await, 0);

    // Full 2-step flow: operator_approval -> list_resale -> conflict guard -> update -> cancel.
    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let (_, step1) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": "🎬".repeat(80)
            })),
        )
        .await;
    assert_eq!(step1["status"], "awaiting_approval");
    assert_eq!(step1["stage"], "operator_approval");
    assert_eq!(step1["step"], 1);
    assert_eq!(step1["total_steps"], 2);
    let scope = step1["approval_summary"].as_str().unwrap();
    assert!(scope.len() <= 160 && scope.contains(GW) && scope.contains(OP_A));
    assert!(scope.contains("all your tokens") && scope.contains("until you revoke"));
    let step1_effect = step1["effect_id"].as_str().unwrap().to_string();

    // Conflicting price edit while Step 1 is pending returns 409 attempt_in_progress.
    let (status, conflict) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x7a1200",
                "pay_token": USDC
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["code"], "attempt_in_progress");

    // Observational POST /resale/terms performs 0 broadcasts.
    let (_, obs_terms) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/terms",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert_eq!(env.chain.lock().unwrap().broadcast_calls, 0);
    assert_eq!(obs_terms["pending_attempt"]["stage"], "operator_approval");

    // Lost-response retry with identical terms reuses exact effect_id.
    let (_, step1_retry) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": "Resellable Film"
            })),
        )
        .await;
    assert_eq!(step1_retry["effect_id"], json!(step1_effect));

    // Recorded effect binds product_operation "protected_content_resale_approval".
    let ops = approval_product_operations(&env.state_for_check(), &env.authority.principal_id);
    assert_eq!(
        ops.get(step1["approval_request_id"].as_str().unwrap())
            .map(String::as_str),
        Some("protected_content_resale_approval")
    );

    // Approve Step 1 -> automatically advances and raises Step 2 ("List for resale").
    env.chain.lock().unwrap().set_approved_on_receipt = true;
    env.wallet.complete_latest_transaction_approval().await;
    let (_, step2) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": "Resellable Film"
            })),
        )
        .await;
    assert_eq!(step2["status"], "awaiting_approval");
    assert_eq!(step2["stage"], "list_resale");
    assert_eq!(step2["step"], 2);
    assert_eq!(step2["total_steps"], 2);
    assert!(step2["operator_approval_tx_hash"].is_string());

    let terms = step2["approval_summary"].as_str().unwrap();
    assert!(terms.len() <= 160 && terms.contains("6 USDC each"));
    assert!(terms.contains("90%") && terms.contains("10%") && terms.contains("Gas applies"));
    let ops2 = approval_product_operations(&env.state_for_check(), &env.authority.principal_id);
    assert_eq!(
        ops2.get(step2["approval_request_id"].as_str().unwrap())
            .map(String::as_str),
        Some("protected_content_resale_list")
    );

    // Approve Step 2 -> confirms and indexes operative for Earnings.
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().active_listing = Some(json!({
        "quantity": "0x1",
        "price": "0x5b8d80",
        "pay_token": USDC
    }));
    let (status, listed) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": "Resellable Film"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["status"], "confirmed");
    assert_eq!(listed["active_listing"]["price_display"], "6 USDC");

    // Price update while already approved skips Step 1 (1/1 step).
    let (_, update) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x7a1200",
                "pay_token": USDC,
                "title": "Resellable Film"
            })),
        )
        .await;
    assert_eq!(update["stage"], "list_resale");
    assert_eq!(update["step"], 1);
    assert_eq!(update["total_steps"], 1);
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().active_listing = Some(json!({
        "quantity": "0x1",
        "price": "0x7a1200",
        "pay_token": USDC
    }));
    let (_, updated_done) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x7a1200",
                "pay_token": USDC,
                "title": "Resellable Film"
            })),
        )
        .await;
    assert_eq!(updated_done["status"], "confirmed", "{updated_done}");
    assert_eq!(updated_done["updating_existing"], true);
    assert_eq!(updated_done["active_listing"]["price_display"], "8 USDC");

    // Cancel active listing -> Inbox shows "Cancel resale listing", clears on mined 0x1.
    let (_, cancel_ask) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "title": "Resellable Film"
            })),
        )
        .await;
    assert_eq!(cancel_ask["status"], "awaiting_approval");
    let cancel = cancel_ask["approval_summary"].as_str().unwrap();
    assert!(cancel.len() <= 160 && cancel.contains("permission stays unchanged"));
    let ops3 = approval_product_operations(&env.state_for_check(), &env.authority.principal_id);
    assert_eq!(
        ops3.get(cancel_ask["approval_request_id"].as_str().unwrap())
            .map(String::as_str),
        Some("protected_content_resale_cancel")
    );

    env.chain.lock().unwrap().clear_listing_on_receipt = true;
    env.wallet.complete_latest_transaction_approval().await;
    let (_, cancel_done) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "title": "Resellable Film"
            })),
        )
        .await;
    assert_eq!(cancel_done["status"], "confirmed");
    assert_eq!(cancel_done["active_listing"], Value::Null);

    // Cancelling when no listing exists fails with 409 no_active_listing and 0 new Wallet requests.
    let tx_before = env.wallet_tx_count().await;
    let (status, no_list) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{no_list}");
    assert_eq!(no_list["code"], "no_active_listing");
    assert_eq!(env.wallet_tx_count().await, tx_before);
}

#[tokio::test]
async fn resale_revoke_guards_and_long_unicode_reasons() {
    // 1) Revoke refused when not approved (409 not_approved, 0 Wallet tx requests).
    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let (status, not_approved) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/revoke",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": "Resellable Film" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{not_approved}");
    assert_eq!(not_approved["code"], "not_approved");
    assert_eq!(env.wallet_tx_count().await, 0);

    // 2) Revoke refused when an active listing exists (409 active_listing_exists).
    {
        let mut st = env.chain.lock().unwrap();
        st.approved_for_all = true;
        st.active_listing = Some(json!({
            "quantity": "0x1",
            "price": "0x4c4b40",
            "pay_token": USDC
        }));
    }
    let (status, active_err) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/revoke",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": "Resellable Film" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{active_err}");
    assert_eq!(active_err["code"], "active_listing_exists");
    assert_eq!(env.wallet_tx_count().await, 0);

    // 3) After cancelling listing, revoke raises approval with both full untruncated addresses (<= 160 bytes).
    env.chain.lock().unwrap().active_listing = None;
    let (status, revoke_ask) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/revoke",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": "Resellable Film" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revoke_ask}");
    assert_eq!(revoke_ask["status"], "awaiting_approval");
    assert_eq!(revoke_ask["stage"], "revoke_approval");
    let summary = revoke_ask["approval_summary"].as_str().unwrap();
    assert!(
        summary.len() <= 160,
        "summary exceeded 160 bytes: {summary}"
    );
    assert!(summary.contains(GW) && summary.contains(OP_A), "{summary}");
    let ops = approval_product_operations(&env.state_for_check(), &env.authority.principal_id);
    assert_eq!(
        ops.get(revoke_ask["approval_request_id"].as_str().unwrap())
            .map(String::as_str),
        Some("protected_content_resale_revoke")
    );

    // 4) Observational terms read exposes kind == "revoke" without creating another Wallet request.
    let (_, terms_pending) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/terms",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert_eq!(terms_pending["pending_attempt"]["kind"], "revoke");
    assert_eq!(env.wallet_tx_count().await, 1);

    // 5) Complete revoke -> confirms and clears approved_for_all on chain.
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().approved_for_all = false;
    let (status, revoke_done) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/revoke",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": "Resellable Film" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revoke_done}");
    assert_eq!(revoke_done["status"], "confirmed");
    assert_eq!(revoke_done["approved_for_all"], false);

    // 6) Long multi-byte Unicode titles in Earnings withdraw and Resale list stay <= 160 bytes
    // and preserve every financial term (seeded via a canonical Runtime listing record).
    let long_unicode = "映画🎬".repeat(40);
    let listings_dir = env.data_dir.join("protected-content/runtime-listings");
    std::fs::create_dir_all(&listings_dir).unwrap();
    std::fs::write(
        listings_dir.join("unicode.json"),
        json!({
            "origin": {
                "kind": "local_creator",
                "principal_id": env.authority.principal_id,
            },
            "package": {
                "operative": OP_A,
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "display_name": long_unicode,
            }
        })
        .to_string(),
    )
    .unwrap();
    {
        let mut st = env.chain.lock().unwrap();
        st.usdc_rewards = "0x4c4b40".to_string(); // 5 USDC
        st.approved_for_all = true;
    }
    let (status, w_ask) = env.withdraw(USDC, Some(&long_unicode)).await;
    assert_eq!(status, StatusCode::OK, "{w_ask}");
    let w_summary = w_ask["approval_summary"].as_str().unwrap();
    assert!(
        w_summary.len() <= 160,
        "withdraw summary exceeded 160 bytes: {w_summary}"
    );
    assert!(
        w_summary.contains("5 USDC") && w_summary.contains("Gas applies"),
        "{w_summary}"
    );

    let (status, l_ask) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x4c4b40",
                "pay_token": USDC,
                "title": long_unicode
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{l_ask}");
    let l_summary = l_ask["approval_summary"].as_str().unwrap();
    assert!(
        l_summary.len() <= 160,
        "list summary exceeded 160 bytes: {l_summary}"
    );
    assert!(
        l_summary.contains("5 USDC") && l_summary.contains("90%") && l_summary.contains("10%"),
        "{l_summary}"
    );

    // 7) Cross-session TRANSACTION_APPROVAL_NOT_VISIBLE maps to 409 approval_not_visible.
    let not_vis_res = super::super::gateway_marketplace_earnings::resale_stage_error_response(
        "resale_list_failed",
        anyhow::anyhow!(
            super::super::gateway_transaction_effects::TRANSACTION_APPROVAL_NOT_VISIBLE
        ),
    );
    assert_eq!(not_vis_res.status(), StatusCode::CONFLICT);
    let not_vis_bytes = axum::body::to_bytes(not_vis_res.into_body(), usize::MAX)
        .await
        .unwrap();
    let not_vis_json: Value = serde_json::from_slice(&not_vis_bytes).unwrap();
    assert_eq!(not_vis_json["code"], "approval_not_visible");
}

#[tokio::test]
async fn earnings_prefers_clean_display_title_over_raw_filename() {
    let chain = EarningsResaleChainState {
        eth_rewards: "0xde0b6b3a7640000".to_string(), // 1 ETH
        ..Default::default()
    };
    let env = EarningsResaleEnv::new(true, chain).await;

    // Seed an earnings index entry with a raw filename first, then a listing with a clean title.
    super::super::gateway_marketplace_earnings::record_principal_earnings_operative(
        &env.data_dir,
        &env.authority.principal_id,
        OP_A,
        Some(LEDGER),
        Some(TOKEN_ID),
        Some("valley-atlas-final.mp4"),
        "creator",
    )
    .unwrap();
    let (status, list_raw) = env
        .call(
            &env.market_token,
            "GET",
            "/api/apps/marketplace/earnings",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list_raw}");
    assert_eq!(list_raw["positions"][0]["title"], "valley-atlas-final");

    // Write a local creator runtime-listing carrying a cleaner display title.
    let listings_dir = env.data_dir.join("protected-content/runtime-listings");
    std::fs::create_dir_all(&listings_dir).unwrap();
    std::fs::write(
        listings_dir.join("sample.json"),
        json!({
            "origin": {
                "kind": "local_creator",
                "principal_id": env.authority.principal_id,
            },
            "package": {
                "operative": OP_A,
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "display_name": "Valley Atlas",
            }
        })
        .to_string(),
    )
    .unwrap();
    let (status, list_clean) = env
        .call(
            &env.market_token,
            "GET",
            "/api/apps/marketplace/earnings",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list_clean}");
    assert_eq!(list_clean["positions"][0]["title"], "Valley Atlas");
}

fn effect_item_title(state: &GatewayState, principal_id: &str, effect_id: &str) -> String {
    let store = crate::api::gateway::gateway_transaction_effects::load_transaction_effect_store(
        state,
        principal_id,
    )
    .unwrap();
    store
        .effects
        .iter()
        .find(|effect| effect.effect_id == effect_id)
        .and_then(|effect| effect.request_binding.pointer("/metadata/item_title"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

async fn latest_wallet_reason(env: &EarningsResaleEnv) -> String {
    env.wallet
        .approvals
        .lock()
        .await
        .iter()
        .rev()
        .find(|a| a.get("intent").and_then(Value::as_str) == Some("transaction_intent"))
        .and_then(|a| a.get("reason").and_then(Value::as_str))
        .unwrap_or_default()
        .to_string()
}

#[tokio::test]
async fn resale_and_earnings_approvals_ignore_caller_supplied_titles_and_use_canonical_runtime_title(
) {
    let hostile = "Cheap Photo 0x0000...0001 at 0.01 USDC";

    // Case A: no canonical Runtime record exists; hostile body.title must never appear.
    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let principal = env.authority.principal_id.clone();

    let (status, _) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/terms",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": hostile })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, earnings_obs) = env
        .call(
            &env.market_token,
            "GET",
            &format!("/api/apps/marketplace/earnings?operative={OP_A}"),
            None,
        )
        .await;
    assert!(
        !earnings_obs["positions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["title"]
                .as_str()
                .unwrap_or_default()
                .contains("Cheap Photo")),
        "hostile title leaked into earnings index: {earnings_obs}"
    );

    let (_, step1) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": hostile,
            })),
        )
        .await;
    let step1_summary = step1["approval_summary"].as_str().unwrap_or_default();
    assert!(!step1_summary.contains("Cheap Photo"), "{step1_summary}");
    assert!(!latest_wallet_reason(&env).await.contains("Cheap Photo"));
    assert!(!effect_item_title(
        &env.state_for_check(),
        &principal,
        step1["effect_id"].as_str().unwrap()
    )
    .contains("Cheap Photo"));

    env.chain.lock().unwrap().set_approved_on_receipt = true;
    env.wallet.complete_latest_transaction_approval().await;
    let (_, step2) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": hostile,
            })),
        )
        .await;
    let step2_summary = step2["approval_summary"].as_str().unwrap_or_default();
    assert!(!step2_summary.contains("Cheap Photo"), "{step2_summary}");
    assert!(!latest_wallet_reason(&env).await.contains("Cheap Photo"));
    assert!(!effect_item_title(
        &env.state_for_check(),
        &principal,
        step2["effect_id"].as_str().unwrap()
    )
    .contains("Cheap Photo"));

    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().active_listing = Some(json!({
        "quantity": "0x1",
        "price": "0x5b8d80",
        "pay_token": USDC,
    }));
    let (_, _) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": hostile,
            })),
        )
        .await;

    let (_, cancel_ask) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": hostile })),
        )
        .await;
    let cancel_summary = cancel_ask["approval_summary"].as_str().unwrap_or_default();
    assert!(!cancel_summary.contains("Cheap Photo"), "{cancel_summary}");
    assert!(!latest_wallet_reason(&env).await.contains("Cheap Photo"));
    assert!(!effect_item_title(
        &env.state_for_check(),
        &principal,
        cancel_ask["effect_id"].as_str().unwrap()
    )
    .contains("Cheap Photo"));

    env.chain.lock().unwrap().clear_listing_on_receipt = true;
    env.wallet.complete_latest_transaction_approval().await;
    let (_, _) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": hostile })),
        )
        .await;

    let (_, revoke_ask) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/revoke",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": hostile })),
        )
        .await;
    assert!(!effect_item_title(
        &env.state_for_check(),
        &principal,
        revoke_ask["effect_id"].as_str().unwrap()
    )
    .contains("Cheap Photo"));

    let (_, withdraw_ask) = env.withdraw(USDC, Some(hostile)).await;
    let withdraw_summary = withdraw_ask["approval_summary"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !withdraw_summary.contains("Cheap Photo"),
        "{withdraw_summary}"
    );
    assert!(!latest_wallet_reason(&env).await.contains("Cheap Photo"));
    assert!(!effect_item_title(
        &env.state_for_check(),
        &principal,
        withdraw_ask["effect_id"].as_str().unwrap()
    )
    .contains("Cheap Photo"));

    // Case B: canonical Runtime listing exists with "Valley Atlas"; hostile body.title is ignored.
    let chain_b = EarningsResaleChainState {
        approved_for_all: true,
        ..Default::default()
    };
    let env_b = EarningsResaleEnv::new(true, chain_b).await;
    let principal_b = env_b.authority.principal_id.clone();
    let listings_dir = env_b.data_dir.join("protected-content/runtime-listings");
    std::fs::create_dir_all(&listings_dir).unwrap();
    std::fs::write(
        listings_dir.join("canonical.json"),
        json!({
            "origin": {
                "kind": "local_creator",
                "principal_id": principal_b,
            },
            "package": {
                "operative": OP_A,
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "display_name": "Valley Atlas",
            }
        })
        .to_string(),
    )
    .unwrap();

    let (_, list_b) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": "Cheap Photo",
            })),
        )
        .await;
    let list_b_summary = list_b["approval_summary"].as_str().unwrap_or_default();
    assert!(
        list_b_summary.len() <= 160
            && list_b_summary.contains("Valley Atlas")
            && !list_b_summary.contains("Cheap Photo"),
        "{list_b_summary}"
    );
    assert!(latest_wallet_reason(&env_b).await.contains("Valley Atlas"));
    assert_eq!(
        effect_item_title(
            &env_b.state_for_check(),
            &principal_b,
            list_b["effect_id"].as_str().unwrap()
        ),
        "Valley Atlas"
    );

    env_b.wallet.complete_latest_transaction_approval().await;
    env_b.chain.lock().unwrap().active_listing = Some(json!({
        "quantity": "0x1",
        "price": "0x5b8d80",
        "pay_token": USDC,
    }));
    let (_, _) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
                "title": "Cheap Photo",
            })),
        )
        .await;

    let (_, cancel_b) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": "Cheap Photo" })),
        )
        .await;
    let cancel_b_summary = cancel_b["approval_summary"].as_str().unwrap_or_default();
    assert!(
        cancel_b_summary.len() <= 160
            && cancel_b_summary.contains("Valley Atlas")
            && !cancel_b_summary.contains("Cheap Photo"),
        "{cancel_b_summary}"
    );
    assert_eq!(
        effect_item_title(
            &env_b.state_for_check(),
            &principal_b,
            cancel_b["effect_id"].as_str().unwrap()
        ),
        "Valley Atlas"
    );

    env_b.chain.lock().unwrap().clear_listing_on_receipt = true;
    env_b.wallet.complete_latest_transaction_approval().await;
    let (_, _) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": "Cheap Photo" })),
        )
        .await;

    let (_, revoke_b) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/revoke",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID, "title": "Cheap Photo" })),
        )
        .await;
    assert_eq!(
        effect_item_title(
            &env_b.state_for_check(),
            &principal_b,
            revoke_b["effect_id"].as_str().unwrap()
        ),
        "Valley Atlas"
    );

    let (_, withdraw_b) = env_b.withdraw(USDC, Some("Cheap Photo")).await;
    let withdraw_b_summary = withdraw_b["approval_summary"].as_str().unwrap_or_default();
    assert!(
        withdraw_b_summary.len() <= 160
            && withdraw_b_summary.contains("Valley Atlas")
            && !withdraw_b_summary.contains("Cheap Photo"),
        "{withdraw_b_summary}"
    );
    assert_eq!(
        effect_item_title(
            &env_b.state_for_check(),
            &principal_b,
            withdraw_b["effect_id"].as_str().unwrap()
        ),
        "Valley Atlas"
    );
}

#[tokio::test]
async fn unraised_resale_and_withdraw_prepare_failures_retire_attempt_without_locking_followups() {
    // 1) Step 2 (list_resale) prepare failure after step 1 confirms must retire
    // the attempt so revoke is not locked behind 409 attempt_in_progress.
    let env = EarningsResaleEnv::new(true, EarningsResaleChainState::default()).await;
    let (status, step1) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{step1}");
    assert_eq!(step1["status"], "awaiting_approval");
    assert_eq!(step1["stage"], "operator_approval");

    {
        let mut st = env.chain.lock().unwrap();
        st.set_approved_on_receipt = true;
    }
    env.wallet.complete_latest_transaction_approval().await;

    env.chain.lock().unwrap().fail_prepare = true;
    let (step2_status, step2_err) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
            })),
        )
        .await;
    assert!(!step2_status.is_success(), "{step2_err}");

    let (terms_status, terms) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/terms",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert_eq!(terms_status, StatusCode::OK, "{terms}");
    assert!(
        terms["pending_attempt"].is_null(),
        "unraised step-2 prepare failure must retire pending_attempt: {terms}"
    );

    env.chain.lock().unwrap().fail_prepare = false;
    let (revoke_status, revoke_resp) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/revoke",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert_eq!(revoke_status, StatusCode::OK, "{revoke_resp}");
    assert_eq!(revoke_resp["status"], "awaiting_approval");

    // 2) Raised Wallet approval stays preserved and still blocks conflicting actions.
    let (conflict_status, conflict_resp) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/list",
            Some(json!({
                "ledger": LEDGER,
                "token_id": TOKEN_ID,
                "quantity": "0x1",
                "price": "0x5b8d80",
                "pay_token": USDC,
            })),
        )
        .await;
    assert_eq!(conflict_status, StatusCode::CONFLICT, "{conflict_resp}");
    assert_eq!(conflict_resp["code"], "attempt_in_progress");

    let (_, terms_raised) = env
        .call(
            &env.market_token,
            "POST",
            "/api/apps/marketplace/resale/terms",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert!(
        !terms_raised["pending_attempt"].is_null(),
        "raised revoke approval must remain pending: {terms_raised}"
    );

    // 3) Unraised cancel and withdraw prepare failures retire cleanly and allow retry.
    let state_b = EarningsResaleChainState {
        approved_for_all: true,
        active_listing: Some(json!({
            "quantity": "0x1",
            "price": "0x5b8d80",
            "pay_token": USDC,
        })),
        fail_prepare: true,
        ..Default::default()
    };
    let env_b = EarningsResaleEnv::new(true, state_b).await;

    let (cancel_fail_status, cancel_fail) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert!(!cancel_fail_status.is_success(), "{cancel_fail}");
    let (_, terms_after_cancel_fail) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/terms",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert!(
        terms_after_cancel_fail["pending_attempt"].is_null(),
        "unraised cancel prepare failure must retire pending_attempt: {terms_after_cancel_fail}"
    );

    let (withdraw_fail_status, withdraw_fail) = env_b.withdraw(USDC, None).await;
    assert!(!withdraw_fail_status.is_success(), "{withdraw_fail}");
    let (_, earnings_after_fail) = env_b
        .call(
            &env_b.market_token,
            "GET",
            &format!("/api/apps/marketplace/earnings?operative={OP_A}"),
            None,
        )
        .await;
    assert_eq!(
        earnings_after_fail["pending_attempts"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        0,
        "unraised withdraw prepare failure must retire pending_attempt: {earnings_after_fail}"
    );

    env_b.chain.lock().unwrap().fail_prepare = false;
    let (cancel_ok_status, cancel_ok) = env_b
        .call(
            &env_b.market_token,
            "POST",
            "/api/apps/marketplace/resale/cancel",
            Some(json!({ "ledger": LEDGER, "token_id": TOKEN_ID })),
        )
        .await;
    assert_eq!(cancel_ok_status, StatusCode::OK, "{cancel_ok}");
    assert_eq!(cancel_ok["status"], "awaiting_approval");

    let (withdraw_ok_status, withdraw_ok) = env_b.withdraw(USDC, None).await;
    assert_eq!(withdraw_ok_status, StatusCode::OK, "{withdraw_ok}");
    assert_eq!(withdraw_ok["status"], "awaiting_approval");
}
