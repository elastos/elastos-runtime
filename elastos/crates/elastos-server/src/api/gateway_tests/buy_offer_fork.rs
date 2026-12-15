//! Run on a dedicated disposable Anvil fork with a newly deployed public channel.
//! Point ELASTOS_TEST_FORK_CONFIG at its generated protected-content/chain-provider.json.
//! ELASTOS_TEST_CHAIN_PROVIDER and ELASTOS_TEST_CHAIN_PROVIDER_SHA256 identify the
//! chain-provider executable built from the same checkout as this gateway test.
//! cargo test -p elastos-server --lib buy_offer_losing_last_copy_retries_after_restock -- --ignored

use super::listing_object::{
    content_with, lit_metadata, ListingChainFixture, ListingEnv, LISTING_FOLDER,
    LISTING_NATIVE_PAY_TOKEN,
};
use super::*;
use std::{
    path::PathBuf,
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::Notify;

const NETWORK: &str = "base-mainnet";
const FIRST_PRICE: &str = "0x38d7ea4c68000";
const NEW_PRICE: &str = "0x71afd498d0000";

struct ForkChain {
    binary: PathBuf,
    init: Value,
    private_data: tempfile::TempDir,
    rpc_url: String,
    rpc_client: reqwest::Client,
    second_buyer: String,
    hold_prepare: AtomicBool,
    preparing: Notify,
    proceed: Notify,
    reverted: AtomicBool,
}

impl ForkChain {
    fn new(second_buyer: String) -> Self {
        let get = |name| {
            std::env::var(name)
                .expect("set the opt-in fork inputs described at the top of buy_offer_fork.rs")
        };
        let binary = PathBuf::from(get("ELASTOS_TEST_CHAIN_PROVIDER"));
        assert_eq!(
            hex::encode(Sha256::digest(std::fs::read(&binary).unwrap())),
            get("ELASTOS_TEST_CHAIN_PROVIDER_SHA256")
        );
        let file = std::fs::read(get("ELASTOS_TEST_FORK_CONFIG")).unwrap();
        let config: Value = serde_json::from_slice(&file).unwrap();
        let network = &config["protected_content_network"];
        assert_eq!(network["id"], NETWORK);
        assert_eq!(network["chain_id"], 8453);
        assert_eq!(
            network["protected_content_creator_mint"]["pay_token"],
            LISTING_NATIVE_PAY_TOKEN
        );
        // Validate every RPC source the provider can use in this test.
        let local = |v: &Value| {
            let url = url::Url::parse(v.as_str().unwrap()).unwrap();
            assert_eq!(url.scheme(), "http");
            assert!(url
                .host_str()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback()));
            assert!(url.port().is_some() && url.username().is_empty() && url.password().is_none());
        };
        local(&network["rpc_url"]);
        for source in network["protected_content_market"]["evidence_rpc_urls"]
            .as_array()
            .unwrap()
        {
            local(source);
        }
        for method in network["rights_methods"].as_array().unwrap() {
            for policy in method["protected_content_policies"].as_array().unwrap() {
                for source in policy["evidence_rpc_urls"].as_array().unwrap() {
                    local(source);
                }
            }
        }
        let issuer = ed25519_dalek::SigningKey::from_bytes(&rand::random()).verifying_key();
        Self {
            binary,
            init: json!({"op":"init","config":{"extra":{"protected_content_network":network,
                "protected_content_runtime_issuer":format!("0x{}", hex::encode(issuer.as_bytes()))}}}),
            private_data: tempfile::tempdir().unwrap(),
            rpc_url: network["rpc_url"].as_str().unwrap().to_owned(),
            rpc_client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            second_buyer,
            hold_prepare: AtomicBool::new(false),
            preparing: Notify::new(),
            proceed: Notify::new(),
            reverted: AtomicBool::new(false),
        }
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        let reply: Value = self
            .rpc_client
            .post(&self.rpc_url)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(reply.get("result").is_some(), "fork RPC failed: {method}");
        reply["result"].clone()
    }

    async fn provider(&self, request: &Value) -> Value {
        let mut child = tokio::process::Command::new(&self.binary)
            .env_clear()
            .env("ELASTOS_DATA_DIR", self.private_data.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input
            .write_all(format!("{}\n{}\n", self.init, request).as_bytes())
            .await
            .unwrap();
        drop(input);
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success(), "chain-provider exited");
        let mut lines = output.stdout.split(|b| *b == b'\n');
        let init: Value = serde_json::from_slice(lines.next().unwrap()).unwrap();
        assert_eq!(init["status"], "ok", "{init}");
        serde_json::from_slice(lines.next().unwrap()).unwrap()
    }

    async fn data(&self, request: Value) -> Value {
        let answer = self.provider(&request).await;
        assert_eq!(
            answer["status"], "ok",
            "chain op {}: {}",
            request["op"], answer["code"]
        );
        answer["data"].clone()
    }

    async fn assert_access(&self, ledger: &str, id: &str, buyer: &str, expected: bool) {
        let access = self.data(json!({
            "op": "resolve_protected_content_item_access", "request_id": "market-race-access",
            "network": NETWORK, "wallet": buyer, "ledger": ledger, "token_id": id, "block": "finalized"
        })).await;
        assert_eq!(access["has_access"], expected);
    }

    async fn finalized_receipt(&self, hash: &Value) {
        tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                let r = self.rpc("eth_getTransactionReceipt", json!([hash])).await;
                if !r.is_null() {
                    assert_eq!(r["transactionHash"], *hash);
                    assert_eq!(r["status"], "0x1");
                    let block = self
                        .rpc("eth_getBlockByNumber", json!(["finalized", false]))
                        .await;
                    let height = |v: &Value| {
                        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16)
                            .unwrap()
                    };
                    if height(&block["number"]) >= height(&r["blockNumber"]) {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .expect("local transaction did not finalize");
    }

    async fn seller_call(&self, seller: &str, to: &str, data: &str) {
        let payload = self.data(json!({"op":"prepare_transaction","network":NETWORK,"from":seller,"to":to,"data":data,"value":"0x0"})).await;
        let signed = mock_sign_eip155_transaction(&payload).unwrap();
        let expected = signed_evm_transaction_hash_for_test(&signed);
        let receipt = self
            .data(
                json!({"op":"broadcast_transaction","network":NETWORK,"signed_transaction":signed}),
            )
            .await;
        assert_eq!(receipt["transaction_hash"], expected);
        self.finalized_receipt(&receipt["transaction_hash"]).await;
    }
}

#[async_trait::async_trait]
impl Provider for ForkChain {
    fn name(&self) -> &'static str {
        "disposable-fork-chain"
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec!["elastos"]
    }
    async fn handle(&self, _: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider(
            "raw chain requests only".to_owned(),
        ))
    }
    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        // Pause only scheduling. The provider and the fork decide the result.
        let held = request["op"] == "prepare_transaction"
            && request["from"] == self.second_buyer
            && self.hold_prepare.swap(false, Ordering::SeqCst);
        if held {
            // The same unsigned request must be valid while the copy is still
            // available. Only the winner's purchase runs between estimates.
            let before = self.provider(request).await;
            assert_eq!(before["status"], "ok", "{}", before["code"]);
            self.preparing.notify_one();
            self.proceed.notified().await;
        }
        let reply = self.provider(request).await;
        if held {
            self.reverted.store(
                reply["code"] == "upstream_rpc_error"
                    && reply["message"].as_str().is_some_and(|s| {
                        s.contains("eth_estimateGas") && s.to_lowercase().contains("revert")
                    }),
                Ordering::SeqCst,
            );
        }
        Ok(reply)
    }
}

fn sell_one(ledger: &str, token: &str, price: &str) -> String {
    let digest = Keccak256::digest(b"sellAccess(address,uint256,uint256,uint256,address)");
    let selector = &digest[..4];
    let mut data = format!("0x{}", hex::encode(selector));
    for v in [ledger, token, "0x1", price, LISTING_NATIVE_PAY_TOKEN] {
        let word = v.strip_prefix("0x").unwrap();
        assert!(
            !word.is_empty() && word.len() <= 64 && word.bytes().all(|b| b.is_ascii_hexdigit())
        );
        data.push_str(&format!("{word:0>64}"));
    }
    data
}

async fn finish_gateway_purchase(
    env: &ListingEnv,
    token: &str,
    body: &Value,
    fork: &ForkChain,
    tx_hash: &str,
    buyer: &str,
) {
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let (_, answer) = env.buy_offer_with_token(token, body.clone()).await;
            if answer["status"] == "ok" {
                assert_eq!(
                    answer["data"]["schema"],
                    "elastos.marketplace.buy-offer-complete/v1"
                );
                break;
            }
            assert_eq!(answer["buy_progress"]["resumable"], true, "{answer}");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await
    .expect("purchase did not complete");
    fork.finalized_receipt(&json!(tx_hash)).await;
    let payment = fork.rpc("eth_getTransactionByHash", json!([tx_hash])).await;
    assert_eq!(payment["from"], buyer);
    assert_eq!(payment["value"], body["agreed"]["price"]);
}

#[tokio::test]
#[ignore = "requires a dedicated local Anvil fork, channel and matching chain-provider"]
async fn buy_offer_losing_last_copy_retries_after_restock() {
    let kid = format!("0x{}", hex::encode(rand::random::<[u8; 16]>()));
    let env = ListingEnv::new(
        ListingChainFixture::default(),
        content_with(LISTING_FOLDER, "metadata.json", &lit_metadata(&kid)),
    )
    .await;
    let loser = passkey_authority_with_profile_role_credential(
        env._dir.path(),
        "second buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-fork-second-buyer",
    );
    assert_ne!(env.authority.principal_id, loser.principal_id);
    let token = app_token_for_authority(env._dir.path(), MARKETPLACE_CAPSULE_ID, &loser);
    let account = env
        .wallet
        .seed_managed_evm_account_for_principal_with_index(&loser.principal_id, 2)
        .await;
    super::library::set_mock_wallet_transaction_default(
        &env.wallet,
        &loser.principal_id,
        "eip155:8453",
        &account,
        10,
    )
    .await;
    let fork = Arc::new(ForkChain::new(mock_managed_evm_address(2).unwrap()));
    let registry = env.state.provider_registry.as_ref().unwrap();
    registry.unregister_sub_provider("chain").await.unwrap();
    registry
        .register_sub_provider("chain", fork.clone())
        .await
        .unwrap();
    assert!(fork
        .rpc("web3_clientVersion", json!([]))
        .await
        .as_str()
        .unwrap()
        .starts_with("anvil/"));
    assert_eq!(fork.rpc("eth_chainId", json!([])).await, "0x2105");
    assert_eq!(fork.rpc("eth_accounts", json!([])).await, json!([]));
    let network = &fork.init["config"]["extra"]["protected_content_network"];
    let ledger = network["protected_content_creator_mint"]["ledger"]
        .as_str()
        .unwrap();
    const FORK_BLOCK: u64 = 58_457_319;
    assert_eq!(
        fork.rpc("eth_getCode", json!([ledger, format!("0x{FORK_BLOCK:x}")]))
            .await,
        "0x"
    );
    assert_ne!(
        fork.rpc("eth_getCode", json!([ledger, "latest"])).await,
        "0x"
    );
    let gateway = network["protected_content_market"]["authority_gateway_contract"]
        .as_str()
        .unwrap();
    let seller = mock_managed_evm_address(3).unwrap();
    assert_ne!(env.buyer_address, fork.second_buyer);
    // These deterministic test accounts can inherit delegated code at the
    // fork block. Give just the three fixture wallets plain account behavior.
    for address in [&seller, &env.buyer_address, &fork.second_buyer] {
        fork.rpc("anvil_setCode", json!([address, "0x"])).await;
        assert_eq!(
            fork.rpc("eth_getCode", json!([address, "latest"])).await,
            "0x"
        );
        fork.rpc("anvil_setBalance", json!([address, "0x1158e460913d00000"]))
            .await;
    }
    let mint = fork
        .data(
            json!({"op":"resolve_protected_content_creator_mint","creator":seller,
        "token_uri":format!("ipfs://{LISTING_FOLDER}"),"content_access_id":kid,"copies":"0x2",
        "price":FIRST_PRICE,"op_type_code":1,"ledger":ledger,"pay_token":LISTING_NATIVE_PAY_TOKEN}),
        )
        .await;
    assert_eq!(mint["to"], ledger);
    fork.seller_call(&seller, ledger, mint["data"].as_str().unwrap())
        .await;
    let binding = fork.data(json!({"op":"resolve_protected_content_kid_binding","network":NETWORK,"content_access_id":kid})).await;
    assert_eq!(binding["ledger"], ledger);
    let id = binding["token_id"].as_str().unwrap();
    fork.seller_call(&seller, gateway, &sell_one(ledger, id, FIRST_PRICE))
        .await;
    let stock = || {
        fork.data(json!({"op":"resolve_protected_content_item_offers","network":NETWORK,"ledger":ledger,"token_id":id}))
    };
    let offer = |result: Value| {
        result["offers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["seller"] == seller)
            .cloned()
    };
    let single = offer(stock().await).unwrap();
    assert_eq!(single["quantity"], "0x1");
    assert_eq!(single["price"], FIRST_PRICE);
    let buy = |price| {
        json!({"item":{"chain_namespace":"eip155:8453","network":NETWORK,"ledger":ledger,"token_id":id,"kid":kid},
        "asset_uri":format!("elastos://{LISTING_FOLDER}"),"seller":seller,"agreed":{"price":price,"quantity":"0x1","pay_token":LISTING_NATIVE_PAY_TOKEN}})
    };
    let second_balance = || fork.rpc("eth_getBalance", json!([fork.second_buyer, "latest"]));
    let unspent = second_balance().await;
    let first = buy(FIRST_PRICE);
    let (_, waiting) = env.buy_offer(first.clone()).await;
    assert_eq!(
        waiting["buy_progress"]["stage"], "purchase_approval",
        "{waiting}"
    );
    let winner_hash = env.wallet.complete_latest_transaction_approval().await;
    fork.hold_prepare.store(true, Ordering::SeqCst);
    let lost = env.buy_offer_with_token(&token, first.clone());
    let race = async {
        fork.preparing.notified().await;
        let record = || {
            crate::protected_content_market::load_runtime_market_purchase_by_key(
                env._dir.path(),
                &loser.principal_id,
                "eip155:8453",
                ledger,
                id,
            )
            .unwrap()
        };
        assert!(record().is_some());
        assert_eq!(env.wallet_transaction_requests().await, 1);
        let release_when_mined = async {
            loop {
                let mined = fork
                    .rpc("eth_getTransactionReceipt", json!([winner_hash]))
                    .await;
                if !mined.is_null() {
                    assert_eq!(mined["status"], "0x1");
                    fork.proceed.notify_one();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        tokio::join!(
            release_when_mined,
            finish_gateway_purchase(
                &env,
                &env.token,
                &first,
                &fork,
                &winner_hash,
                &env.buyer_address
            )
        );
    };
    let ((_, refused), ()) =
        tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(lost, race) })
            .await
            .expect("second buyer did not reach preparation");
    assert_eq!(refused["status"], "error");
    assert_eq!(refused["code"], "library_error");
    assert!(
        fork.reverted.load(Ordering::SeqCst),
        "real chain preparation must observe the sold-out listing"
    );
    assert!(
        crate::protected_content_market::load_runtime_market_purchase_by_key(
            env._dir.path(),
            &loser.principal_id,
            "eip155:8453",
            ledger,
            id
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    assert!(offer(stock().await).is_none_or(|o| o["quantity"] == "0x0"));
    fork.assert_access(ledger, id, &env.buyer_address, true)
        .await;
    fork.assert_access(ledger, id, &fork.second_buyer, false)
        .await;
    assert_eq!(second_balance().await, unspent);

    fork.seller_call(&seller, gateway, &sell_one(ledger, id, NEW_PRICE))
        .await;
    let restocked = offer(stock().await).unwrap();
    assert_eq!(restocked["quantity"], "0x1");
    assert_eq!(restocked["price"], NEW_PRICE);
    let (_, stale) = env.buy_offer_with_token(&token, first).await;
    assert_eq!(stale["code"], "terms_changed");
    assert_eq!(stale["current"]["price"], NEW_PRICE);
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert_eq!(second_balance().await, unspent);
    let fresh = buy(NEW_PRICE);
    let (_, waiting) = env.buy_offer_with_token(&token, fresh.clone()).await;
    assert_eq!(
        waiting["buy_progress"]["stage"], "purchase_approval",
        "{waiting}"
    );
    let loser_hash = env.wallet.complete_latest_transaction_approval().await;
    assert_ne!(loser_hash, winner_hash);
    finish_gateway_purchase(&env, &token, &fresh, &fork, &loser_hash, &fork.second_buyer).await;
    assert_eq!(env.wallet_transaction_requests().await, 2);
    assert!(offer(stock().await).is_none_or(|o| o["quantity"] == "0x0"));
    for buyer in [&env.buyer_address, &fork.second_buyer] {
        fork.assert_access(ledger, id, buyer, true).await;
    }
    let approvals = env.wallet.approvals.lock().await;
    for principal in [&env.authority.principal_id, &loser.principal_id] {
        assert_eq!(
            approvals
                .iter()
                .filter(|a| a["principal_id"] == principal.as_str()
                    && a["intent"] == "transaction_intent"
                    && a["status"] == "completed")
                .count(),
            1
        );
    }
}
