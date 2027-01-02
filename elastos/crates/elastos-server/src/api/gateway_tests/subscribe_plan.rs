//! `subscribe_plan`: paying one channel subscription plan through this
//! Home's Wallet, against the same chain stub and Wallet as `buy_offer`.

use super::listing_object::*;
use super::*;

const CHANNEL: &str = "0x0000000000000000000000000000000000c0ffee";
const PROCESSOR: &str = "0x00000000000000000000000000000000000000ff";
const PLAN_ID: u8 = 1;
const NATIVE_PRICE: &str = "0x2386f26fc10000";
const TOKEN_PRICE: &str = "0xf4240";
const DURATION: &str = "0x278d00";

/// The chain's standing of the channel and the subscriber.
#[derive(Clone, Copy)]
struct Standing {
    pay_token: &'static str,
    price: &'static str,
    duration: &'static str,
    active: bool,
    own: bool,
    subscribed: bool,
}

const NATIVE: Standing = Standing {
    pay_token: LISTING_NATIVE_PAY_TOKEN,
    price: NATIVE_PRICE,
    duration: DURATION,
    active: true,
    own: false,
    subscribed: false,
};

const TOKEN: Standing = Standing {
    pay_token: LISTING_PAY_TOKEN,
    price: TOKEN_PRICE,
    ..NATIVE
};

fn word(value: u64) -> String {
    format!("{value:064x}")
}

/// What the chain-provider answers for this standing, steps included only
/// when the plan can be paid.
fn chain_answer(standing: Standing) -> Value {
    let subscribe_data = format!("0xba19760a{}{}{}", word(PLAN_ID.into()), word(64), word(0));
    let payable = standing.active && !standing.own && !standing.subscribed;
    let steps = match (payable, standing.pay_token == LISTING_NATIVE_PAY_TOKEN) {
        (false, _) => json!([]),
        (true, true) => json!([{
            "stage": "subscribe", "to": CHANNEL, "value": standing.price, "data": subscribe_data,
        }]),
        (true, false) => json!([
            {
                "stage": "approval",
                "to": standing.pay_token,
                "value": "0x0",
                "data": format!("0x095ea7b3{:0>64}{}", PROCESSOR.trim_start_matches("0x"), word(1_000_000)),
            },
            { "stage": "subscribe", "to": CHANNEL, "value": "0x0", "data": subscribe_data },
        ]),
    };
    json!({
        "status": "ok",
        "data": {
            "schema": "elastos.chain.channel-subscription/v1",
            "network": "base-mainnet",
            "channel": CHANNEL,
            "processor": PROCESSOR,
            "plan": {
                "plan_id": PLAN_ID,
                "pay_token": standing.pay_token,
                "price": standing.price,
                "duration": standing.duration,
                "active": standing.active,
            },
            "own": standing.own,
            "subscribed": standing.subscribed,
            "steps": steps,
        }
    })
}

/// What the page sends (`subscribePlanRequestBody`).
fn body(standing: Standing) -> Value {
    json!({
        "channel": CHANNEL,
        "plan_id": PLAN_ID,
        "agreed": { "price": standing.price, "pay_token": standing.pay_token },
    })
}

async fn subscribe_env(standing: Standing) -> ListingEnv {
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with(
            LISTING_FOLDER,
            "metadata.json",
            &elastos_v1_metadata(LISTING_KID),
        ),
    )
    .await;
    env.set_channel(standing);
    env
}

impl ListingEnv {
    fn set_channel(&self, standing: Standing) {
        self.chain.lock().unwrap().channel_subscription = Some(chain_answer(standing));
    }

    async fn subscribe_with_token(&self, token: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri("/api/provider/object/subscribe_plan")
                    .header("x-elastos-home-token", token)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn subscribe(&self, body: Value) -> (StatusCode, Value) {
        let token = self.token.clone();
        self.subscribe_with_token(&token, body).await
    }

    fn subscription(
        &self,
    ) -> Option<crate::protected_content_subscription::RuntimeSubscriptionRecord> {
        crate::protected_content_subscription::load_runtime_subscription(
            self._dir.path(),
            &self.authority.principal_id,
            &crate::protected_content_subscription::RuntimeSubscriptionKey {
                chain_namespace: "eip155:8453".into(),
                channel: CHANNEL.into(),
            },
        )
        .unwrap()
    }
}

fn assert_refused(answer: &Value, code: &str) {
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["code"], code, "{answer}");
}

#[tokio::test]
async fn subscribe_plan_answers_terms_changed_without_raising_an_effect() {
    let env = subscribe_env(NATIVE).await;
    let mut cheaper = body(NATIVE);
    cheaper["agreed"]["price"] = json!("0x1");
    let (status, answer) = env.subscribe(cheaper).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_refused(&answer, "terms_changed");
    assert_eq!(
        answer["current"],
        json!({
            "plan_id": PLAN_ID,
            "price": NATIVE_PRICE,
            "pay_token": LISTING_NATIVE_PAY_TOKEN,
            "duration": DURATION,
            "active": true,
        })
    );

    env.set_channel(Standing {
        active: false,
        ..NATIVE
    });
    let (_, answer) = env.subscribe(body(NATIVE)).await;
    assert_refused(&answer, "terms_changed");
    assert_eq!(answer["current"]["active"], false);

    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.subscription().is_none());
}

#[tokio::test]
async fn subscribe_plan_refuses_an_unvouched_own_or_held_subscription() {
    let env = subscribe_env(NATIVE).await;
    env.chain.lock().unwrap().channel_subscription = None;
    let (_, answer) = env.subscribe(body(NATIVE)).await;
    assert_refused(&answer, "channel_unavailable");

    env.set_channel(Standing {
        own: true,
        ..NATIVE
    });
    let (_, answer) = env.subscribe(body(NATIVE)).await;
    assert_refused(&answer, "own_channel");

    env.set_channel(Standing {
        subscribed: true,
        ..NATIVE
    });
    let (_, answer) = env.subscribe(body(NATIVE)).await;
    assert_refused(&answer, "already_subscribed");

    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.subscription().is_none());
    // The answers never carry this Home's account.
    assert!(!answer
        .to_string()
        .contains(&env.buyer_address.to_ascii_lowercase()));
}

#[tokio::test]
async fn subscribe_plan_resumes_the_recorded_attempt_and_completes() {
    let env = subscribe_env(NATIVE).await;
    let (status, first) = env.subscribe(body(NATIVE)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    let recorded = env.subscription().expect("recorded before the effect");
    assert!(recorded.approval_stage.is_none());
    assert_eq!(recorded.terms.duration, DURATION);
    assert_eq!(env.wallet_transaction_requests().await, 1);

    let (_, second) = env.subscribe(body(NATIVE)).await;
    assert_eq!(
        second["buy_progress"]["stage"], "purchase_approval",
        "{second}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
    let resumed = env.subscription().unwrap();
    assert_eq!(resumed.attempt_id, recorded.attempt_id);
    assert_eq!(resumed.subscribe_stage, recorded.subscribe_stage);

    // Mined, and the chain does not report the subscription yet: a wait.
    env.wallet.complete_latest_transaction_approval().await;
    let (_, waiting) = env.subscribe(body(NATIVE)).await;
    assert_eq!(
        waiting["buy_progress"]["stage"], "access_evidence",
        "{waiting}"
    );

    env.set_channel(Standing {
        subscribed: true,
        ..NATIVE
    });
    let (_, done) = env.subscribe(body(NATIVE)).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(
        done["data"],
        json!({
            "schema": "elastos.marketplace.subscribe-complete/v1",
            "channel": CHANNEL,
            "plan_id": PLAN_ID,
        })
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    // A press while subscribed pays nothing.
    let (_, again) = env.subscribe(body(NATIVE)).await;
    assert_refused(&again, "already_subscribed");
    assert_eq!(env.wallet_transaction_requests().await, 1);

    // Expired: Renew is a new attempt with a new effect.
    env.set_channel(NATIVE);
    let (_, renew) = env.subscribe(body(NATIVE)).await;
    assert_eq!(
        renew["buy_progress"]["stage"], "purchase_approval",
        "{renew}"
    );
    assert_ne!(env.subscription().unwrap().attempt_id, recorded.attempt_id);
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

#[tokio::test]
async fn subscribe_plan_pays_an_erc20_plan_in_two_steps() {
    let env = subscribe_env(TOKEN).await;
    let (_, first) = env.subscribe(body(TOKEN)).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    let recorded = env.subscription().unwrap();
    assert_eq!(
        recorded
            .approval_stage
            .as_ref()
            .map(|stage| stage.to.as_str()),
        Some(LISTING_PAY_TOKEN)
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    env.wallet.complete_latest_transaction_approval().await;
    let (_, second) = env.subscribe(body(TOKEN)).await;
    assert_eq!(
        second["buy_progress"]["stage"], "purchase_approval",
        "{second}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);

    env.wallet.complete_latest_transaction_approval().await;
    env.set_channel(Standing {
        subscribed: true,
        ..TOKEN
    });
    let (_, done) = env.subscribe(body(TOKEN)).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

#[tokio::test]
async fn subscribe_plan_answers_attempt_in_progress_for_other_terms() {
    let env = subscribe_env(TOKEN).await;
    env.subscribe(body(TOKEN)).await;
    env.wallet.complete_latest_transaction_approval().await;
    // The allowance is mined; the plan now asks a native price.
    env.set_channel(NATIVE);
    let (_, answer) = env.subscribe(body(NATIVE)).await;
    assert_refused(&answer, "attempt_in_progress");
    assert_eq!(answer["current"]["pay_token"], LISTING_PAY_TOKEN);
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert!(env.subscription().is_some());
}

#[tokio::test]
async fn subscribe_plan_retires_a_declined_attempt() {
    let env = subscribe_env(NATIVE).await;
    env.subscribe(body(NATIVE)).await;
    let declined = env.subscription().unwrap();
    {
        let mut approvals = env.wallet.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .rev()
            .find(|approval| approval["intent"] == "transaction_intent")
            .unwrap();
        approval["status"] = json!("rejected");
    }
    let (_, answer) = env.subscribe(body(NATIVE)).await;
    assert_eq!(answer["buy_progress"]["stage"], "declined", "{answer}");
    assert!(env.subscription().is_none());

    let (_, fresh) = env.subscribe(body(NATIVE)).await;
    assert_eq!(
        fresh["buy_progress"]["stage"], "purchase_approval",
        "{fresh}"
    );
    assert_ne!(
        env.subscription().unwrap().subscribe_stage.effect_id,
        declined.subscribe_stage.effect_id
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

#[tokio::test]
async fn subscribe_plan_concurrent_first_presses_raise_one_effect() {
    let env = subscribe_env(NATIVE).await;
    let (first, second) = tokio::join!(env.subscribe(body(NATIVE)), env.subscribe(body(NATIVE)));
    for (_, answer) in [&first, &second] {
        assert_eq!(
            answer["buy_progress"]["stage"], "purchase_approval",
            "{answer}"
        );
    }
    assert_eq!(
        env.wallet_transaction_requests().await,
        1,
        "two presses must never be two payments"
    );
}

#[tokio::test]
async fn subscribe_plan_is_refused_to_every_capsule_but_marketplace() {
    let env = subscribe_env(NATIVE).await;
    for capsule in [LIBRARY_CAPSULE_ID, CREATOR_CAPSULE_ID] {
        let token = app_token_for_authority(env._dir.path(), capsule, &env.authority);
        let (status, answer) = env.subscribe_with_token(&token, body(NATIVE)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{capsule}: {answer}");
    }
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.subscription().is_none());
}

#[tokio::test]
async fn subscribe_plan_refuses_a_request_with_an_unknown_field() {
    let env = subscribe_env(NATIVE).await;
    let mut extra = body(NATIVE);
    extra["seller"] = json!(CHANNEL);
    let mut agreed_duration = body(NATIVE);
    agreed_duration["agreed"]["duration"] = json!(DURATION);
    for request in [extra, agreed_duration] {
        let (status, answer) = env.subscribe(request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["status"], "error", "{answer}");
        assert!(
            answer["message"]
                .as_str()
                .unwrap_or_default()
                .contains("unknown field"),
            "{answer}"
        );
    }
    assert_eq!(env.wallet_transaction_requests().await, 0);
}

/// An attempt the Wallet never saw gives way to the account the Wallet
/// defaults to now: nothing is ever raised on a previous default.
#[tokio::test]
async fn subscribe_plan_starts_over_on_the_current_account() {
    use crate::protected_content_subscription as subscription;
    let env = subscribe_env(NATIVE).await;
    env.subscribe(body(NATIVE)).await;
    let mut stale = env.subscription().unwrap();
    assert!(subscription::retire_runtime_subscription(
        env._dir.path(),
        &stale.principal_id,
        &stale.key(),
        &stale.attempt_id,
    )
    .unwrap());
    stale.account_id = "previous-default".into();
    stale.address = mock_managed_evm_address(2).unwrap();
    stale.attempt_id = "f".repeat(32);
    stale.subscribe_stage.effect_id = "never-raised".into();
    stale.subscribe_stage.approval_request_id = "never-raised".into();
    subscription::create_runtime_subscription(env._dir.path(), &stale).unwrap();

    let (_, answer) = env.subscribe(body(NATIVE)).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "purchase_approval",
        "{answer}"
    );
    let current = env.subscription().unwrap();
    assert_ne!(current.attempt_id, stale.attempt_id);
    assert!(current.address.eq_ignore_ascii_case(&env.buyer_address));
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

#[tokio::test]
async fn subscribe_plan_refuses_the_zero_channel_at_the_door() {
    let env = subscribe_env(NATIVE).await;
    let mut zero = body(NATIVE);
    zero["channel"] = json!(LISTING_NATIVE_PAY_TOKEN);
    let (status, answer) = env.subscribe(zero).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "error", "{answer}");
    assert!(
        !env.chain
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|request| request["op"] == "resolve_channel_subscription"),
        "a zero channel never reaches the chain"
    );
    assert_eq!(env.wallet_transaction_requests().await, 0);
}

async fn latest_wallet_tx_reason(env: &ListingEnv) -> String {
    env.wallet
        .approvals
        .lock()
        .await
        .iter()
        .rev()
        .find(|approval| {
            approval.get("intent").and_then(Value::as_str) == Some("transaction_intent")
        })
        .and_then(|approval| approval.get("reason").and_then(Value::as_str))
        .expect("expected transaction_intent approval")
        .to_string()
}

async fn latest_pending_inbox_wallet_entry(env: &ListingEnv) -> Value {
    let mut marketplace_headers = test_browser_request("localhost:61180", "null")
        .body(())
        .unwrap()
        .headers()
        .clone();
    marketplace_headers.insert(
        "x-elastos-home-token",
        HeaderValue::from_str(&env.token).unwrap(),
    );
    let context = require_home_launch_token_for_any_context(
        env._dir.path(),
        &marketplace_headers,
        &[MARKETPLACE_CAPSULE_ID],
    )
    .expect("marketplace launch token context");
    let now = crate::auth::now_ts();
    let grant = AuthSessionGrantV1 {
        schema: AuthSessionGrantV1::SCHEMA.to_string(),
        grant_id: context.grant_id.clone(),
        session_id: context.session_id.clone(),
        principal_id: context.principal_id.clone(),
        proof_binding_id: context
            .proof_binding_id
            .clone()
            .unwrap_or_else(|| env.authority.proof_binding_id.clone()),
        issued_at: now,
        expires_at: now + 12 * 60 * 60,
        apps: vec![
            MARKETPLACE_CAPSULE_ID.to_string(),
            INBOX_CAPSULE_ID.to_string(),
        ],
    };
    crate::auth::store_session_grant(env._dir.path(), grant.clone()).unwrap();
    let inbox_token =
        issue_home_launch_token_for_auth_grant(env._dir.path(), INBOX_CAPSULE_ID, &grant).unwrap();
    let response = env
        .app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/apps/inbox/summary")
                .header("x-elastos-home-token", inbox_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    json["notifications"]["entries"]
        .as_array()
        .expect("notifications entries array")
        .iter()
        .find(|entry| entry["kind"] == "wallet_approval_request")
        .cloned()
        .expect("expected pending wallet_approval_request entry in Inbox summary")
}

#[tokio::test]
async fn subscribe_plan_discloses_terms_in_wallet_and_inbox_for_erc20_and_native() {
    let expected_approval_reason = format!(
        "Approve 1 USDC spending limit (step 1 of 2) for channel {CHANNEL} plan #{PLAN_ID} (30 days)"
    );
    let expected_erc20_subscribe_reason =
        format!("Subscribe to channel {CHANNEL} plan #{PLAN_ID} for 1 USDC (30 days)");
    let expected_native_subscribe_reason =
        format!("Subscribe to channel {CHANNEL} plan #{PLAN_ID} for 0.01 ETH (30 days)");

    // ERC-20 two-step flow: approval stage then subscribe stage.
    let token_env = subscribe_env(TOKEN).await;
    let (_, first) = token_env.subscribe(body(TOKEN)).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    assert_eq!(
        latest_wallet_tx_reason(&token_env).await,
        expected_approval_reason
    );
    let approval_inbox = latest_pending_inbox_wallet_entry(&token_env).await;
    assert_eq!(
        approval_inbox["title"], "Subscription spending limit",
        "{approval_inbox}"
    );
    assert!(
        approval_inbox["body"]
            .as_str()
            .unwrap_or_default()
            .contains(&expected_approval_reason),
        "{approval_inbox}"
    );

    token_env
        .wallet
        .complete_latest_transaction_approval()
        .await;
    let (_, second) = token_env.subscribe(body(TOKEN)).await;
    assert_eq!(
        second["buy_progress"]["stage"], "purchase_approval",
        "{second}"
    );
    assert_eq!(
        latest_wallet_tx_reason(&token_env).await,
        expected_erc20_subscribe_reason
    );
    let subscribe_inbox = latest_pending_inbox_wallet_entry(&token_env).await;
    assert_eq!(
        subscribe_inbox["title"], "Channel subscription",
        "{subscribe_inbox}"
    );
    assert!(
        subscribe_inbox["body"]
            .as_str()
            .unwrap_or_default()
            .contains(&expected_erc20_subscribe_reason),
        "{subscribe_inbox}"
    );

    // Native single-step flow.
    let native_env = subscribe_env(NATIVE).await;
    let (_, native_res) = native_env.subscribe(body(NATIVE)).await;
    assert_eq!(
        native_res["buy_progress"]["stage"], "purchase_approval",
        "{native_res}"
    );
    assert_eq!(
        latest_wallet_tx_reason(&native_env).await,
        expected_native_subscribe_reason
    );
    let native_inbox = latest_pending_inbox_wallet_entry(&native_env).await;
    assert_eq!(
        native_inbox["title"], "Channel subscription",
        "{native_inbox}"
    );
    assert!(
        native_inbox["body"]
            .as_str()
            .unwrap_or_default()
            .contains(&expected_native_subscribe_reason),
        "{native_inbox}"
    );
}

const UNKNOWN_PAY_TOKEN: &str = "0x5555555555555555555555555555555555555555";

#[tokio::test]
async fn subscribe_plan_unknown_erc20_token_fits_wallet_reason_limit_end_to_end() {
    let unknown = Standing {
        pay_token: UNKNOWN_PAY_TOKEN,
        price: TOKEN_PRICE,
        ..NATIVE
    };
    let expected_approval_reason = format!(
        "Approve 1000000 units of 0x555555..555555 spending limit (step 1 of 2) for channel {CHANNEL} plan #{PLAN_ID} (30 days)"
    );
    let expected_subscribe_reason = format!(
        "Subscribe to channel {CHANNEL} plan #{PLAN_ID} for 1000000 units of 0x555555..555555 (30 days)"
    );
    assert!(expected_approval_reason.len() <= 160);
    assert!(expected_subscribe_reason.len() <= 160);

    let env = subscribe_env(unknown).await;
    let (_, first) = env.subscribe(body(unknown)).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    let reason1 = latest_wallet_tx_reason(&env).await;
    assert!(reason1.len() <= 160, "reason1 len={}", reason1.len());
    assert_eq!(reason1, expected_approval_reason);
    let approval_inbox = latest_pending_inbox_wallet_entry(&env).await;
    assert_eq!(
        approval_inbox["title"], "Subscription spending limit",
        "{approval_inbox}"
    );
    assert!(
        approval_inbox["body"]
            .as_str()
            .unwrap_or_default()
            .contains(&reason1),
        "{approval_inbox}"
    );

    env.wallet.complete_latest_transaction_approval().await;
    let (_, second) = env.subscribe(body(unknown)).await;
    assert_eq!(
        second["buy_progress"]["stage"], "purchase_approval",
        "{second}"
    );
    let reason2 = latest_wallet_tx_reason(&env).await;
    assert!(reason2.len() <= 160, "reason2 len={}", reason2.len());
    assert_eq!(reason2, expected_subscribe_reason);
    let subscribe_inbox = latest_pending_inbox_wallet_entry(&env).await;
    assert_eq!(
        subscribe_inbox["title"], "Channel subscription",
        "{subscribe_inbox}"
    );
    assert!(
        subscribe_inbox["body"]
            .as_str()
            .unwrap_or_default()
            .contains(&reason2),
        "{subscribe_inbox}"
    );

    env.wallet.complete_latest_transaction_approval().await;
    env.set_channel(Standing {
        subscribed: true,
        ..unknown
    });
    let (_, done) = env.subscribe(body(unknown)).await;
    assert_eq!(done["status"], "ok", "{done}");
}

#[tokio::test]
async fn subscribe_plan_retires_with_terms_changed_when_duration_changes_before_payment() {
    // 1. ERC-20 two-step path: duration changes from 30 days to 1 minute after approval.
    let token_env = subscribe_env(TOKEN).await;
    let (_, first) = token_env.subscribe(body(TOKEN)).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    assert_eq!(token_env.wallet_transaction_requests().await, 1);

    token_env
        .wallet
        .complete_latest_transaction_approval()
        .await;
    token_env.set_channel(Standing {
        duration: "0x3c",
        ..TOKEN
    });
    let (_, second) = token_env.subscribe(body(TOKEN)).await;
    assert_refused(&second, "terms_changed");
    assert_eq!(second["current"]["duration"], "0x3c", "{second}");
    assert!(
        token_env.subscription().is_none(),
        "stale subscription attempt must be retired"
    );
    assert_eq!(token_env.wallet_transaction_requests().await, 1);

    // 2. Unraised native resume path: duration changes before the payment effect is raised.
    let native_env = subscribe_env(NATIVE).await;
    let (_, raised) = native_env.subscribe(body(NATIVE)).await;
    assert_eq!(
        raised["buy_progress"]["stage"], "purchase_approval",
        "{raised}"
    );
    assert_eq!(native_env.wallet_transaction_requests().await, 1);
    let recorded = native_env.subscription().expect("recorded native attempt");
    crate::api::gateway::gateway_transaction_effects::save_transaction_effect_store(
        &native_env.state,
        &crate::api::gateway::gateway_transaction_effects::RuntimeTransactionEffectStore {
            schema:
                crate::api::gateway::gateway_transaction_effects::TRANSACTION_EFFECT_STORE_SCHEMA
                    .to_string(),
            principal_id: recorded.principal_id.clone(),
            effects: Vec::new(),
        },
    )
    .unwrap();
    native_env.set_channel(Standing {
        duration: "0x3c",
        ..NATIVE
    });
    let (_, resumed) = native_env.subscribe(body(NATIVE)).await;
    assert_refused(&resumed, "terms_changed");
    assert_eq!(resumed["current"]["duration"], "0x3c", "{resumed}");
    assert!(
        native_env.subscription().is_none(),
        "unraised native attempt must be retired on duration drift"
    );
    assert_eq!(native_env.wallet_transaction_requests().await, 1);
}

#[tokio::test]
async fn subscribe_plan_retires_an_expired_attempt_across_launches_in_both_stages() {
    let env = subscribe_env(TOKEN).await;

    // Stage 1: ERC-20 allowance approval expires across a Marketplace relaunch.
    let (_, first) = env.subscribe(body(TOKEN)).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    let first_attempt = env.subscription().unwrap().attempt_id;
    {
        let mut approvals = env.wallet.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .rev()
            .find(|approval| approval["intent"] == "transaction_intent")
            .unwrap();
        approval["status"] = json!("expired");
    }
    let reopened = app_token_for_authority(env._dir.path(), MARKETPLACE_CAPSULE_ID, &env.authority);
    let (_, expired_1) = env.subscribe_with_token(&reopened, body(TOKEN)).await;
    assert_eq!(expired_1["buy_progress"]["stage"], "expired", "{expired_1}");
    assert!(
        env.subscription().is_none(),
        "stage 1 expired attempt must be retired"
    );

    let (_, restarted) = env.subscribe_with_token(&reopened, body(TOKEN)).await;
    assert_eq!(
        restarted["buy_progress"]["stage"], "allowance_approval",
        "{restarted}"
    );
    assert_ne!(env.subscription().unwrap().attempt_id, first_attempt);

    // Stage 2: payment approval expires across a second relaunch; switching plans works.
    env.wallet.complete_latest_transaction_approval().await;
    let (_, stage2) = env.subscribe_with_token(&reopened, body(TOKEN)).await;
    assert_eq!(
        stage2["buy_progress"]["stage"], "purchase_approval",
        "{stage2}"
    );
    let second_attempt = env.subscription().unwrap().attempt_id;
    {
        let mut approvals = env.wallet.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .rev()
            .find(|approval| approval["intent"] == "transaction_intent")
            .unwrap();
        approval["status"] = json!("expired");
    }
    let reopened2 =
        app_token_for_authority(env._dir.path(), MARKETPLACE_CAPSULE_ID, &env.authority);
    let (_, expired_2) = env.subscribe_with_token(&reopened2, body(TOKEN)).await;
    assert_eq!(expired_2["buy_progress"]["stage"], "expired", "{expired_2}");
    assert!(
        env.subscription().is_none(),
        "stage 2 expired attempt must be retired"
    );

    env.set_channel(NATIVE);
    let (_, switched) = env.subscribe_with_token(&reopened2, body(NATIVE)).await;
    assert_eq!(
        switched["buy_progress"]["stage"], "purchase_approval",
        "{switched}"
    );
    assert_ne!(env.subscription().unwrap().attempt_id, second_attempt);
}
