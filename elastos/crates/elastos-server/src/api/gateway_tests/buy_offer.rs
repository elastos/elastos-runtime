//! `buy_offer`: buying one copy of any live offer on the terms the buyer
//! agreed to (§5.2, §5.3), against the same chain and content stubs as the
//! `ListingObject` tests in `listing_object`.

use super::listing_object::*;
use super::*;

/// What the page sends (§5.2, R20): the item and asset it was shown, the
/// seller it chose, and the terms it agreed to. No operative -- Runtime
/// derives it -- and the seller only once, at the top level.
fn buy_offer_body(seller: &str, price: &str, pay_token: &str) -> Value {
    json!({
        "item": {
            "chain_namespace": "eip155:8453",
            "network": "base-mainnet",
            "ledger": LISTING_LEDGER,
            "token_id": LISTING_TOKEN_ID,
            "kid": LISTING_KID,
        },
        "asset_uri": format!("elastos://{LISTING_FOLDER}"),
        "seller": seller,
        "agreed": {
            "price": price,
            "pay_token": pay_token,
            "quantity": "0x1",
        },
    })
}

fn native_buy_body() -> Value {
    buy_offer_body(
        LISTING_NATIVE_SELLER,
        LISTING_NATIVE_PRICE,
        LISTING_NATIVE_PAY_TOKEN,
    )
}

async fn buy_env() -> ListingEnv {
    let pool = listing_pool_fixture(LISTING_KID);
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with_pool(LISTING_FOLDER, &pool),
    )
    .await;
    env.install_known_pool(&pool.descriptor).await;
    env
}

fn assert_refused(answer: &Value, code: &str) {
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["code"], code, "{answer}");
}

/// The head classification read belongs to the listing read alone. A buy
/// of an item only the head binds decides on the finalized read exactly as
/// before, and never asks the head.
#[tokio::test]
async fn buy_offer_never_asks_the_head_classification_read() {
    let mut answers = Vec::new();
    for bound_at_head in [false, true] {
        let chain = ListingChainFixture {
            bound_at_head,
            ..ListingChainFixture::default()
        };
        let env = ListingEnv::new(
            chain,
            content_with(
                LISTING_FOLDER,
                "metadata.json",
                &elastos_v1_metadata(LISTING_KID),
            ),
        )
        .await;
        answers.push(env.buy_offer(native_buy_body()).await);
        assert_eq!(env.wallet_transaction_requests().await, 0);
        assert!(env
            .chain
            .lock()
            .unwrap()
            .item_finality_requests()
            .is_empty());
    }
    assert_eq!(answers[0], answers[1]);
    assert_ne!(answers[1].1["code"], "pending_finality", "{:?}", answers[1]);
}

/// Review focus 1: the seller moved the terms between view and buy. The
/// buyer is told the new terms and nothing reaches the Wallet.
#[tokio::test]
async fn buy_offer_answers_terms_changed_without_raising_an_effect() {
    let env = buy_env().await;

    // A price the seller no longer asks.
    let (status, answer) = env
        .buy_offer(buy_offer_body(
            LISTING_NATIVE_SELLER,
            "0x1",
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_refused(&answer, "terms_changed");
    assert_eq!(
        answer["current"],
        json!({
            "seller": LISTING_NATIVE_SELLER,
            "quantity": "0x1",
            "price": LISTING_NATIVE_PRICE,
            "pay_token": LISTING_NATIVE_PAY_TOKEN,
            "payment_processor": null,
        })
    );

    // A pay token the offer is not priced in.
    let (_, answer) = env
        .buy_offer(buy_offer_body(
            LISTING_SELLER,
            "0xf4240",
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_refused(&answer, "terms_changed");
    assert_eq!(answer["current"]["pay_token"], LISTING_PAY_TOKEN);
    assert_eq!(
        answer["current"]["payment_processor"],
        LISTING_PAYMENT_PROCESSOR
    );

    // A seller with no offer at all.
    let (_, answer) = env
        .buy_offer(buy_offer_body(
            LISTING_OTHER_OPERATIVE,
            LISTING_NATIVE_PRICE,
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_refused(&answer, "terms_changed");
    assert_eq!(answer["current"], Value::Null);

    // An offer that has sold out.
    env.chain.lock().unwrap().offers = Some(json!([{
        "seller": LISTING_NATIVE_SELLER,
        "quantity": "0x0",
        "price": LISTING_NATIVE_PRICE,
        "pay_token": LISTING_NATIVE_PAY_TOKEN,
    }]));
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "terms_changed");
    assert_eq!(answer["current"], Value::Null);

    assert_eq!(
        env.wallet_transaction_requests().await,
        0,
        "changed terms need a new decision; nothing may reach the Wallet"
    );
    assert!(env.market_purchase().is_none());
}

/// Review focus 4: a reload or a second press resumes the same effect on the
/// terms recorded when it started, whatever the new request says.
#[tokio::test]
async fn buy_offer_resumes_the_recorded_attempt() {
    let env = buy_env().await;
    let (status, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["status"], "error", "{first}");
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    assert_eq!(first["buy_progress"]["resumable"], true);
    let recorded = env.market_purchase().expect("recorded before the effect");
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert_eq!(
        env.wallet.latest_transaction_approval_request_id().await,
        Some(recorded.acquisition_stage.approval_request_id.clone())
    );

    // The same press again, on the same terms: the recorded attempt resumes.
    let (_, second) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        second["buy_progress"]["stage"], "purchase_approval",
        "{second}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
    let resumed = env.market_purchase().unwrap();
    assert_eq!(
        resumed.acquisition_stage.effect_id,
        recorded.acquisition_stage.effect_id
    );
    assert_eq!(resumed.offer, recorded.offer);
    assert_eq!(resumed.offer.price, LISTING_NATIVE_PRICE);
    assert_eq!(resumed.attempt_id, recorded.attempt_id);
    assert_eq!(resumed.attempt_id.len(), 32);
    assert!(resumed
        .attempt_id
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
}

#[tokio::test]
async fn buy_offer_refuses_the_buyers_own_offer() {
    let env = buy_env().await;
    let own = env.buyer_address.to_ascii_lowercase();
    env.chain.lock().unwrap().offers = Some(json!([{
        "seller": own,
        "quantity": "0x1",
        "price": LISTING_NATIVE_PRICE,
        "pay_token": LISTING_NATIVE_PAY_TOKEN,
    }]));
    let (status, answer) = env
        .buy_offer(buy_offer_body(
            &own,
            LISTING_NATIVE_PRICE,
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_refused(&answer, "own_offer");
    assert!(answer.get("current").is_none());
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

/// This person already holds the item -- here, bought through the
/// listing-package path -- so a press never pays for it again. R46: the buy
/// knows no KID, so it asks the chain no access question; the records this
/// Home keeps answer it.
#[tokio::test]
async fn buy_offer_refuses_an_item_this_person_already_owns() {
    let env = buy_env().await;
    // Active owner on chain: live check confirms access and refuses repurchase.
    env.chain.lock().unwrap().has_access = true;
    crate::protected_content_runtime::persist_runtime_custody_purchase(
        env._dir.path(),
        &completed_listing_purchase(&env.authority.principal_id, &env.buyer_address),
    )
    .unwrap();
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "already_owned");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

/// D1: a buy runs no read-side check. The content plane answers nothing but
/// the shared document the binding check reads, and the purchase still
/// completes.
#[tokio::test]
async fn buy_offer_completes_without_an_availability_receipt() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;

    let (status, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "ok", "{answer}");
    let complete = &answer["data"];
    assert_eq!(
        *complete,
        json!({
            "schema": "elastos.marketplace.buy-offer-complete/v1",
            "item": {
                "chain_namespace": "eip155:8453",
                "network": "base-mainnet",
                "ledger": LISTING_LEDGER,
                "token_id": LISTING_TOKEN_ID,
                "operative": LISTING_OPERATIVE,
                "kid": LISTING_KID,
            },
            "asset_uri": format!("elastos://{LISTING_FOLDER}"),
            "adoption": "pending",
        })
    );
    let record = env.market_purchase().unwrap();
    assert!(matches!(
        record.progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
    ));
    // Access evidence was asked with the verified KID.
    let access_kids = env
        .chain
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|request| request["op"] == "resolve_protected_content_purchase_access")
        .map(|request| request["content_access_id"].clone())
        .collect::<Vec<_>>();
    assert!(!access_kids.is_empty());
    assert!(access_kids.iter().all(|kid| *kid == LISTING_KID));

    // Asking again is the same answer, and nothing new is raised.
    let (_, again) = env.buy_offer(native_buy_body()).await;
    assert_eq!(again["data"], *complete);
    assert_eq!(env.wallet_transaction_requests().await, 1);

    // Only the shared document and the lightweight content identity probe were
    // read: no availability `ensure`, no `manifest.json`, no media segments.
    let paths = env.content_paths();
    let id_path = crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH;
    assert!(
        paths
            .iter()
            .all(|path| path == "metadata.json" || path == id_path),
        "a buy reads only metadata.json and the content identity probe: {paths:?}"
    );
    assert_eq!(
        paths.iter().filter(|path| path.as_str() == id_path).count(),
        1,
        "content identity is probed once before payment: {paths:?}"
    );
    let bare = env
        .buyer_address
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    assert!(!serde_json::to_string(complete)
        .unwrap()
        .to_ascii_lowercase()
        .contains(&bare));
}

/// The request's asset URI and chain are claims; each is re-derived from the
/// chain and a difference is `asset_mismatch`, before anything is raised.
/// R46: its KID is not one of them.
#[tokio::test]
async fn buy_offer_refuses_an_item_claim_that_does_not_bind() {
    let env = buy_env().await;
    let wrong = |pointer: &str, value: Value| {
        let mut body = native_buy_body();
        *body.pointer_mut(pointer).unwrap() = value;
        body
    };
    for body in [
        wrong(
            "/asset_uri",
            json!(format!("elastos://{LISTING_COPY_FOLDER}")),
        ),
        wrong("/item/network", json!("esc-mainnet")),
    ] {
        let (status, answer) = env.buy_offer(body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_refused(&answer, "asset_mismatch");
        assert!(answer.get("current").is_none());
    }
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());

    // An item the chain names no operative for is no item on this market.
    let mut chain = chain_with_item(LISTING_FOLDER, LISTING_KID);
    chain.items.insert(
        (LISTING_LEDGER.to_string(), LISTING_TOKEN_ID.to_string()),
        (
            LISTING_NATIVE_PAY_TOKEN.to_string(),
            listing_token_uri(LISTING_FOLDER),
        ),
    );
    let env = ListingEnv::new(chain, ListingContentFixture::default()).await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(
        answer["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNBOUND_MESSAGE
    );
    assert_eq!(env.wallet_transaction_requests().await, 0);
}

#[tokio::test]
async fn buy_offer_is_refused_to_every_capsule_but_marketplace() {
    let env = buy_env().await;
    for capsule in [LIBRARY_CAPSULE_ID, CREATOR_CAPSULE_ID] {
        let token = app_token_for_authority(env._dir.path(), capsule, &env.authority);
        let (status, answer) = env.buy_offer_with_token(&token, native_buy_body()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{capsule}: {answer}");
    }
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

/// M1: a revert known only from the node's words (the broadcast was refused
/// as "execution reverted") proves nothing is spent, so the attempt is kept
/// and the answer is the plain failure -- never `terms_changed`, which would
/// invite new terms the kept attempt cannot take. The terms are moved here to
/// show that even then no `terms_changed` is answered.
#[tokio::test]
async fn buy_offer_answers_plain_failure_on_a_text_only_revert() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    env.wallet.complete_latest_transaction_approval().await;
    {
        let mut chain = env.chain.lock().unwrap();
        chain.revert_broadcast = true;
        chain.offers = Some(json!([{
            "seller": LISTING_NATIVE_SELLER,
            "quantity": "0x1",
            "price": "0x2386f26fc10001",
            "pay_token": LISTING_NATIVE_PAY_TOKEN,
        }]));
    }
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["code"], "library_error", "{answer}");
    assert_eq!(
        answer["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
    // A refused broadcast is not proof the effect is spent -- it may yet be
    // on the chain -- so this attempt is kept, never retired.
    assert!(env.market_purchase().is_some());
}

/// R20: the request the page really builds. This body is byte for byte what
/// `buyOfferRequestBody` in capsules/marketplace/browser/marketplace.js
/// produces (`JSON.stringify`, its key order, no operative, `kid` only when
/// the listing carried one, the seller once, at the top) for the native offer
/// of this item -- and it buys the item end to end.
#[tokio::test]
async fn buy_offer_accepts_the_request_the_page_builds() {
    let page_body = |with_kid: bool| {
        let kid = if with_kid {
            format!(r#","kid":"{LISTING_KID}""#)
        } else {
            String::new()
        };
        format!(
            r#"{{"item":{{"chain_namespace":"eip155:8453","network":"base-mainnet","ledger":"{LISTING_LEDGER}","token_id":"{LISTING_TOKEN_ID}"{kid}}},"asset_uri":"elastos://{LISTING_FOLDER}","seller":"{LISTING_NATIVE_SELLER}","agreed":{{"price":"{LISTING_NATIVE_PRICE}","pay_token":"{LISTING_NATIVE_PAY_TOKEN}","quantity":"0x1"}}}}"#
        )
        .into_bytes()
    };
    for with_kid in [true, false] {
        let env = buy_env().await;
        let token = env.token.clone();
        let (status, first) = env.buy_offer_raw(&token, page_body(with_kid)).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(
            first["buy_progress"]["stage"], "purchase_approval",
            "{first}"
        );
        env.wallet.complete_latest_transaction_approval().await;
        env.chain.lock().unwrap().has_access = true;
        let (_, answer) = env.buy_offer_raw(&token, page_body(with_kid)).await;
        assert_eq!(answer["status"], "ok", "{answer}");
        // The operative and, when the page sent none, the KID are the ones
        // the binding check derived.
        assert_eq!(answer["data"]["item"]["operative"], LISTING_OPERATIVE);
        assert_eq!(answer["data"]["item"]["kid"], LISTING_KID);
        assert_eq!(env.wallet_transaction_requests().await, 1);
    }
}

/// The wire is exactly §5.2: a field it does not name is refused before
/// anything is read or raised -- including an `operative` the page might
/// claim.
#[tokio::test]
async fn buy_offer_refuses_a_request_with_an_unknown_field() {
    let env = buy_env().await;
    let mut claims_operative = native_buy_body();
    claims_operative["item"]["operative"] = json!(LISTING_OPERATIVE);
    let mut agreed_seller = native_buy_body();
    agreed_seller["agreed"]["seller"] = json!(LISTING_NATIVE_SELLER);
    let mut extra = native_buy_body();
    extra["mint_id"] = json!("00");
    for body in [claims_operative, agreed_seller, extra] {
        let (status, answer) = env.buy_offer(body).await;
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
    assert!(env.market_purchase().is_none());
}

/// R21: a buy mined and reverted is a spent effect. The attempt is retired,
/// so the buyer's next press, on the terms they now agree to, is a fresh
/// attempt with a fresh effect.
#[tokio::test]
async fn buy_offer_retires_an_attempt_whose_buy_reverted() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    let dead = env.market_purchase().unwrap();
    env.wallet.complete_latest_transaction_approval().await;
    const MOVED_PRICE: &str = "0x2386f26fc10001";
    {
        let mut chain = env.chain.lock().unwrap();
        chain.revert_receipt = true;
        chain.offers = Some(json!([{
            "seller": LISTING_NATIVE_SELLER,
            "quantity": "0x1",
            "price": MOVED_PRICE,
            "pay_token": LISTING_NATIVE_PAY_TOKEN,
        }]));
    }
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "terms_changed");
    assert_eq!(answer["current"]["price"], MOVED_PRICE);
    assert!(
        env.market_purchase().is_none(),
        "a reverted attempt is dead and must not be resumed"
    );

    env.chain.lock().unwrap().revert_receipt = false;
    let (_, fresh) = env
        .buy_offer(buy_offer_body(
            LISTING_NATIVE_SELLER,
            MOVED_PRICE,
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_eq!(
        fresh["buy_progress"]["stage"], "purchase_approval",
        "{fresh}"
    );
    let attempt = env.market_purchase().unwrap();
    assert_ne!(
        attempt.acquisition_stage.effect_id,
        dead.acquisition_stage.effect_id
    );
    assert_eq!(attempt.offer.price, MOVED_PRICE);
    assert_eq!(env.wallet_transaction_requests().await, 2);

    // The same revert on terms that did not move is today's failure -- and
    // the attempt is retired all the same.
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().revert_receipt = true;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["code"], "transaction_reverted", "{answer}");
    assert!(env.market_purchase().is_none());
}

/// R23: a buy that reverted at terms that did not move (the buyer's gas or
/// funds ran out) is retired, and pressing Buy again on the SAME terms is a
/// new attempt with a new effect -- never the spent one -- and it completes.
#[tokio::test]
async fn buy_offer_retries_a_reverted_buy_at_unchanged_terms_as_a_new_attempt() {
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    let dead = env.market_purchase().unwrap();
    let original_hash = env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().revert_receipt = true;
    let (_, failed) = env.buy_offer(native_buy_body()).await;
    assert_eq!(failed["code"], "transaction_reverted", "{failed}");
    assert!(env.market_purchase().is_none());

    {
        let mut chain = env.chain.lock().unwrap();
        chain.revert_receipt = false;
        chain.next_transaction_nonce = Some(2);
    }
    let (_, retry) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        retry["buy_progress"]["stage"], "purchase_approval",
        "{retry}"
    );
    let attempt = env.market_purchase().unwrap();
    assert_ne!(
        attempt.acquisition_stage.effect_id, dead.acquisition_stage.effect_id,
        "the same terms again are a new attempt, not the spent effect"
    );
    assert_ne!(attempt.attempt_id, dead.attempt_id);
    assert_eq!(attempt.offer, dead.offer);
    assert_eq!(env.wallet_transaction_requests().await, 2);

    let retry_hash = env.wallet.complete_latest_transaction_approval().await;
    assert_ne!(
        retry_hash, original_hash,
        "a mined revert consumes its nonce"
    );
    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env.buy_offer(native_buy_body()).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(
        done["data"]["schema"],
        "elastos.marketplace.buy-offer-complete/v1"
    );
}

const MOVED_NATIVE_OFFER_PRICE: &str = "0x2386f26fc10001";

fn move_native_offer(env: &ListingEnv) -> Value {
    env.chain.lock().unwrap().offers = Some(json!([{
        "seller": LISTING_NATIVE_SELLER,
        "quantity": "0x1",
        "price": MOVED_NATIVE_OFFER_PRICE,
        "pay_token": LISTING_NATIVE_PAY_TOKEN,
    }]));
    buy_offer_body(
        LISTING_NATIVE_SELLER,
        MOVED_NATIVE_OFFER_PRICE,
        LISTING_NATIVE_PAY_TOKEN,
    )
}

#[tokio::test]
async fn buy_offer_closes_a_stale_unsigned_managed_approval() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    let old = env.market_purchase().unwrap();
    let body = move_native_offer(&env);

    let (_, moved) = env.buy_offer(native_buy_body()).await;
    assert_refused(&moved, "terms_changed");
    assert_eq!(moved["current"]["price"], MOVED_NATIVE_OFFER_PRICE);
    assert!(env.market_purchase().is_none());
    assert!(env.wallet.approvals.lock().await.iter().any(|approval| {
        approval["request_id"].as_str() == Some(old.acquisition_stage.approval_request_id.as_str())
            && approval["status"] == "rejected"
            && approval["signed_result"].is_null()
    }));
    assert_eq!(env.wallet_transaction_requests().await, 1);

    let (_, fresh) = env.buy_offer(body).await;
    assert_eq!(
        fresh["buy_progress"]["stage"], "purchase_approval",
        "{fresh}"
    );
    assert_ne!(env.market_purchase().unwrap().attempt_id, old.attempt_id);
    assert_eq!(env.wallet_transaction_requests().await, 2);
    assert!(chain_ops(&env, "broadcast_transaction").is_empty());
}

#[tokio::test]
async fn buy_offer_keeps_the_original_attempt_if_the_wallet_signs_before_rejection() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    let recorded = env.market_purchase().unwrap();
    let body = move_native_offer(&env);
    *env.wallet.reject_behaviour.lock().await = MockRejectBehaviour::ApprovedFirst;

    let (_, moved) = env.buy_offer(body).await;
    assert_refused(&moved, "attempt_in_progress");
    assert_eq!(moved["current"]["price"], LISTING_NATIVE_PRICE);
    assert_eq!(env.market_purchase().unwrap(), recorded);
    assert!(env.wallet.approvals.lock().await.iter().any(|approval| {
        approval["request_id"].as_str()
            == Some(recorded.acquisition_stage.approval_request_id.as_str())
            && approval["status"] == "completed"
            && approval["signed_result"]["signed_transaction"].is_string()
    }));
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert!(chain_ops(&env, "broadcast_transaction").is_empty());
}

#[tokio::test]
async fn buy_offer_keeps_a_stale_connector_handoff() {
    let env = buy_env().await;
    for account in env.wallet.accounts.lock().await.iter_mut() {
        account["connector_id"] = json!("wallet-metamask");
        account["proof_type"] = json!("siwe");
        account["signing_status"] = json!("external_connector_available");
    }
    env.buy_offer(native_buy_body()).await;
    let old = env.market_purchase().unwrap();
    {
        let mut approvals = env.wallet.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .find(|approval| {
                approval["request_id"].as_str()
                    == Some(old.acquisition_stage.approval_request_id.as_str())
            })
            .unwrap();
        approval["status"] = json!("approved");
        approval["approved_at"] = json!(crate::auth::now_ts());
    }

    let body = move_native_offer(&env);
    let (_, moved) = env.buy_offer(body).await;
    assert_refused(&moved, "attempt_in_progress");
    assert_eq!(env.market_purchase().unwrap(), old);
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert!(chain_ops(&env, "broadcast_transaction").is_empty());
}

#[tokio::test]
async fn buy_offer_does_not_renew_an_expired_managed_request_at_stale_terms() {
    for allowance in [false, true] {
        let env = buy_env().await;
        let original = if allowance {
            buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN)
        } else {
            native_buy_body()
        };
        let (_, first) = env.buy_offer(original.clone()).await;
        assert_eq!(first["buy_progress"]["resumable"], true, "{first}");
        let old = env.market_purchase().unwrap();
        env.wallet.expire_latest_transaction_approval().await;
        let current = move_native_offer(&env);

        let (_, changed) = env.buy_offer(original).await;
        assert_refused(&changed, "terms_changed");
        assert_eq!(env.wallet_transaction_requests().await, 1);
        assert!(env.market_purchase().is_none());
        assert!(chain_ops(&env, "broadcast_transaction").is_empty());

        // Only a new choice of the live offer may open the next request.
        let (_, next) = env.buy_offer(current).await;
        assert_eq!(next["buy_progress"]["stage"], "purchase_approval", "{next}");
        assert_ne!(env.market_purchase().unwrap().attempt_id, old.attempt_id);
        assert_eq!(env.wallet_transaction_requests().await, 2);
    }
}

#[tokio::test]
async fn buy_offer_closes_a_stale_unsigned_allowance_approval() {
    let env = buy_env().await;
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, first) = env.buy_offer(body.clone()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    let old = env.market_purchase().unwrap();
    move_native_offer(&env);

    let (_, moved) = env.buy_offer(body).await;
    assert_refused(&moved, "terms_changed");
    assert_eq!(moved["current"], Value::Null);
    assert!(env.market_purchase().is_none());
    assert!(env.wallet.approvals.lock().await.iter().any(|approval| {
        approval["request_id"].as_str()
            == Some(
                old.approval_stage
                    .as_ref()
                    .unwrap()
                    .approval_request_id
                    .as_str(),
            )
            && approval["status"] == "rejected"
            && approval["signed_result"].is_null()
    }));
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert!(chain_ops(&env, "broadcast_transaction").is_empty());
}

/// Fresh buys refuse decode-only `elastos_legacy` (v0) books (EPUB/PDF) and
/// unverified v1 metadata before raising any Wallet request, while an already
/// started attempt continues cleanly.
#[tokio::test]
async fn buy_offer_refuses_fresh_elastos_legacy_v0_epub_and_pdf_while_preserving_existing_attempts()
{
    for (name, mime) in [
        ("Leaves Ebook Test", "application/epub+zip"),
        ("Test PDF Quorum", "application/pdf"),
    ] {
        let legacy_doc = json!({
            "schema": "elacity.asset/v1",
            "name": name,
            "contentType": "document",
            "media": {
                "uri": "ipfs://QmdAtTaLgucnJtMM2HXZqndtqJ475vMKLycLHMkGcoue6n",
                "contentType": mime,
                "mimeType": mime,
                "protectionType": ["cenc:elastos-pq-hybrid-threshold-v0"],
            },
            "asset": {
                "cid": "QmdAtTaLgucnJtMM2HXZqndtqJ475vMKLycLHMkGcoue6n",
                "mimeType": mime,
                "protections": [{
                    "protectionType": "cenc:elastos-pq-hybrid-threshold-v0",
                }],
                "kid": LISTING_KID.trim_start_matches("0x"),
            },
            "kid": LISTING_KID,
        });
        let legacy_env = ListingEnv::new(
            chain_with_item(LISTING_FOLDER, LISTING_KID),
            content_with(LISTING_FOLDER, "metadata.json", &legacy_doc),
        )
        .await;
        let (_, refused) = legacy_env.buy_offer(native_buy_body()).await;
        assert_refused(&refused, "unsupported_protection");
        assert_eq!(legacy_env.wallet_transaction_requests().await, 0, "{name}");
        assert!(legacy_env.market_purchase().is_none(), "{name}");
    }

    let mut unverified_v1 = elastos_v1_metadata(LISTING_KID);
    unverified_v1["asset"]["protections"][0]
        .as_object_mut()
        .unwrap()
        .remove("content_identity_base64");
    let unverified_env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with(LISTING_FOLDER, "metadata.json", &unverified_v1),
    )
    .await;
    let (_, refused) = unverified_env.buy_offer(native_buy_body()).await;
    assert_refused(&refused, "compatibility_unverified");
    assert_eq!(unverified_env.wallet_transaction_requests().await, 0);
    assert!(unverified_env.market_purchase().is_none());

    // An existing attempt started while the document was verified still resumes.
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
    let legacy_after = json!({
        "schema": "elacity.asset/v1",
        "name": "Leaves Ebook Test",
        "contentType": "document",
        "media": {
            "uri": "ipfs://QmdAtTaLgucnJtMM2HXZqndtqJ475vMKLycLHMkGcoue6n",
            "contentType": "application/epub+zip",
            "protectionType": ["cenc:elastos-pq-hybrid-threshold-v0"],
        },
        "kid": LISTING_KID,
    });
    add_file(
        &mut env.content.lock().unwrap(),
        LISTING_FOLDER,
        "metadata.json",
        &legacy_after,
    );
    let (_, resumed) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        resumed["buy_progress"]["stage"], "purchase_approval",
        "{resumed}"
    );
}

/// Fresh buys refuse foreign (Lit) assets before raising any Wallet request;
/// an already-started attempt whose document is foreign still completes with
/// `adoption: "foreign"` and nothing read-side invented for it.
#[tokio::test]
async fn foreign_purchase_completes_without_adoption() {
    let fresh_env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with(LISTING_FOLDER, "metadata.json", &lit_metadata(LISTING_KID)),
    )
    .await;
    let (_, refused) = fresh_env.buy_offer(native_buy_body()).await;
    assert_refused(&refused, "unsupported_protection");
    assert_eq!(fresh_env.wallet_transaction_requests().await, 0);
    assert!(fresh_env.market_purchase().is_none());

    // An existing attempt started before the document was seen as foreign
    // still resumes and completes cleanly.
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
    add_file(
        &mut env.content.lock().unwrap(),
        LISTING_FOLDER,
        "metadata.json",
        &lit_metadata(LISTING_KID),
    );
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (status, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(answer["data"]["adoption"], "foreign", "{answer}");

    let record = env.market_purchase().unwrap();
    assert!(matches!(
        record.progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
    ));
    assert_eq!(record.adopted_mint_id, None);
    assert!(
        crate::protected_content_runtime::runtime_custody_listing_chain_index(
            env._dir.path(),
            &env.authority.principal_id,
        )
        .unwrap()
        .is_empty(),
        "a foreign asset gets no listing record"
    );
    // Open says where it opens, instead of failing for no stated reason.
    let (_, answer) = env.download_owned_copy(&native_buy_body()["item"]).await;
    assert_refused(&answer, "foreign");
    let paths = env.content_paths();
    let id_path = crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH;
    assert!(
        paths
            .iter()
            .all(|path| path == "metadata.json" || path == id_path),
        "only the shared document and the prepayment identity probe are read: {paths:?}"
    );
    assert_eq!(
        paths.iter().filter(|path| path.as_str() == id_path).count(),
        1,
        "prepayment identity is probed once: {paths:?}"
    );
}

/// The capsule's `parseBuyOfferAnswer` fixture is written by this producer,
/// never by hand: one real answer of each kind `buy_offer` gives, exactly as
/// the page receives it (the provider error envelope for a refusal or a wait,
/// the success payload for a completed purchase).
#[tokio::test]
async fn buy_offer_writes_the_capsule_parser_fixture() {
    let mut answers = serde_json::Map::new();

    let env = buy_env().await;
    let (_, answer) = env
        .buy_offer(buy_offer_body(
            LISTING_NATIVE_SELLER,
            "0x1",
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_refused(&answer, "terms_changed");
    answers.insert("terms_changed_native".into(), answer);
    let (_, answer) = env
        .buy_offer(buy_offer_body(
            LISTING_OTHER_OPERATIVE,
            LISTING_NATIVE_PRICE,
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_refused(&answer, "terms_changed");
    answers.insert("terms_changed_gone".into(), answer);
    let mut body = native_buy_body();
    body["asset_uri"] = json!(format!("elastos://{LISTING_COPY_FOLDER}"));
    let (_, answer) = env.buy_offer(body).await;
    assert_refused(&answer, "asset_mismatch");
    answers.insert("asset_mismatch".into(), answer);

    let (_, answer) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0x1", LISTING_PAY_TOKEN))
        .await;
    assert_refused(&answer, "terms_changed");
    assert_eq!(
        answer["current"]["payment_processor"],
        LISTING_PAYMENT_PROCESSOR
    );
    answers.insert("terms_changed_erc20".into(), answer);

    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "purchase_approval",
        "{answer}"
    );
    answers.insert("wait".into(), answer);
    // R28: another seller pressed while the native attempt waits.
    let (_, answer) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN))
        .await;
    assert_refused(&answer, "attempt_in_progress");
    assert_eq!(answer["current"], recorded_native_offer());
    answers.insert("attempt_in_progress".into(), answer);
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "ok", "{answer}");
    answers.insert("complete".into(), answer["data"].clone());

    let env = buy_env().await;
    env.chain.lock().unwrap().has_access = true;
    crate::protected_content_runtime::persist_runtime_custody_purchase(
        env._dir.path(),
        &completed_listing_purchase(&env.authority.principal_id, &env.buyer_address),
    )
    .unwrap();
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "already_owned");
    answers.insert("already_owned".into(), answer);

    let env = buy_env().await;
    let own = env.buyer_address.to_ascii_lowercase();
    env.chain.lock().unwrap().offers = Some(json!([{
        "seller": own,
        "quantity": "0x1",
        "price": LISTING_NATIVE_PRICE,
        "pay_token": LISTING_NATIVE_PAY_TOKEN,
    }]));
    let (_, answer) = env
        .buy_offer(buy_offer_body(
            &own,
            LISTING_NATIVE_PRICE,
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_refused(&answer, "own_offer");
    answers.insert("own_offer".into(), answer);

    // R29: the listing-package path is buying this item.
    let env = buy_env().await;
    crate::protected_content_runtime::persist_runtime_custody_purchase(
        env._dir.path(),
        &pending_listing_purchase(&env.authority.principal_id, &env.buyer_address),
    )
    .unwrap();
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "attempt_in_progress");
    assert_eq!(answer["current"], Value::Null);
    answers.insert("attempt_in_progress_other_path".into(), answer);

    // A declined approval: a wait that will not resume.
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    {
        let mut approvals = env.wallet.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .rev()
            .find(|approval| approval["intent"] == "transaction_intent")
            .unwrap();
        approval["status"] = json!("rejected");
    }
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["buy_progress"]["stage"], "declined", "{answer}");
    assert_eq!(answer["buy_progress"]["resumable"], false, "{answer}");
    answers.insert("declined".into(), answer);

    // An already-started foreign asset purchase completes as foreign.
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    add_file(
        &mut env.content.lock().unwrap(),
        LISTING_FOLDER,
        "metadata.json",
        &lit_metadata(LISTING_KID),
    );
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["data"]["adoption"], "foreign", "{answer}");
    answers.insert("complete_foreign".into(), answer["data"].clone());

    // Refused before any Wallet request: unsupported protection format.
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with(LISTING_FOLDER, "metadata.json", &lit_metadata(LISTING_KID)),
    )
    .await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "unsupported_protection");
    answers.insert("unsupported_protection".into(), answer);

    // Refused before any Wallet request: protection compatibility unverified.
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        unreadable_document(),
    )
    .await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "compatibility_unverified");
    answers.insert("compatibility_unverified".into(), answer);

    // STAB-24 (S5): refused before any Wallet request, because this Home has
    // no Wallet account for the chain. Typed as `wallet_default`.
    let env = buy_env().await;
    env.wallet.defaults.lock().await.clear();
    env.wallet.accounts.lock().await.clear();
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        answer["wallet_default"]["reason"], "no_transaction_default_for_chain_namespace",
        "{answer}"
    );
    answers.insert("wallet_default".into(), answer);

    // Refused before any Wallet request: the buyer holds less than the price.
    let env = buy_env().await;
    env.chain.lock().unwrap().token_balance = Some("0x0".into());
    let (_, answer) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN))
        .await;
    assert_refused(&answer, "insufficient_balance");
    answers.insert("insufficient_balance".into(), answer);

    // Refused before any Wallet request: the buyer holds enough pay token
    // but zero native coin to pay gas fees.
    let env = buy_env().await;
    env.chain.lock().unwrap().native_balance = Some("0x0".into());
    let (_, answer) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN))
        .await;
    assert_refused(&answer, "insufficient_gas");
    answers.insert("insufficient_gas".into(), answer);

    // The chain refuses the buy's estimate for its allowance.
    let env = buy_env().await;
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    env.buy_offer(body.clone()).await;
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().prepare_error =
        Some(estimate_refusal("transfer amount exceeds allowance"));
    let (_, answer) = env.buy_offer(body).await;
    assert_refused(&answer, "insufficient_allowance");
    answers.insert("insufficient_allowance".into(), answer);

    let serialized = serde_json::to_string(&answers)
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        !serialized.contains(&own.trim_start_matches("0x").to_string()),
        "no answer may carry this Home's account"
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../capsules/marketplace/browser/src/fixtures/buy-offer-answers.json");
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(answers)).unwrap();
    bytes.push(b'\n');
    std::fs::write(&path, bytes).unwrap();
}

/// A newer attempt for the same item, written as another driver would: the
/// recorded one with a different attempt id. Returns its attempt id.
fn replace_with_a_newer_attempt(data_dir: &std::path::Path, principal_id: &str) -> String {
    let mut newer = crate::protected_content_market::load_runtime_market_purchase(
        data_dir,
        principal_id,
        &listing_market_item(),
    )
    .unwrap()
    .expect("a recorded attempt to supersede");
    newer.attempt_id = "fedcba9876543210fedcba9876543210".to_string();
    newer.progress = crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
        confirmed_approval: None,
        confirmed_buy: None,
    };
    crate::protected_content_market::persist_runtime_market_purchase(data_dir, &newer).unwrap();
    newer.attempt_id
}

fn install_newer_attempt_hook(env: &ListingEnv, op: &'static str) {
    let data_dir = env._dir.path().to_path_buf();
    let principal_id = env.authority.principal_id.clone();
    env.chain.lock().unwrap().hooks.insert(
        op,
        Box::new(move || {
            replace_with_a_newer_attempt(&data_dir, &principal_id);
        }),
    );
}

/// R26: two first presses at once -- a double click, two tabs -- are ONE
/// attempt: one record, one Wallet request, one effect. The press that loses
/// the race to record the attempt resumes the one that won.
#[tokio::test]
async fn buy_offer_concurrent_first_presses_raise_one_effect() {
    let env = buy_env().await;
    env.chain.lock().unwrap().slow_purchase_read = true;
    let (first, second) = tokio::join!(
        env.buy_offer(native_buy_body()),
        env.buy_offer(native_buy_body())
    );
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
    let recorded = env.market_purchase().unwrap();
    assert_eq!(
        env.wallet.latest_transaction_approval_request_id().await,
        Some(recorded.acquisition_stage.approval_request_id.clone())
    );
    // And the attempt both answered about completes once.
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env.buy_offer(native_buy_body()).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

#[tokio::test]
async fn buy_offer_prepare_failure_does_not_block_a_new_offer() {
    let env = buy_env().await;
    env.chain.lock().unwrap().prepare_unavailable = true;
    let (_, failed) = env.buy_offer(native_buy_body()).await;
    assert_eq!(failed["status"], "error", "{failed}");
    assert!(env.market_purchase().is_none());
    assert_eq!(env.wallet_transaction_requests().await, 0);

    env.chain.lock().unwrap().prepare_unavailable = false;
    let (_, fresh) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN))
        .await;
    assert_eq!(
        fresh["buy_progress"]["stage"], "allowance_approval",
        "{fresh}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

#[tokio::test]
async fn buy_offer_resends_only_the_approved_transaction_until_it_is_mined() {
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    let attempt = env.market_purchase().unwrap();
    env.wallet.complete_latest_transaction_approval().await;

    // The node refuses the first send and both lookup methods see no
    // transaction. The same approval must drive the next broadcast.
    {
        let mut chain = env.chain.lock().unwrap();
        chain.broadcast_error = Some("insufficient funds for gas".to_string());
        chain.transaction_unseen = true;
    }
    let (_, refused) = env.buy_offer(native_buy_body()).await;
    assert_eq!(refused["status"], "error", "{refused}");
    env.chain.lock().unwrap().broadcast_error = None;
    let (_, waiting) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        waiting["buy_progress"]["stage"], "chain_settlement",
        "{waiting}"
    );
    assert_eq!(
        env.market_purchase().unwrap().attempt_id,
        attempt.attempt_id
    );
    let sends = chain_ops(&env, "broadcast_transaction");
    assert_eq!(sends.len(), 2);
    assert_eq!(
        sends[0]["signed_transaction"],
        sends[1]["signed_transaction"]
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    {
        let mut chain = env.chain.lock().unwrap();
        chain.transaction_unseen = false;
        chain.has_access = true;
    }
    let (_, done) = env.buy_offer(native_buy_body()).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(chain_ops(&env, "broadcast_transaction").len(), 2);
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

#[tokio::test]
async fn buy_offer_preserves_mined_allowance_when_buy_prepare_fails() {
    let env = buy_env().await;
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, first) = env.buy_offer(body.clone()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().prepare_unavailable = true;
    let (_, buy_prepare_failed) = env.buy_offer(body.clone()).await;
    assert_eq!(
        buy_prepare_failed["status"], "error",
        "{buy_prepare_failed}"
    );
    let preserved = env
        .market_purchase()
        .expect("mined allowance attempt must remain persisted when buy prepare fails");
    match &preserved.progress {
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
            confirmed_approval,
            confirmed_buy,
        } => {
            assert!(
                confirmed_approval.is_some(),
                "confirmed allowance must stay preserved"
            );
            assert!(confirmed_buy.is_none());
        }
        other => panic!("expected Pending progress, got {other:?}"),
    }
    assert_eq!(env.wallet_transaction_requests().await, 1);

    env.chain.lock().unwrap().prepare_unavailable = false;
    let (_, resumed) = env.buy_offer(body.clone()).await;
    assert_eq!(
        resumed["buy_progress"]["stage"], "purchase_approval",
        "{resumed}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);

    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env.buy_offer(body).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

/// R26: a slow driver of an older attempt that sees its buy reverted may
/// retire only its OWN attempt -- never a newer one recorded meanwhile.
#[tokio::test]
async fn buy_offer_stale_driver_does_not_retire_a_newer_attempt() {
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().revert_receipt = true;
    // While this driver reads its buy's receipt, a newer attempt takes the
    // record's place.
    install_newer_attempt_hook(&env, "receipt");
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    let kept = env
        .market_purchase()
        .expect("the newer attempt must not be retired by a stale driver");
    assert_eq!(kept.attempt_id, "fedcba9876543210fedcba9876543210");
}

/// R26: a slow driver of an older attempt never overwrites a newer attempt
/// with its own progress.
#[tokio::test]
async fn buy_offer_stale_driver_does_not_overwrite_a_newer_attempt() {
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    env.wallet.complete_latest_transaction_approval().await;
    install_newer_attempt_hook(&env, "receipt");
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["buy_progress"]["resumable"], true, "{answer}");
    let kept = env.market_purchase().unwrap();
    assert_eq!(kept.attempt_id, "fedcba9876543210fedcba9876543210");
    assert!(
        matches!(
            kept.progress,
            crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
                confirmed_buy: None,
                ..
            }
        ),
        "the older attempt's progress must not land on the newer one"
    );
}

/// R25: a declined attempt is dead -- a declined effect is never re-raised or
/// broadcast -- so it is retired, the answer stays the declined outcome, and
/// the next press is a fresh attempt.
#[tokio::test]
async fn buy_offer_retires_a_declined_attempt() {
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    let declined = env.market_purchase().unwrap();
    {
        let mut approvals = env.wallet.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .rev()
            .find(|approval| approval["intent"] == "transaction_intent")
            .unwrap();
        approval["status"] = json!("rejected");
    }
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["buy_progress"]["stage"], "declined", "{answer}");
    assert_eq!(answer["buy_progress"]["resumable"], false, "{answer}");
    assert!(env.market_purchase().is_none());

    let (_, fresh) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        fresh["buy_progress"]["stage"], "purchase_approval",
        "{fresh}"
    );
    let attempt = env.market_purchase().unwrap();
    assert_ne!(
        attempt.acquisition_stage.effect_id,
        declined.acquisition_stage.effect_id
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

/// Dispatched requests keep the same purchase while the wallet result is unknown.
#[tokio::test]
async fn buy_offer_keeps_dispatched_handoff_until_wallet_result() {
    for allowance in [false, true] {
        let env = buy_env().await;
        {
            let mut accounts = env.wallet.accounts.lock().await;
            for account in accounts.iter_mut() {
                account["connector_id"] = json!("wallet-metamask");
                account["proof_type"] = json!("siwe");
                account["signing_status"] = json!("external_connector_available");
            }
        }
        let body = if allowance {
            buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN)
        } else {
            native_buy_body()
        };
        env.buy_offer(body.clone()).await;
        let original = env.market_purchase().unwrap();
        let old_id = env
            .wallet
            .latest_transaction_approval_request_id()
            .await
            .unwrap();
        for status in ["expired", "rejected"] {
            {
                let mut approvals = env.wallet.approvals.lock().await;
                let approval = approvals
                    .iter_mut()
                    .find(|a| a["request_id"] == old_id)
                    .unwrap();
                approval["status"] = json!(status);
                approval["approved_at"] = json!(crate::auth::now_ts() - 2);
            }
            for _ in 0..2 {
                let (_, waiting) = env.buy_offer(body.clone()).await;
                assert_eq!(
                    waiting["buy_progress"]["stage"], "external_wallet_result",
                    "{waiting}"
                );
                assert_eq!(waiting["buy_progress"]["resumable"], true);
                let kept = env.market_purchase().unwrap();
                assert_eq!(kept.attempt_id, original.attempt_id);
                assert_eq!(
                    kept.acquisition_stage.effect_id,
                    original.acquisition_stage.effect_id
                );
                assert_eq!(env.wallet_transaction_requests().await, 1);
                assert_eq!(
                    env.wallet
                        .latest_transaction_approval_request_id()
                        .await
                        .as_ref(),
                    Some(&old_id)
                );
            }
        }

        // A decline reported by the external wallet is a definitive answer.
        {
            let mut approvals = env.wallet.approvals.lock().await;
            let approval = approvals
                .iter_mut()
                .find(|a| a["request_id"] == old_id)
                .unwrap();
            approval["wallet_outcome"] = json!("declined");
        }
        let (_, declined) = env.buy_offer(body.clone()).await;
        assert_eq!(declined["buy_progress"]["stage"], "declined", "{declined}");
        assert!(env.market_purchase().is_none());
        let (_, fresh) = env.buy_offer(body).await;
        assert_eq!(
            fresh["buy_progress"]["stage"],
            if allowance {
                "allowance_approval"
            } else {
                "purchase_approval"
            },
            "{fresh}"
        );
        assert_ne!(
            env.market_purchase().unwrap().attempt_id,
            original.attempt_id
        );
        assert_eq!(env.wallet_transaction_requests().await, 2);
    }
}

/// The ERC-20 path: the allowance approval is recorded and raised first, the
/// buy after it confirms, and each effect is raised exactly once.
#[tokio::test]
async fn buy_offer_completes_an_erc20_offer_in_two_steps() {
    let env = buy_env().await;
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, first) = env.buy_offer(body.clone()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    let recorded = env.market_purchase().unwrap();
    assert!(recorded.approval_stage.is_some());
    assert_eq!(
        recorded.offer.payment_processor.as_deref(),
        Some(LISTING_PAYMENT_PROCESSOR)
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    env.wallet.complete_latest_transaction_approval().await;
    let (_, second) = env.buy_offer(body.clone()).await;
    assert_eq!(
        second["buy_progress"]["stage"], "purchase_approval",
        "{second}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);

    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env.buy_offer(body.clone()).await;
    assert_eq!(done["status"], "ok", "{done}");
    let (_, again) = env.buy_offer(body).await;
    assert_eq!(again["data"], done["data"]);
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

#[tokio::test]
async fn buy_offer_guards_usdc_post_allowance_custody_transition_and_resumes() {
    let pool = listing_pool_fixture(LISTING_KID);
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with_pool(LISTING_FOLDER, &pool),
    )
    .await;
    env.install_known_pool(&pool.descriptor).await;

    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, first) = env.buy_offer(body.clone()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    // Allowance confirms, then hosting custody becomes unavailable before the
    // first buy payment request is raised.
    env.wallet.complete_latest_transaction_approval().await;
    env.clear_known_pools();

    let (_, blocked) = env.buy_offer(body.clone()).await;
    assert_refused(&blocked, "custody_elsewhere");
    assert_eq!(env.wallet_transaction_requests().await, 1);
    let preserved = env.market_purchase().expect("attempt must stay preserved");
    assert!(
        matches!(
            preserved.progress,
            crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
                confirmed_approval: Some(_),
                confirmed_buy: None,
            }
        ),
        "{:?}",
        preserved.progress
    );

    // Once custody returns, the purchase resumes directly to buy approval
    // without requesting a duplicate allowance.
    env.install_known_pool(&pool.descriptor).await;
    let (_, resumed) = env.buy_offer(body.clone()).await;
    assert_eq!(
        resumed["buy_progress"]["stage"], "purchase_approval",
        "{resumed}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);

    // Removing custody after the buy request is raised must never block
    // reconciliation of the already-raised payment.
    env.clear_known_pools();
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env.buy_offer(body).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(env.wallet_transaction_requests().await, 2);
}

/// The native offer's recorded terms, as `attempt_in_progress` states them.
fn recorded_native_offer() -> Value {
    json!({
        "seller": LISTING_NATIVE_SELLER,
        "quantity": "0x1",
        "price": LISTING_NATIVE_PRICE,
        "pay_token": LISTING_NATIVE_PAY_TOKEN,
        "payment_processor": null,
    })
}

/// R28 (SM-I1): a press for another seller, or other terms, while a recorded
/// attempt has no confirmed buy, is told which purchase is in progress. It
/// drives nothing: no Wallet request, the record untouched. The recorded
/// terms still resume it.
#[tokio::test]
async fn buy_offer_answers_attempt_in_progress_for_other_terms() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    let recorded = env.market_purchase().unwrap();

    for body in [
        // Another seller of the same item.
        buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN),
        // The same seller at another price.
        buy_offer_body(LISTING_NATIVE_SELLER, "0x1", LISTING_NATIVE_PAY_TOKEN),
        // The same seller and price in another pay token.
        buy_offer_body(
            LISTING_NATIVE_SELLER,
            LISTING_NATIVE_PRICE,
            LISTING_PAY_TOKEN,
        ),
    ] {
        let (status, answer) = env.buy_offer(body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_refused(&answer, "attempt_in_progress");
        assert_eq!(answer["current"], recorded_native_offer(), "{answer}");
        assert!(answer.get("buy_progress").is_none(), "{answer}");
    }
    assert_eq!(
        env.wallet_transaction_requests().await,
        1,
        "a press on other terms must never raise, or re-raise, an effect"
    );
    assert_eq!(env.market_purchase().unwrap(), recorded);

    // The recorded terms resume the one attempt.
    let (_, resumed) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        resumed["buy_progress"]["stage"], "purchase_approval",
        "{resumed}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

/// R28 under a race: two first presses for DIFFERENT sellers at once are one
/// attempt. The press that loses the race to record it is told which one is
/// in progress; nothing of its own is raised.
#[tokio::test]
async fn buy_offer_concurrent_presses_for_two_sellers_raise_one_effect() {
    let env = buy_env().await;
    env.chain.lock().unwrap().slow_purchase_read = true;
    let erc20 = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (first, second) = tokio::join!(env.buy_offer(native_buy_body()), env.buy_offer(erc20));
    let answers = [first.1, second.1];
    let waiting = answers
        .iter()
        .filter(|answer| answer.get("buy_progress").is_some())
        .count();
    let refused = answers
        .iter()
        .filter(|answer| answer["code"] == "attempt_in_progress")
        .count();
    assert_eq!((waiting, refused), (1, 1), "{answers:#?}");
    assert_eq!(
        env.wallet_transaction_requests().await,
        1,
        "two presses must never be two payments"
    );
    let recorded = env.market_purchase().unwrap();
    let in_progress = answers
        .iter()
        .find(|answer| answer["code"] == "attempt_in_progress")
        .unwrap();
    assert_eq!(
        in_progress["current"]["seller"].as_str(),
        Some(recorded.offer.seller.as_str()),
        "the refusal names the attempt that was recorded"
    );
}

/// R28's limit: once the recorded attempt's buy is confirmed on chain, the
/// money has moved. Any press finishes that purchase, whatever it names.
#[tokio::test]
async fn buy_offer_finishes_a_confirmed_buy_whatever_the_press_names() {
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    // An attempt that knows its KID completes on the chain's access grant,
    // so it can be confirmed and still waiting.
    record_the_kid(&env);
    env.wallet.complete_latest_transaction_approval().await;
    // The buy confirms; the grant is not readable yet.
    let (_, waiting) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        waiting["buy_progress"]["stage"], "access_evidence",
        "{waiting}"
    );
    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN))
        .await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

/// A listing-package purchase of the item this Home's person has begun
/// (`buy`), recorded exactly as that path records one before its first effect.
fn pending_listing_purchase(
    principal_id: &str,
    address: &str,
) -> crate::protected_content_runtime::RuntimeCustodyPurchaseRecord {
    let stage = crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord {
        stage: "buy".to_string(),
        effect_id: "runtime-effect:22222222222222222222222222222222".to_string(),
        approval_request_id: "wallet-request:22222222222222222222222222222222".to_string(),
        request_sha256: format!("sha256:{}", "44".repeat(32)),
        chain_namespace: "eip155:8453".to_string(),
        network: "base-mainnet".to_string(),
        to: LISTING_MARKET_CONTRACT.to_string(),
        value: LISTING_NATIVE_PRICE.to_string(),
        data: LISTING_MARKET_BUY_DATA.to_string(),
    };
    crate::protected_content_runtime::RuntimeCustodyPurchaseRecord {
        attempt_id: None,
        schema: crate::protected_content_runtime::RUNTIME_PURCHASE_SCHEMA_V1.to_string(),
        principal_id: principal_id.to_string(),
        profile_did: "did:key:z6MkListingPurchaseFixture".to_string(),
        mint_id: "ab".repeat(32),
        content_id: "content:listing-purchase-fixture".to_string(),
        cid: LISTING_COVER.to_string(),
        listing_sha256: format!("sha256:{}", "55".repeat(32)),
        seller_address: LISTING_NATIVE_SELLER.to_string(),
        chain_namespace: "eip155:8453".to_string(),
        network: "base-mainnet".to_string(),
        // The listing names the item in its own spelling; the key compares
        // without regard to case.
        ledger: LISTING_LEDGER.to_ascii_uppercase().replacen("0X", "0x", 1),
        token_id: LISTING_TOKEN_ID.to_string(),
        operative: LISTING_OPERATIVE.to_string(),
        price: LISTING_NATIVE_PRICE.to_string(),
        pay_token: LISTING_NATIVE_PAY_TOKEN.to_string(),
        payment_processor: None,
        availability_receipt_digest: format!("sha256:{}", "66".repeat(32)),
        account_id: "wallet-account-listing-fixture".to_string(),
        address: address.to_string(),
        approval_stage: None,
        acquisition_stage: stage,
        acquisition: crate::protected_content_runtime::RuntimeCustodyAcquisitionV1::Bought,
        capsule_uri: None,
        progress: crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
            confirmed_approval: None,
            confirmed_buy: None,
        },
        created_at: 1,
        updated_at: 1,
    }
}

/// The same listing-package purchase, completed: this person owns the item.
fn completed_listing_purchase(
    principal_id: &str,
    address: &str,
) -> crate::protected_content_runtime::RuntimeCustodyPurchaseRecord {
    let mut purchase = pending_listing_purchase(principal_id, address);
    purchase.progress =
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete {
            terminal: super::library::completed_market_terminal_for_test(),
        };
    purchase
}

/// Record the item's KID on the recorded attempt, as an attempt recorded
/// before R46 names it.
fn record_the_kid(env: &ListingEnv) {
    let mut recorded = serde_json::to_value(env.market_purchase().unwrap()).unwrap();
    recorded["item"]["kid"] = json!(LISTING_KID);
    crate::protected_content_market::persist_runtime_market_purchase(
        env._dir.path(),
        &serde_json::from_value(recorded).unwrap(),
    )
    .unwrap();
}

/// R29 (SM-I2): one purchase per item across both paths. A listing-package
/// purchase of this item already under way refuses a market attempt before
/// anything is read, recorded or raised.
#[tokio::test]
async fn buy_offer_refuses_an_item_the_listing_path_is_buying() {
    let env = buy_env().await;
    crate::protected_content_runtime::persist_runtime_custody_purchase(
        env._dir.path(),
        &pending_listing_purchase(&env.authority.principal_id, &env.buyer_address),
    )
    .unwrap();
    let (status, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_refused(&answer, "attempt_in_progress");
    assert_eq!(answer["current"], Value::Null, "{answer}");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());

    // Another person's listing purchase on the same Home is not this one's.
    let env = buy_env().await;
    crate::protected_content_runtime::persist_runtime_custody_purchase(
        env._dir.path(),
        &pending_listing_purchase("someone-else", &env.buyer_address),
    )
    .unwrap();
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "purchase_approval",
        "{answer}"
    );
}

/// R43 (m2): a listing-package purchase record this Home cannot read may be
/// a purchase under way, so the buy is refused as unavailable -- nothing
/// raised, nothing recorded -- rather than started beside it.
#[cfg(unix)]
#[tokio::test]
async fn buy_offer_is_unavailable_while_the_purchase_ledger_is_unreadable() {
    use std::os::unix::fs::PermissionsExt as _;
    let env = buy_env().await;
    let recorded = pending_listing_purchase(&env.authority.principal_id, &env.buyer_address);
    crate::protected_content_runtime::persist_runtime_custody_purchase(env._dir.path(), &recorded)
        .unwrap();
    let record_path = walk_files(env._dir.path())
        .into_iter()
        .find(|path| path.ends_with(format!("{}.json", recorded.mint_id)))
        .unwrap();
    std::fs::set_permissions(&record_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (status, answer) = env.buy_offer(native_buy_body()).await;
    std::fs::set_permissions(&record_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["code"], "library_error", "{answer}");
    assert_eq!(
        answer["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE,
        "{answer}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

fn walk_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                pending.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out
}

/// R33 (PS-M11): "your own offer" is answered only about a seller the chain
/// shows holding a live offer. Any other address is simply no offer, so the
/// page cannot use `buy_offer` to test whether an address is this Home's.
#[tokio::test]
async fn buy_offer_answers_own_offer_only_for_a_live_seller() {
    let env = buy_env().await;
    let own = env.buyer_address.to_ascii_lowercase();
    let (status, answer) = env
        .buy_offer(buy_offer_body(
            &own,
            LISTING_NATIVE_PRICE,
            LISTING_NATIVE_PAY_TOKEN,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_refused(&answer, "terms_changed");
    assert_eq!(answer["current"], Value::Null, "{answer}");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

/// R35 (PS-M8): an ERC-20 offer the chain names no processor for is never
/// stated -- the listing refuses it, and so does `terms_changed`.
#[tokio::test]
async fn buy_offer_terms_changed_never_states_an_erc20_offer_without_a_processor() {
    let env = buy_env().await;
    env.chain.lock().unwrap().offers = Some(json!([{
        "seller": LISTING_SELLER,
        "quantity": "0x2710",
        "price": "0xf4240",
        "pay_token": LISTING_PAY_TOKEN,
    }]));
    let (_, answer) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0x1", LISTING_PAY_TOKEN))
        .await;
    assert_refused(&answer, "terms_changed");
    assert_eq!(answer["current"], Value::Null, "{answer}");
    assert_eq!(env.wallet_transaction_requests().await, 0);
}

/// R31 (SM-I4): a node's own sentence can name the buyer's account. No
/// Marketplace buy answer carries it -- not in `message`, not in `detail`.
#[tokio::test]
async fn buy_offer_answers_never_carry_an_account_address() {
    let env = buy_env().await;
    env.buy_offer(native_buy_body()).await;
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().broadcast_error = Some(format!(
        "EVM RPC request rejected: eth_sendRawTransaction: code -32000: insufficient funds for gas * price + value: address {} have 0 want 10000000000000000",
        env.buyer_address
    ));
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    let bare = env
        .buyer_address
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    let serialized = serde_json::to_string(&answer).unwrap().to_ascii_lowercase();
    assert!(
        !serialized.contains(&bare),
        "the page must never learn this Home's account: {serialized}"
    );
    assert!(
        answer["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("insufficient funds")),
        "the cause is still told, without the address: {answer}"
    );
}

// --- R46: a purchase rests on the chain's terms only ------------------------

/// The item's own folder, holding its shared document, which this Home
/// cannot read (a gateway timeout).
fn unreadable_document() -> ListingContentFixture {
    let mut content = content_with(
        LISTING_FOLDER,
        "metadata.json",
        &elastos_v1_metadata(LISTING_KID),
    );
    content.unreadable_paths.push("metadata.json".to_string());
    content
}

/// Every request the chain was asked with the op `op`.
fn chain_ops(env: &ListingEnv, op: &str) -> Vec<Value> {
    env.chain
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|request| request["op"] == op)
        .cloned()
        .collect()
}

/// The item's KID as its purchase record states it, `None` when unknown.
fn recorded_kid(env: &ListingEnv) -> Option<Value> {
    let record = env.market_purchase().expect("a recorded market purchase");
    serde_json::to_value(&record.item)
        .unwrap()
        .get("kid")
        .cloned()
        .filter(|kid| !kid.is_null())
}

/// A fresh buy requires readable, compatible shared metadata (`metadata.json`),
/// a reachable custody pool, and a readable KID binding before raising any
/// Wallet request.
#[tokio::test]
async fn buy_offer_reaches_the_wallet_while_the_item_document_cannot_be_read() {
    for (case, content) in [
        ("document unreadable", unreadable_document()),
        ("document absent", ListingContentFixture::default()),
    ] {
        let env = ListingEnv::new(chain_with_item(LISTING_FOLDER, LISTING_KID), content).await;
        let (_, answer) = env.buy_offer(native_buy_body()).await;
        assert_refused(&answer, "compatibility_unverified");
        assert_eq!(env.wallet_transaction_requests().await, 0, "{case}");
        assert!(env.market_purchase().is_none(), "{case}");
        assert!(
            chain_ops(&env, "resolve_protected_content_kid_binding").is_empty(),
            "{case}: a KID binding was asked"
        );
    }

    // Valid pool fixture without an installed known pool -> custody_elsewhere.
    let pool = listing_pool_fixture(LISTING_KID);
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with_pool(LISTING_FOLDER, &pool),
    )
    .await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "custody_elsewhere");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());

    // Valid pool fixture with known pool installed but KID binding unreadable
    // -> fails closed as unavailable without raising a Wallet request.
    let pool = listing_pool_fixture(LISTING_KID);
    let mut binding_unavailable = chain_with_item(LISTING_FOLDER, LISTING_KID);
    binding_unavailable.kid_binding_unavailable = true;
    let env = ListingEnv::new(
        binding_unavailable,
        content_with_pool(LISTING_FOLDER, &pool),
    )
    .await;
    env.install_known_pool(&pool.descriptor).await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["code"], "library_error", "{answer}");
    assert_eq!(
        answer["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE,
        "{answer}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());

    // With known pool installed, readable KID binding, and reachable encrypted
    // content identity -> reaches Wallet.
    let env = buy_env().await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "purchase_approval",
        "pool reachable and binding valid: {answer}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert!(env.market_purchase().is_some());
    assert_eq!(
        env.content_paths(),
        vec![
            "metadata.json",
            crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH
        ]
    );
}

/// Before payment a fresh buy reads `metadata.json` once plus a bounded
/// encrypted-content probe (`identity.bin` / `_elastos_object.json`) -- never
/// `manifest.json` or media segments. The KID binding check uses only the KID
/// named by `metadata.json`, never a KID supplied by the page, and the
/// purchase attempt still records no KID.
#[tokio::test]
async fn buy_offer_reads_no_document_before_the_wallet_and_records_no_kid() {
    let env = buy_env().await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "purchase_approval",
        "{answer}"
    );
    let bindings = chain_ops(&env, "resolve_protected_content_kid_binding");
    assert!(
        !bindings.is_empty(),
        "prepayment custody checks metadata KID"
    );
    assert!(
        bindings
            .iter()
            .all(|request| request["content_access_id"] == LISTING_KID),
        "only metadata.json KID is checked: {bindings:?}"
    );
    let paths = env.content_paths();
    assert_eq!(
        paths,
        vec![
            "metadata.json",
            crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH
        ],
        "a buy reads only metadata.json and the lightweight content probe: {paths:?}"
    );
    assert_eq!(recorded_kid(&env), None, "the attempt records no KID");

    // Another item's KID, sent by the page, is never queried or recorded.
    let env = buy_env().await;
    let mut body = native_buy_body();
    body["item"]["kid"] = json!(LISTING_OTHER_KID);
    let (_, answer) = env.buy_offer(body).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "purchase_approval",
        "{answer}"
    );
    let bindings = chain_ops(&env, "resolve_protected_content_kid_binding");
    assert!(!bindings.is_empty());
    assert!(
        bindings
            .iter()
            .all(|request| request["content_access_id"] == LISTING_KID),
        "page-supplied KID must never be queried: {bindings:?}"
    );
    assert_eq!(recorded_kid(&env), None);
}

/// R46: the purchase completes on the chain's own receipt with the KID
/// unknown -- `item.kid` is `null` -- and adoption, after payment, learns the
/// KID from the shared document once it is readable, checks it against the
/// chain's binding, and only then records it.
#[tokio::test]
async fn buy_offer_completes_with_an_unknown_kid_and_adoption_learns_it() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    let bindings_before_adoption = chain_ops(&env, "resolve_protected_content_kid_binding").len();
    env.content
        .lock()
        .unwrap()
        .unreadable_paths
        .push("metadata.json".to_string());
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (status, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "ok", "{answer}");
    let complete = answer["data"].clone();
    assert_eq!(complete["item"]["kid"], Value::Null, "{complete}");
    assert_eq!(complete["item"]["operative"], LISTING_OPERATIVE);
    assert_eq!(complete["adoption"], "pending", "{complete}");
    assert!(matches!(
        env.market_purchase().unwrap().progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
    ));
    assert_eq!(recorded_kid(&env), None);
    assert_eq!(env.wallet_transaction_requests().await, 1);

    env.content.lock().unwrap().unreadable_paths.clear();
    env.chain.lock().unwrap().has_access = true;
    let (_, again) = env.buy_offer(native_buy_body()).await;
    assert_eq!(again["status"], "ok", "{again}");
    assert_eq!(again["data"]["item"]["kid"], LISTING_KID, "{again}");
    let bindings = chain_ops(&env, "resolve_protected_content_kid_binding");
    assert!(
        bindings.len() > bindings_before_adoption,
        "adoption checks the binding"
    );
    assert!(bindings
        .iter()
        .all(|request| request["content_access_id"] == LISTING_KID));
    let access = chain_ops(&env, "resolve_protected_content_purchase_access");
    assert!(
        !access.is_empty(),
        "adoption reads the access with that KID"
    );
    assert!(access
        .iter()
        .all(|request| request["content_access_id"] == LISTING_KID));
    assert_eq!(recorded_kid(&env), Some(json!(LISTING_KID)));
    // R50: the completion's item-keyed evidence gave way to the KID's own
    // answer, the one the open path asks for.
    let record = env.market_purchase().unwrap();
    let crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { terminal } =
        &record.progress
    else {
        panic!("complete");
    };
    let evidence = terminal.access_evidence.as_ref().expect("access evidence");
    assert_eq!(evidence.content_access_id.as_deref(), Some(LISTING_KID));
    assert_eq!(
        (evidence.ledger.as_deref(), evidence.token_id.as_deref()),
        (None, None)
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

/// The same item held through a channel, with no purchase here.
#[tokio::test]
async fn a_granted_foreign_item_answers_foreign_to_open() {
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with(LISTING_FOLDER, "metadata.json", &lit_metadata(LISTING_KID)),
    )
    .await;
    // Without access the answer is about access, not about the item.
    let (_, answer) = env.download_owned_copy(&native_buy_body()["item"]).await;
    assert_refused(&answer, "no_access");
    env.chain.lock().unwrap().has_access = true;
    let (_, answer) = env.download_owned_copy(&native_buy_body()["item"]).await;
    assert_refused(&answer, "foreign");
}

/// R46/H5: a document whose KID the chain binds to another item is refused
/// before Wallet approval on a fresh buy; if the binding changes after an
/// attempt was already raised, adoption refuses it as foreign without
/// recording a KID or mint.
#[tokio::test]
async fn adoption_refuses_a_document_whose_kid_the_chain_binds_elsewhere() {
    let mut chain = chain_with_item(LISTING_FOLDER, LISTING_KID);
    chain.bindings.insert(
        LISTING_KID.to_string(),
        (
            LISTING_LEDGER.to_string(),
            LISTING_OTHER_TOKEN_ID.to_string(),
        ),
    );
    let fresh_env = ListingEnv::new(
        chain,
        content_with_pool(LISTING_FOLDER, &listing_pool_fixture(LISTING_KID)),
    )
    .await;
    let (_, refused) = fresh_env.buy_offer(native_buy_body()).await;
    assert_refused(&refused, "compatibility_unverified");
    assert_eq!(fresh_env.wallet_transaction_requests().await, 0);
    assert!(fresh_env.market_purchase().is_none());

    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    env.chain.lock().unwrap().bindings.insert(
        LISTING_KID.to_string(),
        (
            LISTING_LEDGER.to_string(),
            LISTING_OTHER_TOKEN_ID.to_string(),
        ),
    );
    env.content
        .lock()
        .unwrap()
        .unreadable_paths
        .push("metadata.json".to_string());
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (status, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    env.content.lock().unwrap().unreadable_paths.clear();
    env.chain.lock().unwrap().has_access = true;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(answer["data"]["adoption"], "foreign", "{answer}");
    assert_eq!(answer["data"]["item"]["kid"], Value::Null, "{answer}");
    let record = env.market_purchase().unwrap();
    assert_eq!(record.adopted_mint_id, None);
    assert_eq!(recorded_kid(&env), None);
    assert!(
        crate::protected_content_runtime::runtime_custody_listing_chain_index(
            env._dir.path(),
            &env.authority.principal_id,
        )
        .unwrap()
        .is_empty(),
        "a mismatched document gets no listing record"
    );
}

/// R46: a KID adoption cannot check against the chain stays unknown, and
/// adoption stays `pending` for the next answer (or Download copy) to retry.
#[tokio::test]
async fn adoption_stays_pending_while_the_kid_binding_cannot_be_read() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    env.content
        .lock()
        .unwrap()
        .unreadable_paths
        .push("metadata.json".to_string());
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (status, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    env.content.lock().unwrap().unreadable_paths.clear();
    {
        let mut chain = env.chain.lock().unwrap();
        chain.kid_binding_unavailable = true;
        chain.has_access = true;
    }
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(answer["data"]["adoption"], "pending", "{answer}");
    assert_eq!(answer["data"]["item"]["kid"], Value::Null, "{answer}");
    assert_eq!(recorded_kid(&env), None);
}

/// An attempt recorded before R46 names its KID. It resumes on that KID:
/// the access evidence is asked with it, as before.
#[tokio::test]
async fn buy_offer_finishes_an_attempt_recorded_with_its_kid() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    // The pre-payment ownership check knew no KID yet: it asked by the item.
    let item_reads_before_the_kid = chain_ops(&env, "resolve_protected_content_item_access").len();
    let mut recorded = serde_json::to_value(env.market_purchase().unwrap()).unwrap();
    recorded["item"]["kid"] = json!(LISTING_KID);
    crate::protected_content_market::persist_runtime_market_purchase(
        env._dir.path(),
        &serde_json::from_value(recorded).unwrap(),
    )
    .unwrap();
    env.wallet.complete_latest_transaction_approval().await;

    // No grant yet: the recorded KID's access is what completion waits on.
    let (_, waiting) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        waiting["buy_progress"]["stage"], "access_evidence",
        "{waiting}"
    );
    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env.buy_offer(native_buy_body()).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(done["data"]["item"]["kid"], LISTING_KID, "{done}");
    let access = chain_ops(&env, "resolve_protected_content_purchase_access");
    assert!(!access.is_empty());
    assert!(access
        .iter()
        .all(|request| request["content_access_id"] == LISTING_KID));
    // R50: once the KID is known the content-id read answers; the
    // item-keyed read is only for an item whose KID is unknown.
    assert_eq!(
        chain_ops(&env, "resolve_protected_content_item_access").len(),
        item_reads_before_the_kid
    );
    let record = env.market_purchase().unwrap();
    let crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { terminal } =
        &record.progress
    else {
        panic!("complete");
    };
    let evidence = terminal.access_evidence.as_ref().expect("access evidence");
    assert_eq!(evidence.content_access_id.as_deref(), Some(LISTING_KID));
    assert_eq!(evidence.ledger, None);
}

/// R46: the offers are the terms a buy is made on. A chain that cannot state
/// them is still an unavailable purchase, as the page knows it: nothing is
/// raised and nothing is recorded.
#[tokio::test]
async fn buy_offer_is_unavailable_while_the_offers_cannot_be_read() {
    let mut chain = chain_with_item(LISTING_FOLDER, LISTING_KID);
    chain.offers_unavailable = true;
    let env = ListingEnv::new(chain, unreadable_document()).await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["status"], "error", "{answer}");
    assert_eq!(answer["code"], "library_error", "{answer}");
    assert_eq!(
        answer["message"], "Runtime custody purchase is unavailable",
        "{answer}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

/// The item-keyed access reads this env's chain was asked, as
/// `(ledger, token_id, block)`.
fn item_access_reads(env: &ListingEnv) -> Vec<(Value, Value, Value)> {
    chain_ops(env, "resolve_protected_content_item_access")
        .into_iter()
        .map(|request| {
            (
                request["ledger"].clone(),
                request["token_id"].clone(),
                request["block"].clone(),
            )
        })
        .collect()
}

/// R50: this person already holds the item through another Home (or
/// ela.city) -- no record here says so, and the KID is unknown -- yet the
/// chain grants their buyer account access to the item. The press is refused
/// as `already_owned` before anything is raised: never a second payment.
#[tokio::test]
async fn buy_offer_refuses_an_item_owned_through_another_home_with_an_unknown_kid() {
    let mut chain = chain_with_item(LISTING_FOLDER, LISTING_KID);
    chain.has_access = true;
    let env = ListingEnv::new(chain, unreadable_document()).await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "already_owned");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
    assert_eq!(
        item_access_reads(&env),
        vec![(
            json!(LISTING_LEDGER),
            json!(LISTING_TOKEN_ID),
            json!("latest")
        )]
    );
    let asked = chain_ops(&env, "resolve_protected_content_item_access");
    assert!(asked[0]["wallet"]
        .as_str()
        .unwrap()
        .eq_ignore_ascii_case(&env.buyer_address));
    assert!(chain_ops(&env, "resolve_protected_content_purchase_access").is_empty());
    assert!(chain_ops(&env, "resolve_protected_content_kid_binding").is_empty());

    // A chain that cannot answer fails closed: nothing starts on an unknown.
    let mut chain = chain_with_item(LISTING_FOLDER, LISTING_KID);
    chain.access_unanswered = true;
    let env = ListingEnv::new(
        chain,
        content_with(
            LISTING_FOLDER,
            "metadata.json",
            &elastos_v1_metadata(LISTING_KID),
        ),
    )
    .await;
    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_eq!(answer["code"], "library_error", "{answer}");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

/// R50: a purchase whose KID is unknown completes on the chain's access
/// answer for the item -- not on the mined receipt alone -- and its terminal
/// record carries that evidence, keyed by the item.
#[tokio::test]
async fn buy_offer_completes_a_kidless_purchase_on_item_access_evidence() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    env.content
        .lock()
        .unwrap()
        .unreadable_paths
        .push("metadata.json".to_string());
    env.wallet.complete_latest_transaction_approval().await;

    // Mined with status 0x1, but the chain grants no access yet: waiting.
    let (_, waiting) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        waiting["buy_progress"]["stage"], "access_evidence",
        "{waiting}"
    );
    assert!(matches!(
        env.market_purchase().unwrap().progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending { .. }
    ));

    env.chain.lock().unwrap().has_access = true;
    let (_, done) = env.buy_offer(native_buy_body()).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(done["data"]["item"]["kid"], Value::Null, "{done}");
    let record = env.market_purchase().unwrap();
    let crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { terminal } =
        &record.progress
    else {
        panic!("complete: {:?}", record.progress);
    };
    let evidence = terminal
        .access_evidence
        .as_ref()
        .expect("a KID-less completion carries access evidence");
    assert!(evidence.has_access);
    assert_eq!(
        evidence.schema,
        "elastos.chain.protected-content-item-access/v1"
    );
    assert_eq!(evidence.ledger.as_deref(), Some(LISTING_LEDGER));
    assert_eq!(evidence.token_id.as_deref(), Some(LISTING_TOKEN_ID));
    assert_eq!(evidence.content_access_id, None);
    assert!(evidence.wallet.eq_ignore_ascii_case(&env.buyer_address));
    assert_eq!(evidence.chain_id, 8453);
    assert!(item_access_reads(&env)
        .iter()
        .all(|(ledger, token_id, block)| *ledger == LISTING_LEDGER
            && *token_id == LISTING_TOKEN_ID
            && *block == "latest"));
    assert!(chain_ops(&env, "resolve_protected_content_purchase_access").is_empty());
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

#[tokio::test]
async fn buy_offer_returns_typed_allowance_reverted_and_cannot_land_codes() {
    let env = buy_env().await;
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, first) = env.buy_offer(body.clone()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().revert_receipt = true;
    let (_, reverted) = env.buy_offer(body).await;
    assert_eq!(reverted["status"], "error", "{reverted}");
    assert_eq!(reverted["code"], "allowance_reverted", "{reverted}");
    assert!(env.market_purchase().is_none());
    let err = anyhow::Error::new(RuntimeMarketBuyRefusal::TransactionCannotLand);
    let rendered = crate::library::provider_error_from_for_test(&err);
    assert_eq!(rendered["code"], "transaction_cannot_land", "{rendered}");
}

/// What the node says when its gas estimate of a stage reverts for `reason`.
fn estimate_refusal(reason: &str) -> String {
    format!(
        "EVM RPC request rejected: eth_estimateGas: code 3: execution reverted: ERC20: {reason}"
    )
}

/// A buyer holding less of the pay token than the price is refused before
/// the allowance approval, so no gas is spent on a buy the chain would refuse.
#[tokio::test]
async fn buy_offer_refuses_an_unfunded_buyer_before_any_wallet_request() {
    let env = buy_env().await;
    env.chain.lock().unwrap().token_balance = Some("0xf423f".into());
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, answer) = env.buy_offer(body.clone()).await;
    assert_refused(&answer, "insufficient_balance");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());

    // Funded, the same press raises the allowance approval.
    env.chain.lock().unwrap().token_balance = Some("0xf4240".into());
    let (_, answer) = env.buy_offer(body).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "allowance_approval",
        "{answer}"
    );
}

/// An unreadable balance refuses nothing: the chain decides at the buy.
#[tokio::test]
async fn buy_offer_goes_ahead_when_the_balance_cannot_be_read() {
    let env = buy_env().await;
    env.chain.lock().unwrap().token_balance = Some("not a quantity".into());
    let (_, answer) = env
        .buy_offer(buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN))
        .await;
    assert_eq!(
        answer["buy_progress"]["stage"], "allowance_approval",
        "{answer}"
    );
}

/// The chain refuses the buy at its estimate for funds after the allowance
/// was approved: the answer says so, nothing more is raised, and the attempt
/// is kept with its approval, so the press after funding asks only for the buy.
#[tokio::test]
async fn buy_offer_keeps_the_attempt_when_the_buy_estimate_is_refused_for_funds() {
    let env = buy_env().await;
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    env.buy_offer(body.clone()).await;
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().prepare_error =
        Some(estimate_refusal("transfer amount exceeds balance"));

    let (_, answer) = env.buy_offer(body.clone()).await;
    assert_refused(&answer, "insufficient_balance");
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert!(env.market_purchase().is_some());

    env.chain.lock().unwrap().prepare_error = None;
    let (_, answer) = env.buy_offer(body.clone()).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "purchase_approval",
        "{answer}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);

    // A payment can use the entire balance. Checking it again must collect
    // the same purchase, even when a fresh order would now be refused.
    let pending = env.market_purchase().unwrap();
    env.wallet.complete_latest_transaction_approval().await;
    {
        let mut chain = env.chain.lock().unwrap();
        chain.token_balance = Some("0x0".into());
        chain.has_access = true;
    }
    let (_, done) = env.buy_offer(body.clone()).await;
    assert_eq!(done["status"], "ok", "{done}");
    let (_, reopened) = env.buy_offer(body).await;
    assert_eq!(reopened["data"], done["data"]);
    assert_eq!(env.wallet_transaction_requests().await, 2);
    assert_eq!(
        env.market_purchase().unwrap().attempt_id,
        pending.attempt_id
    );
}

/// Any other revert at the estimate stays the plain failure, attempt kept (M1).
#[tokio::test]
async fn buy_offer_answers_plain_failure_on_any_other_estimate_revert() {
    let env = buy_env().await;
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    env.buy_offer(body.clone()).await;
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().prepare_error = Some(
        "EVM RPC request rejected: eth_estimateGas: code 3: execution reverted: listing closed"
            .into(),
    );
    let (_, answer) = env.buy_offer(body).await;
    assert_eq!(answer["code"], "library_error", "{answer}");
    assert_eq!(
        answer["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE
    );
    assert!(env.market_purchase().is_some());
}

/// An ERC-20 buyer holding enough pay token but zero native ETH for fees is
/// refused with `insufficient_gas` before any Wallet approval is requested.
#[tokio::test]
async fn buy_offer_refuses_zero_gas_erc20_buyer_before_any_wallet_request() {
    let env = buy_env().await;
    {
        let mut chain = env.chain.lock().unwrap();
        chain.token_balance = Some("0xf4240".into());
        chain.native_balance = Some("0x0".into());
    }
    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, answer) = env.buy_offer(body.clone()).await;
    assert_refused(&answer, "insufficient_gas");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());

    // Funded with ETH for gas, the same press raises the allowance approval.
    env.chain.lock().unwrap().native_balance = Some("0x38d7ea4c68000".into());
    let (_, answer) = env.buy_offer(body).await;
    assert_eq!(
        answer["buy_progress"]["stage"], "allowance_approval",
        "{answer}"
    );
}

/// Former-owner repurchase (#788): a historical completed purchase is distinct
/// from current on-chain ownership. Active owners still get duplicate-payment
/// protection, chain errors fail closed, pending attempts resume unchanged, and
/// former owners whose access transferred archive their prior record and buy
/// again with a fresh attempt_id and fresh explicit Wallet consent.
#[tokio::test]
async fn buy_offer_distinguishes_former_owner_from_active_owner_and_preserves_history() {
    let env = buy_env().await;
    let body = native_buy_body();

    // 1) Initial purchase completes with on-chain access granted.
    let (_, ask1) = env.buy_offer(body.clone()).await;
    assert_eq!(ask1["buy_progress"]["stage"], "purchase_approval", "{ask1}");
    let first = env.market_purchase().expect("first attempt recorded");
    // While Pending and has_access == false, pressing Buy again resumes without duplicating.
    let (_, resume_pending) = env.buy_offer(body.clone()).await;
    assert_eq!(resume_pending["buy_progress"]["stage"], "purchase_approval");
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert_eq!(env.market_purchase().unwrap().attempt_id, first.attempt_id);

    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, done1) = env.buy_offer(body.clone()).await;
    assert_eq!(done1["status"], "ok", "{done1}");

    // 2) Active owner (Complete + has_access == true): duplicate-payment protected.
    let (_, owned_again) = env.buy_offer(body.clone()).await;
    assert_eq!(owned_again["status"], "ok", "{owned_again}");
    assert_eq!(env.wallet_transaction_requests().await, 1);

    // 3) Chain error on completed record fails closed (0 new Wallet tx, record kept).
    env.chain.lock().unwrap().has_access = false;
    env.chain.lock().unwrap().access_unanswered = true;
    let (_, err_answer) = env.buy_offer(body.clone()).await;
    assert_eq!(err_answer["code"], "library_error", "{err_answer}");
    assert_eq!(env.wallet_transaction_requests().await, 1);
    assert_eq!(env.market_purchase().unwrap().attempt_id, first.attempt_id);

    // 4) Former owner (Complete + has_access == false): old record archived in
    // history/, fresh attempt_id created, fresh explicit Wallet approval raised.
    env.chain.lock().unwrap().access_unanswered = false;
    let (_, rebuy_ask) = env.buy_offer(body.clone()).await;
    assert_eq!(
        rebuy_ask["buy_progress"]["stage"], "purchase_approval",
        "{rebuy_ask}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);
    let second = env.market_purchase().expect("second attempt recorded");
    assert_ne!(second.attempt_id, first.attempt_id);

    let history_root = env._dir.path().join("protected-content/market-purchases");
    let mut archived_found = false;
    for entry in std::fs::read_dir(&history_root).unwrap().flatten() {
        let hist_dir = entry.path().join("history");
        if hist_dir.is_dir() {
            for h in std::fs::read_dir(&hist_dir).unwrap().flatten() {
                let raw: Value = serde_json::from_slice(&std::fs::read(h.path()).unwrap()).unwrap();
                if raw["attempt_id"] == json!(first.attempt_id) {
                    archived_found = true;
                }
            }
        }
    }
    assert!(
        archived_found,
        "previous completed purchase must remain archived in history/"
    );

    // 5) Listing-package completed purchase with has_access == false also archives cleanly.
    let env2 = buy_env().await;
    let prior_listing =
        completed_listing_purchase(&env2.authority.principal_id, &env2.buyer_address);
    crate::protected_content_runtime::persist_runtime_custody_purchase(
        env2._dir.path(),
        &prior_listing,
    )
    .unwrap();
    let (_, rebuy_listing) = env2.buy_offer(native_buy_body()).await;
    assert_eq!(
        rebuy_listing["buy_progress"]["stage"], "purchase_approval",
        "{rebuy_listing}"
    );
    assert_eq!(env2.wallet_transaction_requests().await, 1);
    assert!(env2
        ._dir
        .path()
        .join("protected-content/purchases-history")
        .is_dir());
}

/// Switching the default Wallet account to B must never query B's balance to
/// archive account A's active market or listing purchase records.
#[tokio::test]
async fn buy_offer_preserves_other_accounts_active_purchase_record() {
    let env = buy_env().await;
    let body = native_buy_body();

    // 1) Account A buys and completes the market purchase.
    let (_, ask1) = env.buy_offer(body.clone()).await;
    assert_eq!(ask1["buy_progress"]["stage"], "purchase_approval", "{ask1}");
    let first = env.market_purchase().expect("account A market purchase");
    let account_a_addr = first.address.to_ascii_lowercase();
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;
    let (_, done1) = env.buy_offer(body.clone()).await;
    assert_eq!(done1["status"], "ok", "{done1}");

    // 2) Switch default transaction wallet to account B.
    let other_account = env
        .wallet
        .seed_managed_evm_account_for_principal_with_index(&env.authority.principal_id, 2)
        .await;
    env.wallet.defaults.lock().await.push(json!({
        "schema": "elastos.wallet.default_account/v1",
        "principal_id": env.authority.principal_id,
        "chain_namespace": "eip155:8453",
        "intent": "transaction_intent",
        "account_id": other_account,
        "set_at": 20,
    }));
    env.chain.lock().unwrap().requests.clear();

    // Account A still holds live chain access: B gets already_owned, A's record stays intact.
    let (_, refused) = env.buy_offer(body.clone()).await;
    assert_refused(&refused, "already_owned");
    assert_eq!(env.wallet_transaction_requests().await, 1);
    let kept = env
        .market_purchase()
        .expect("account A record must stay active");
    assert_eq!(kept.attempt_id, first.attempt_id);
    let queried_wallets: Vec<String> = env
        .chain
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|req| {
            matches!(
                req["op"].as_str(),
                Some(
                    "resolve_protected_content_purchase_access"
                        | "resolve_protected_content_item_access"
                )
            )
        })
        .filter_map(|req| req["wallet"].as_str().map(str::to_ascii_lowercase))
        .collect();
    assert!(
        queried_wallets.contains(&account_a_addr),
        "expected access check for account A ({account_a_addr}), got {queried_wallets:?}"
    );
    assert!(
        queried_wallets.iter().all(|w| w == &account_a_addr),
        "access check must target recorded owner A, got {queried_wallets:?}"
    );

    // 3) Same guarantee for a completed listing-package record owned by account A.
    let env2 = buy_env().await;
    let prior_listing =
        completed_listing_purchase(&env2.authority.principal_id, &env2.buyer_address);
    crate::protected_content_runtime::persist_runtime_custody_purchase(
        env2._dir.path(),
        &prior_listing,
    )
    .unwrap();
    let other_account_2 = env2
        .wallet
        .seed_managed_evm_account_for_principal_with_index(&env2.authority.principal_id, 2)
        .await;
    env2.wallet.defaults.lock().await.push(json!({
        "schema": "elastos.wallet.default_account/v1",
        "principal_id": env2.authority.principal_id,
        "chain_namespace": "eip155:8453",
        "intent": "transaction_intent",
        "account_id": other_account_2,
        "set_at": 20,
    }));
    env2.chain.lock().unwrap().has_access = true;
    env2.chain.lock().unwrap().requests.clear();

    let (_, listing_refused) = env2.buy_offer(native_buy_body()).await;
    assert_refused(&listing_refused, "already_owned");
    assert_eq!(env2.wallet_transaction_requests().await, 0);
    assert!(
        crate::protected_content_runtime::load_runtime_custody_purchase_for_chain_item(
            env2._dir.path(),
            &env2.authority.principal_id,
            "eip155:8453",
            LISTING_LEDGER,
            LISTING_TOKEN_ID,
        )
        .unwrap()
        .is_some(),
        "account A listing purchase must stay active"
    );
    let queried_listing_wallets: Vec<String> = env2
        .chain
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|req| {
            matches!(
                req["op"].as_str(),
                Some(
                    "resolve_protected_content_purchase_access"
                        | "resolve_protected_content_item_access"
                )
            )
        })
        .filter_map(|req| req["wallet"].as_str().map(str::to_ascii_lowercase))
        .collect();
    assert_eq!(
        queried_listing_wallets,
        vec![env2.buyer_address.to_ascii_lowercase()]
    );
}

fn pool_fixture_with_identity(
    kid: &str,
    identity_bytes: &[u8],
    encrypted_content: &elastos_protected_content_contracts::EncryptedContentIdentityV1,
) -> ListingPoolFixture {
    use elastos_protected_content_contracts::test_fixtures::{pool_bundle, pool_descriptor};
    use elastos_protected_content_contracts::{
        CanonicalContract as _, RuntimeOperationIssuerKeyV1, SignedPoolDescriptorAnyV1,
        PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES,
    };
    use x_wing::Decapsulator as _;
    use x_wing::KeyExport as _;

    let now = crate::auth::now_ts();
    let xwing = |seed: u8| -> [u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
        x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE])
            .encapsulation_key()
            .to_bytes()
            .into()
    };
    let bundle = pool_bundle(xwing, now);
    let signer_key = ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]);
    let issuer = RuntimeOperationIssuerKeyV1::new(signer_key.verifying_key().to_bytes()).unwrap();
    let descriptor: SignedPoolDescriptorAnyV1 = pool_descriptor(&bundle, 3, issuer, now).into();
    let key_envelope = elastos_protected_content_contracts::test_fixtures::key_envelope_for(
        &bundle,
        encrypted_content,
    );
    let key_env_b64 =
        base64::engine::general_purpose::STANDARD.encode(key_envelope.canonical_bytes().unwrap());
    let content_id_b64 = base64::engine::general_purpose::STANDARD.encode(identity_bytes);
    let mut metadata = elastos_v1_metadata(kid);
    metadata["properties"]["chainId"] = json!(8453);
    metadata["asset"]["protections"][0]["key_envelope_identity_base64"] = json!(key_env_b64);
    metadata["asset"]["protections"][0]["content_identity_base64"] = json!(content_id_b64);
    ListingPoolFixture {
        metadata,
        descriptor,
        content_identity_bytes: identity_bytes.to_vec(),
    }
}

/// Irzhy Q1: when `metadata.json` is readable and the custody pool is online
/// but no holder serves encrypted content (`content_cid`), a fresh buyer must
/// be refused before any Wallet approval or purchase record is raised.
#[tokio::test]
async fn buy_offer_refuses_fresh_purchase_when_encrypted_content_has_no_holder() {
    let pool = listing_pool_fixture(LISTING_KID);
    let id_path = crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH;
    for (case, holder_code) in [
        ("absent_content", None),
        (
            "explicit_no_holder",
            Some(crate::carrier::CARRIER_FETCH_NO_HOLDER_CODE),
        ),
    ] {
        let mut content = content_with(LISTING_FOLDER, "metadata.json", &pool.metadata);
        if let Some(code) = holder_code {
            content.holder_answers.insert(id_path.to_string(), code);
        }
        let env = ListingEnv::new(chain_with_item(LISTING_FOLDER, LISTING_KID), content).await;
        env.install_known_pool(&pool.descriptor).await;

        let (status, answer) = env.buy_offer(native_buy_body()).await;
        assert_eq!(status, StatusCode::OK, "{case}: {answer}");
        assert_eq!(answer["status"], "error", "{case}: {answer}");
        assert_eq!(answer["code"], "library_error", "{case}: {answer}");
        assert_eq!(
            answer["message"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE,
            "{case}: {answer}"
        );
        assert_eq!(env.wallet_transaction_requests().await, 0, "{case}");
        assert!(env.market_purchase().is_none(), "{case}");
        assert_eq!(
            env.content_paths(),
            vec!["metadata.json", id_path],
            "{case}: must probe encrypted content once"
        );
        assert_eq!(
            env.content.lock().unwrap().known_holders_only,
            vec![true, false],
            "{case}: metadata uses known_holders_only, content probe allows discovery"
        );
    }
}

/// Irzhy Q1: a reachable `content_cid` whose manifest or identity is corrupt
/// or mismatched must fail closed before payment with `compatibility_unverified`.
#[tokio::test]
async fn buy_offer_refuses_fresh_purchase_when_encrypted_content_manifest_is_invalid() {
    let pool = listing_pool_fixture(LISTING_KID);
    let mut content = content_with(LISTING_FOLDER, "metadata.json", &pool.metadata);
    content
        .folders
        .entry(LISTING_COVER.to_string())
        .or_default()
        .insert(
            crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH.to_string(),
            b"corrupt-identity-bytes".to_vec(),
        );
    let env = ListingEnv::new(chain_with_item(LISTING_FOLDER, LISTING_KID), content).await;
    env.install_known_pool(&pool.descriptor).await;

    let (_, answer) = env.buy_offer(native_buy_body()).await;
    assert_refused(&answer, "compatibility_unverified");
    assert_eq!(env.wallet_transaction_requests().await, 0);
    assert!(env.market_purchase().is_none());
}

/// Irzhy Q1: both `MediaDash` and `Object` items verify `_elastos_object.json`
/// without fetching DASH segments or `object.epc1`, and discover live holders
/// (`known_holders_only = false`) for the content probe.
#[tokio::test]
async fn buy_offer_verifies_dash_and_object_encrypted_content_before_payment() {
    use elastos_protected_content_contracts::{Digest32, EncryptedContentIdentityV1};
    use elastos_protected_content_provider_contracts::{
        CencDashRenditionKindV2, ChunkedPayloadObjectIdentityV1,
    };
    use elastos_protected_content_runtime::RuntimeContentIdentityV1;
    use sha2::Digest as _;

    // 1. MediaDash item: valid `_elastos_object.json` reaches Wallet without segment fetches.
    let components = crate::protected_content_runtime::tests::media_dash_components(
        &[CencDashRenditionKindV2::Video],
        &[1],
    );
    let dash_files = crate::protected_content_runtime::tests::components_package_files(&components);
    let dash_manifest =
        crate::protected_content_runtime::tests::dash_manifest_from_files(&dash_files);
    let dash_id_bytes = RuntimeContentIdentityV1::MediaDash(components.head.clone())
        .canonical_bytes()
        .unwrap();
    let dash_pool = pool_fixture_with_identity(
        LISTING_KID,
        &dash_id_bytes,
        components.head.encrypted_content(),
    );
    let mut dash_content = content_with(LISTING_FOLDER, "metadata.json", &dash_pool.metadata);
    dash_content
        .folders
        .entry(LISTING_COVER.to_string())
        .or_default()
        .insert(
            crate::content::CONTENT_OBJECT_MANIFEST_PATH.to_string(),
            serde_json::to_vec(&dash_manifest).unwrap(),
        );
    let dash_env =
        ListingEnv::new(chain_with_item(LISTING_FOLDER, LISTING_KID), dash_content).await;
    dash_env.install_known_pool(&dash_pool.descriptor).await;
    let (_, dash_answer) = dash_env.buy_offer(native_buy_body()).await;
    assert_eq!(
        dash_answer["buy_progress"]["stage"], "purchase_approval",
        "{dash_answer}"
    );
    assert_eq!(
        dash_env.content_paths(),
        vec![
            "metadata.json",
            crate::content::CONTENT_OBJECT_MANIFEST_PATH
        ]
    );
    assert_eq!(
        dash_env.content.lock().unwrap().known_holders_only,
        vec![true, false]
    );

    // 2. Object item: valid `_elastos_object.json` reaches Wallet without fetching `object.epc1`.
    let framed = vec![0x42u8; 4096 + 64 + 16];
    let enc = EncryptedContentIdentityV1::new(
        Digest32::new(sha2::Sha256::digest(&framed).into()),
        framed.len() as u64,
    )
    .unwrap();
    let obj_identity =
        ChunkedPayloadObjectIdentityV1::new(enc.clone(), "application/pdf", 4096, 64).unwrap();
    let obj_manifest_json = format!(
        r#"{{"schema":"elastos.protected-content.object-manifest/v1","content_type":{:?},"plaintext_bytes":{},"framed_header_bytes":{},"encrypted_content":{{"sha256":{:?},"bytes":{}}}}}"#,
        obj_identity.content_type(),
        obj_identity.plaintext_bytes(),
        obj_identity.framed_header_bytes(),
        hex::encode(
            obj_identity
                .encrypted_content()
                .ciphertext_sha256()
                .as_bytes()
        ),
        obj_identity.encrypted_content().ciphertext_bytes(),
    )
    .into_bytes();
    let mut obj_entries = vec![
        crate::content::ContentObjectFile {
            path: "protected-content/v1/manifest.json".to_string(),
            sha256: hex::encode(sha2::Sha256::digest(&obj_manifest_json)),
            size: obj_manifest_json.len() as u64,
        },
        crate::content::ContentObjectFile {
            path: crate::protected_content_runtime::PROTECTED_CONTENT_OBJECT_EPC1_PATH.to_string(),
            sha256: hex::encode(
                obj_identity
                    .encrypted_content()
                    .ciphertext_sha256()
                    .as_bytes(),
            ),
            size: obj_identity.encrypted_content().ciphertext_bytes(),
        },
    ];
    obj_entries.sort_by(|left, right| left.path.cmp(&right.path));
    let mut digest_hasher = sha2::Sha256::new();
    for file in &obj_entries {
        digest_hasher.update(file.path.as_bytes());
        digest_hasher.update(b"\0");
        digest_hasher.update(file.sha256.as_bytes());
        digest_hasher.update(b"\0");
        digest_hasher.update(file.size.to_string().as_bytes());
        digest_hasher.update(b"\0");
    }
    let obj_outer_manifest = crate::content::ContentObjectManifest {
        schema: "elastos.content.object.manifest/v1".to_string(),
        kind: "protected-content".to_string(),
        content_digest: format!("sha256:{:x}", digest_hasher.finalize()),
        files: obj_entries,
        links: Vec::new(),
        object_did: None,
        publisher_did: None,
    };
    let obj_id_bytes = RuntimeContentIdentityV1::Object(obj_identity)
        .canonical_bytes()
        .unwrap();
    let obj_pool = pool_fixture_with_identity(LISTING_KID, &obj_id_bytes, &enc);
    let mut obj_content = content_with(LISTING_FOLDER, "metadata.json", &obj_pool.metadata);
    obj_content
        .folders
        .entry(LISTING_COVER.to_string())
        .or_default()
        .insert(
            crate::content::CONTENT_OBJECT_MANIFEST_PATH.to_string(),
            serde_json::to_vec(&obj_outer_manifest).unwrap(),
        );
    let obj_env = ListingEnv::new(chain_with_item(LISTING_FOLDER, LISTING_KID), obj_content).await;
    obj_env.install_known_pool(&obj_pool.descriptor).await;
    let (_, obj_answer) = obj_env.buy_offer(native_buy_body()).await;
    assert_eq!(
        obj_answer["buy_progress"]["stage"], "purchase_approval",
        "{obj_answer}"
    );
    assert_eq!(
        obj_env.content_paths(),
        vec![
            "metadata.json",
            crate::content::CONTENT_OBJECT_MANIFEST_PATH
        ]
    );
    assert_eq!(
        obj_env.content.lock().unwrap().known_holders_only,
        vec![true, false]
    );
}

/// Irzhy Q1: removing encrypted content AFTER a payment approval has already
/// been raised must never block reconciliation or double-charge.
#[tokio::test]
async fn buy_offer_reconciles_already_raised_purchase_when_encrypted_content_disappears() {
    let env = buy_env().await;
    let (_, first) = env.buy_offer(native_buy_body()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "purchase_approval",
        "{first}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    env.content.lock().unwrap().folders.remove(LISTING_COVER);
    env.wallet.complete_latest_transaction_approval().await;
    env.chain.lock().unwrap().has_access = true;

    let (_, done) = env.buy_offer(native_buy_body()).await;
    assert_eq!(done["status"], "ok", "{done}");
    assert_eq!(env.wallet_transaction_requests().await, 1);
}

/// Irzhy Q1: if USDC spending allowance confirms and then encrypted content
/// disappears before the payment approval is raised, block payment approval
/// while preserving the confirmed allowance, then resume directly to
/// `purchase_approval` once content returns.
#[tokio::test]
async fn buy_offer_guards_usdc_post_allowance_missing_content_and_resumes() {
    let pool = listing_pool_fixture(LISTING_KID);
    let env = ListingEnv::new(
        chain_with_item(LISTING_FOLDER, LISTING_KID),
        content_with_pool(LISTING_FOLDER, &pool),
    )
    .await;
    env.install_known_pool(&pool.descriptor).await;

    let body = buy_offer_body(LISTING_SELLER, "0xf4240", LISTING_PAY_TOKEN);
    let (_, first) = env.buy_offer(body.clone()).await;
    assert_eq!(
        first["buy_progress"]["stage"], "allowance_approval",
        "{first}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);

    env.wallet.complete_latest_transaction_approval().await;
    let id_path = crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH;
    env.content
        .lock()
        .unwrap()
        .folders
        .get_mut(LISTING_COVER)
        .unwrap()
        .remove(id_path);
    env.content.lock().unwrap().holder_answers.insert(
        id_path.to_string(),
        crate::carrier::CARRIER_FETCH_NO_HOLDER_CODE,
    );

    let (_, blocked) = env.buy_offer(body.clone()).await;
    assert_eq!(blocked["status"], "error", "{blocked}");
    assert_eq!(blocked["code"], "library_error", "{blocked}");
    assert_eq!(
        blocked["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE,
        "{blocked}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 1);
    let preserved = env.market_purchase().expect("attempt must stay preserved");
    assert!(
        matches!(
            preserved.progress,
            crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
                confirmed_approval: Some(_),
                confirmed_buy: None,
            }
        ),
        "{:?}",
        preserved.progress
    );

    env.content.lock().unwrap().holder_answers.remove(id_path);
    env.content
        .lock()
        .unwrap()
        .folders
        .entry(LISTING_COVER.to_string())
        .or_default()
        .insert(id_path.to_string(), pool.content_identity_bytes.clone());
    let (_, resumed) = env.buy_offer(body).await;
    assert_eq!(
        resumed["buy_progress"]["stage"], "purchase_approval",
        "{resumed}"
    );
    assert_eq!(env.wallet_transaction_requests().await, 2);
}
