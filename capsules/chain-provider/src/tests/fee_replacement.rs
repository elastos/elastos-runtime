use super::*;

const NETWORK: &str = "base-local";
const CHAIN_ID: u64 = 8453;
const OLD: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const NEW: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const BLOCK: &str = "0x2a";
const BLOCK_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SENDER: &str = "0x0000000000000000000000000000000000000011";
const DESTINATION: &str = "0x0000000000000000000000000000000000000022";

fn original_transaction() -> Value {
    json!({
        "hash": OLD, "type": "0x0", "chainId": "0x2105", "nonce": "0x5",
        "from": SENDER, "to": DESTINATION, "value": "0x3", "input": "0x1234",
        "gas": "0x10000", "gasPrice": "0xa", "blockNumber": null, "blockHash": null,
    })
}

fn candidate_transaction() -> Value {
    let mut tx = original_transaction();
    tx["hash"] = json!(NEW);
    tx["blockNumber"] = json!(BLOCK);
    tx["blockHash"] = json!(BLOCK_HASH);
    tx["gasPrice"] = json!("0x10");
    tx
}

fn candidate_receipt() -> Value {
    json!({"transactionHash": NEW, "status": "0x1", "blockNumber": BLOCK, "blockHash": BLOCK_HASH})
}

fn original_source(chain_id: &str, tx: Value) -> String {
    spawn_rpc_sequence_asserting_server(vec![
        ("eth_chainId", json!([]), json!(chain_id)),
        ("eth_getTransactionByHash", json!([OLD]), tx),
    ])
}

fn candidate_source(tx: Value, receipt: Value, finalized: Value) -> String {
    let canonical = canonical_block_json(BLOCK, tx["blockHash"].as_str().unwrap(), vec![NEW]);
    spawn_rpc_sequence_asserting_server(vec![
        ("eth_chainId", json!([]), json!("0x2105")),
        ("eth_getTransactionByHash", json!([NEW]), tx),
        ("eth_getTransactionReceipt", json!([NEW]), receipt),
        (
            "eth_getBlockByNumber",
            json!(["finalized", false]),
            finalized,
        ),
        ("eth_getBlockByNumber", json!([BLOCK, false]), canonical),
    ])
}

fn dropped_original_candidate_source(
    old_receipt: Value,
    tx: Value,
    receipt: Value,
    finalized: Value,
) -> String {
    let canonical = canonical_block_json(BLOCK, tx["blockHash"].as_str().unwrap(), vec![NEW]);
    spawn_rpc_sequence_asserting_server(vec![
        ("eth_chainId", json!([]), json!("0x2105")),
        ("eth_getTransactionByHash", json!([NEW]), tx),
        ("eth_getTransactionReceipt", json!([OLD]), old_receipt),
        ("eth_getTransactionReceipt", json!([NEW]), receipt),
        (
            "eth_getBlockByNumber",
            json!(["finalized", false]),
            finalized,
        ),
        ("eth_getBlockByNumber", json!([BLOCK, false]), canonical),
    ])
}

fn observe(sources: Vec<String>) -> Response {
    provider_with_creator_mint_rpc_and_market_sources("http://127.0.0.1:9".into(), sources).handle(
        Request::ObserveProtectedContentTransaction {
            network: NETWORK.into(),
            hash: OLD.into(),
        },
    )
}

fn verify(original: Value, sources: Vec<String>) -> Response {
    let request = serde_json::from_value(json!({
        "op": "verify_protected_content_fee_replacement",
        "network": NETWORK,
        "original": original,
        "replacement_hash": NEW,
    }))
    .unwrap();
    provider_with_creator_mint_rpc_and_market_sources("http://127.0.0.1:9".into(), sources)
        .handle(request)
}

fn verify_expected_intent(intent: Value, sources: Vec<String>) -> Response {
    let request = serde_json::from_value(json!({
        "op": "verify_protected_content_fee_replacement",
        "network": NETWORK,
        "expected_intent": intent,
        "replacement_hash": NEW,
    }))
    .unwrap();
    provider_with_creator_mint_rpc_and_market_sources("http://127.0.0.1:9".into(), sources)
        .handle(request)
}

fn observed_original() -> Value {
    let mut differently_encoded = original_transaction();
    differently_encoded["nonce"] = json!("0x005");
    differently_encoded["gasPrice"] = json!("0x000A");
    differently_encoded
        .as_object_mut()
        .unwrap()
        .remove("chainId");
    differently_encoded["v"] = json!(format!("0x{:x}", CHAIN_ID * 2 + 35));
    ok_data(observe(vec![
        original_source("0x2105", original_transaction()),
        original_source("0x2105", differently_encoded),
    ]))
}

#[test]
fn fee_replacement_uses_the_saved_corroborated_original_after_it_disappears() {
    let original = observed_original();
    assert_eq!(
        original["schema"],
        PROTECTED_CONTENT_TRANSACTION_OBSERVATION_SCHEMA
    );
    assert_eq!(original["hash"], OLD);
    assert_eq!(original["nonce"], "0x5");
    assert_eq!(original["fee"]["gas_price"], "0xa");
    let source = || {
        candidate_source(
            candidate_transaction(),
            candidate_receipt(),
            finalized_block_json_at("0x2b", BLOCK_HASH, 5),
        )
    };
    let answer = ok_data(verify(original, vec![source(), source()]));
    assert_eq!(answer["schema"], PROTECTED_CONTENT_FEE_REPLACEMENT_SCHEMA);
    assert_eq!(answer["network"], NETWORK);
    assert_eq!(answer["original_hash"], OLD);
    assert_eq!(answer["replacement"]["hash"], NEW);
    assert_eq!(answer["receipt"], candidate_receipt());
}

#[test]
fn fee_replacement_accepts_approved_intent_when_original_was_never_seen() {
    let intent = json!({
        "original_hash": OLD,
        "from": SENDER,
        "to": DESTINATION,
        "value": "0x3",
        "input": "0x1234",
        "min_block_timestamp": 100,
    });
    let mut finalized = finalized_block_json_at("0x2b", BLOCK_HASH, 5);
    finalized["timestamp"] = json!("0x64");
    let source = || {
        let mut canonical = canonical_block_json(BLOCK, BLOCK_HASH, vec![NEW]);
        canonical["timestamp"] = json!("0x64");
        spawn_rpc_sequence_asserting_server(vec![
            ("eth_chainId", json!([]), json!("0x2105")),
            (
                "eth_getTransactionByHash",
                json!([NEW]),
                candidate_transaction(),
            ),
            ("eth_getTransactionReceipt", json!([OLD]), Value::Null),
            (
                "eth_getTransactionReceipt",
                json!([NEW]),
                candidate_receipt(),
            ),
            (
                "eth_getBlockByNumber",
                json!(["finalized", false]),
                finalized.clone(),
            ),
            ("eth_getBlockByNumber", json!([BLOCK, false]), canonical),
        ])
    };
    let answer = ok_data(verify_expected_intent(
        intent.clone(),
        vec![source(), source()],
    ));
    assert_eq!(answer["schema"], PROTECTED_CONTENT_FEE_REPLACEMENT_SCHEMA);
    assert_eq!(answer["original_hash"], OLD);
    assert_eq!(answer["replacement"]["hash"], NEW);

    // Reject if the original transaction actually mined on chain.
    let mined_old = || {
        dropped_original_candidate_source(
            json!({"transactionHash": OLD, "status": "0x1", "blockNumber": BLOCK, "blockHash": BLOCK_HASH}),
            candidate_transaction(),
            candidate_receipt(),
            finalized.clone(),
        )
    };
    assert_eq!(
        error_code(verify_expected_intent(
            intent,
            vec![mined_old(), mined_old()]
        )),
        "invalid_protected_content_fee_replacement"
    );
}

#[test]
fn fee_replacement_original_observation_requires_two_matching_sources() {
    let mut wrong_nonce = original_transaction();
    wrong_nonce["nonce"] = json!("0x6");
    for (other, expected) in [
        (
            Value::Null,
            "protected_content_transaction_evidence_pending",
        ),
        (
            wrong_nonce,
            "conflicting_protected_content_transaction_observations",
        ),
    ] {
        assert_eq!(
            error_code(observe(vec![
                original_source("0x2105", original_transaction()),
                original_source("0x2105", other),
            ])),
            expected
        );
    }
    assert_eq!(
        error_code(observe(vec![
            original_source("0x2105", original_transaction()),
            original_source("0x1", original_transaction()),
        ])),
        "conflicting_protected_content_transaction_observations"
    );
}

#[test]
fn fee_replacement_rejects_different_or_unconfirmed_payments() {
    let original = observed_original();
    let finalized = || finalized_block_json_at("0x2b", BLOCK_HASH, 5);
    for (field, changed) in [
        ("nonce", json!("0x6")),
        ("input", json!("0x1235")),
        ("from", json!(DESTINATION)),
        ("to", json!(SENDER)),
        ("value", json!("0x4")),
        ("gas", json!("0x10001")),
        ("gasPrice", json!("0xa")),
    ] {
        let mut candidate = candidate_transaction();
        candidate[field] = changed;
        let source = || candidate_source(candidate.clone(), candidate_receipt(), finalized());
        assert_eq!(
            error_code(verify(original.clone(), vec![source(), source()])),
            "invalid_protected_content_fee_replacement",
            "{field}"
        );
    }
    let mut reverted = candidate_receipt();
    reverted["status"] = json!("0x0");
    let source = || candidate_source(candidate_transaction(), reverted.clone(), finalized());
    assert_eq!(
        error_code(verify(original.clone(), vec![source(), source()])),
        "invalid_protected_content_fee_replacement"
    );
    let source = || {
        candidate_source(
            candidate_transaction(),
            candidate_receipt(),
            finalized_block_json_at("0x29", BLOCK_HASH, 5),
        )
    };
    assert_eq!(
        error_code(verify(original.clone(), vec![source(), source()])),
        "protected_content_transaction_evidence_pending"
    );
    let source = || {
        candidate_source(
            candidate_transaction(),
            candidate_receipt(),
            finalized_block_json_at(BLOCK, BLOCK_HASH, 5),
        )
    };
    assert_eq!(
        error_code(verify(original, vec![source(), source()])),
        "invalid_protected_content_transaction_observation",
        "the finalized block at the receipt height does not list the candidate"
    );
}

#[test]
fn fee_replacement_requires_agreement_on_finalized_inclusion() {
    let original = observed_original();
    let mut other_tx = candidate_transaction();
    other_tx["blockHash"] = json!(OLD);
    let mut other_receipt = candidate_receipt();
    other_receipt["blockHash"] = json!(OLD);
    let finalized = || finalized_block_json_at("0x2b", BLOCK_HASH, 5);
    let sources = vec![
        candidate_source(candidate_transaction(), candidate_receipt(), finalized()),
        candidate_source(other_tx, other_receipt, finalized()),
    ];
    assert_eq!(
        error_code(verify(original, sources)),
        "conflicting_protected_content_transaction_observations"
    );
}

#[test]
fn fee_replacement_preserves_eip1559_access_list_and_fee_caps() {
    let typed = |mut tx: Value, max_fee: &str, tip: &str| {
        tx["type"] = json!("0x2");
        tx["maxFeePerGas"] = json!(max_fee);
        tx["maxPriorityFeePerGas"] = json!(tip);
        tx["accessList"] = json!([{"address": DESTINATION, "storageKeys": [BLOCK_HASH]}]);
        tx
    };
    let original = ProtectedContentTransactionObservation::from_rpc(
        NETWORK,
        CHAIN_ID,
        OLD,
        &typed(original_transaction(), "0x20", "0x4"),
    )
    .unwrap();
    let higher = typed(candidate_transaction(), "0x30", "0x5");
    let observation = |tx: &Value| {
        ProtectedContentTransactionObservation::from_rpc(NETWORK, CHAIN_ID, NEW, tx).unwrap()
    };
    assert!(original.accepts_fee_replacement(&observation(&higher)));
    assert!(!original.accepts_fee_replacement(&observation(&typed(
        candidate_transaction(),
        "0x30",
        "0x3"
    ))));
    let mut changed_keys = higher;
    changed_keys["accessList"][0]["storageKeys"] = json!([OLD]);
    assert!(!original.accepts_fee_replacement(&observation(&changed_keys)));
    assert!(!original.accepts_fee_replacement(&observation(&candidate_transaction())));
}

#[test]
fn nonce_spent_requires_corroborated_absence_and_higher_finalized_nonce() {
    let source = |receipt: Value, count: &str| {
        let mut reads = vec![
            ("eth_chainId", json!([]), json!("0x2105")),
            (
                "eth_getTransactionCount",
                json!([SENDER, "finalized"]),
                json!(count),
            ),
        ];
        if count == "0x6" {
            reads.push(("eth_getTransactionReceipt", json!([OLD]), receipt));
        }
        spawn_rpc_sequence_asserting_server(reads)
    };
    let answer = ok_data(
        provider_with_creator_mint_rpc_and_market_sources(
            "http://127.0.0.1:9".into(),
            vec![source(Value::Null, "0x6"), source(Value::Null, "0x6")],
        )
        .handle(Request::CheckProtectedContentNonceSpent {
            network: NETWORK.into(),
            from: SENDER.into(),
            nonce: "0x5".into(),
            hash: OLD.into(),
        }),
    );
    assert_eq!(answer["spent"], json!(true));

    // An equal or lower finalized count means this transaction could still land.
    for count in ["0x4", "0x5"] {
        let not_spent = ok_data(
            provider_with_creator_mint_rpc_and_market_sources(
                "http://127.0.0.1:9".into(),
                vec![source(Value::Null, count), source(Value::Null, count)],
            )
            .handle(Request::CheckProtectedContentNonceSpent {
                network: NETWORK.into(),
                from: SENDER.into(),
                nonce: "0x5".into(),
                hash: OLD.into(),
            }),
        );
        assert_eq!(not_spent["spent"], json!(false));
    }
}

#[test]
fn nonce_spent_receipt_read_after_finalized_count_keeps_just_mined_transaction() {
    // The finalized count includes the transaction; its receipt is now visible.
    // Reading absence before that count would retire an attempt that succeeded.
    let source = || {
        spawn_rpc_sequence_asserting_server(vec![
            ("eth_chainId", json!([]), json!("0x2105")),
            (
                "eth_getTransactionCount",
                json!([SENDER, "finalized"]),
                json!("0x6"),
            ),
            (
                "eth_getTransactionReceipt",
                json!([OLD]),
                json!({"transactionHash": OLD}),
            ),
        ])
    };
    let answer = ok_data(
        provider_with_creator_mint_rpc_and_market_sources(
            "http://127.0.0.1:9".into(),
            vec![source(), source()],
        )
        .handle(Request::CheckProtectedContentNonceSpent {
            network: NETWORK.into(),
            from: SENDER.into(),
            nonce: "0x5".into(),
            hash: OLD.into(),
        }),
    );
    assert_eq!(answer["spent"], json!(false));
}
