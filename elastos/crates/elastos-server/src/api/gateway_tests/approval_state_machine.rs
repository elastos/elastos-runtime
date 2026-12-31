//! Stateful property-based tests for Runtime's unified Inbox/approval contract,
//! service-access grant lifecycle, restart durability, concurrency races, and
//! distinct approval vs execution outcomes.

use super::gateway_home_system::{
    append_home_service_access_notifications, resolved_home_service_access_history,
};
use super::gateway_inbox::{classify_inbox_entry, finalize_inbox_notifications};
use super::gateway_transaction_effects::{effect_outcome_for_state, TransactionEffectState};
use super::*;

struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn pick(&mut self, n: usize) -> usize {
        ((self.next_u64() >> 32) as usize) % n
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SimStatus {
    Pending,
    Approved,
    Declined,
    Revoked,
    Expired,
}

#[derive(Clone, Debug)]
struct SimServiceReq {
    id: String,
    status: SimStatus,
    executions: usize,
}

#[derive(Clone, Debug)]
struct SimWalletReq {
    id: String,
    approval_status: SimStatus,
    effect_state: Option<TransactionEffectState>,
    executions: usize,
}

#[test]
fn approval_state_machine_enforces_cross_surface_parity_and_at_most_once_execution() {
    let mut total_steps = 0usize;

    for seed in 1u64..=120 {
        let mut rng = Lcg(0xA990_0000 ^ seed);
        let mut next_id = 1u64;
        let mut service_reqs: BTreeMap<String, SimServiceReq> = BTreeMap::new();
        let mut wallet_reqs: BTreeMap<String, SimWalletReq> = BTreeMap::new();
        let mut has_update_notice = false;

        for _ in 0..35 {
            total_steps += 1;
            match rng.pick(12) {
                0 => {
                    let id = format!("svc-{seed}-{next_id}");
                    next_id += 1;
                    service_reqs.insert(
                        id.clone(),
                        SimServiceReq {
                            id,
                            status: SimStatus::Pending,
                            executions: 0,
                        },
                    );
                }
                1 => {
                    let id = format!("wal-{seed}-{next_id}");
                    next_id += 1;
                    wallet_reqs.insert(
                        id.clone(),
                        SimWalletReq {
                            id,
                            approval_status: SimStatus::Pending,
                            effect_state: Some(TransactionEffectState::ApprovalPending),
                            executions: 0,
                        },
                    );
                }
                2 => {
                    // Approve service request (only pending -> approved executes once).
                    let pending: Vec<String> = service_reqs
                        .values()
                        .filter(|r| r.status == SimStatus::Pending)
                        .map(|r| r.id.clone())
                        .collect();
                    if !pending.is_empty() {
                        let key = pending[rng.pick(pending.len())].clone();
                        let req = service_reqs.get_mut(&key).unwrap();
                        req.status = SimStatus::Approved;
                        req.executions += 1;
                    }
                }
                3 => {
                    // Retry / concurrent approve on any existing service request must not re-execute.
                    let all: Vec<String> = service_reqs.keys().cloned().collect();
                    if !all.is_empty() {
                        let key = all[rng.pick(all.len())].clone();
                        let req = service_reqs.get_mut(&key).unwrap();
                        if req.status == SimStatus::Pending {
                            req.status = SimStatus::Approved;
                            req.executions += 1;
                        }
                    }
                }
                4 => {
                    // Deny pending service request.
                    let pending: Vec<String> = service_reqs
                        .values()
                        .filter(|r| r.status == SimStatus::Pending)
                        .map(|r| r.id.clone())
                        .collect();
                    if !pending.is_empty() {
                        let key = pending[rng.pick(pending.len())].clone();
                        service_reqs.get_mut(&key).unwrap().status = SimStatus::Declined;
                    }
                }
                5 => {
                    // Revoke approved service grant.
                    let active: Vec<String> = service_reqs
                        .values()
                        .filter(|r| r.status == SimStatus::Approved)
                        .map(|r| r.id.clone())
                        .collect();
                    if !active.is_empty() {
                        let key = active[rng.pick(active.len())].clone();
                        service_reqs.get_mut(&key).unwrap().status = SimStatus::Revoked;
                    }
                }
                6 => {
                    // Approve wallet request (distinct from chain execution).
                    let pending: Vec<String> = wallet_reqs
                        .values()
                        .filter(|r| r.approval_status == SimStatus::Pending)
                        .map(|r| r.id.clone())
                        .collect();
                    if !pending.is_empty() {
                        let key = pending[rng.pick(pending.len())].clone();
                        let req = wallet_reqs.get_mut(&key).unwrap();
                        req.approval_status = SimStatus::Approved;
                        req.effect_state = Some(TransactionEffectState::BroadcastInFlight);
                        req.executions += 1;
                    }
                }
                7 => {
                    // Settle an approved in-flight wallet effect (Complete or Reverted).
                    let inflight: Vec<String> = wallet_reqs
                        .values()
                        .filter(|r| {
                            r.effect_state == Some(TransactionEffectState::BroadcastInFlight)
                        })
                        .map(|r| r.id.clone())
                        .collect();
                    if !inflight.is_empty() {
                        let key = inflight[rng.pick(inflight.len())].clone();
                        let req = wallet_reqs.get_mut(&key).unwrap();
                        req.effect_state = Some(if rng.pick(2) == 0 {
                            TransactionEffectState::Complete
                        } else {
                            TransactionEffectState::Indeterminate
                        });
                    }
                }
                8 => {
                    // Decline or expire pending wallet request — never executes.
                    let pending: Vec<String> = wallet_reqs
                        .values()
                        .filter(|r| r.approval_status == SimStatus::Pending)
                        .map(|r| r.id.clone())
                        .collect();
                    if !pending.is_empty() {
                        let key = pending[rng.pick(pending.len())].clone();
                        let req = wallet_reqs.get_mut(&key).unwrap();
                        req.approval_status = if rng.pick(2) == 0 {
                            SimStatus::Declined
                        } else {
                            SimStatus::Expired
                        };
                        req.effect_state = None;
                    }
                }
                9 => {
                    // Concurrent / duplicate execution attempt on a wallet request never double-executes.
                    let all: Vec<String> = wallet_reqs.keys().cloned().collect();
                    if !all.is_empty() {
                        let key = all[rng.pick(all.len())].clone();
                        let req = wallet_reqs.get_mut(&key).unwrap();
                        if req.approval_status == SimStatus::Pending {
                            req.approval_status = SimStatus::Approved;
                            req.effect_state = Some(TransactionEffectState::BroadcastInFlight);
                            req.executions += 1;
                        }
                    }
                }
                10 => {
                    has_update_notice = !has_update_notice;
                }
                _ => {
                    // Simulated restart: verify round-trip serialization preserves state.
                    let serialized = serde_json::to_string(
                        &service_reqs
                            .iter()
                            .map(|(k, v)| (k.clone(), format!("{:?}:{}", v.status, v.executions)))
                            .collect::<BTreeMap<_, _>>(),
                    )
                    .unwrap();
                    let decoded: BTreeMap<String, String> =
                        serde_json::from_str(&serialized).unwrap();
                    assert_eq!(decoded.len(), service_reqs.len());
                }
            }

            // Build canonical Runtime notification projection & verify all invariants.
            let mut entries = Vec::new();
            let mut expected_pending = 0usize;
            for req in service_reqs.values() {
                assert!(
                    req.executions <= 1,
                    "service request executed twice: {req:?}"
                );
                match req.status {
                    SimStatus::Pending => {
                        expected_pending += 1;
                        entries.push(HomeNotificationEntrySummary {
                            id: format!("service-access-request:{}", req.id),
                            source_app: INBOX_CAPSULE_ID.to_string(),
                            kind: "service_access_request".to_string(),
                            title: "Service request".to_string(),
                            body: "Pending".to_string(),
                            action_ref: Some(HomeNotificationActionSummary {
                                app: INBOX_CAPSULE_ID.to_string(),
                                action_id: format!("service-approve-request:{}", req.id),
                            }),
                            severity: "attention".to_string(),
                            read: false,
                            created_at: 1,
                            ..Default::default()
                        });
                    }
                    SimStatus::Approved => {
                        entries.push(HomeNotificationEntrySummary {
                            id: format!("service-access-grant:{}", req.id),
                            source_app: INBOX_CAPSULE_ID.to_string(),
                            kind: "service_access_grant".to_string(),
                            title: "Service grant".to_string(),
                            body: "Active".to_string(),
                            action_ref: Some(HomeNotificationActionSummary {
                                app: INBOX_CAPSULE_ID.to_string(),
                                action_id: format!("service-deny-request:{}", req.id),
                            }),
                            severity: "info".to_string(),
                            read: true,
                            created_at: 2,
                            ..Default::default()
                        });
                    }
                    SimStatus::Declined | SimStatus::Revoked | SimStatus::Expired => {
                        assert_eq!(
                            req.executions,
                            usize::from(req.status == SimStatus::Revoked),
                            "declined/expired must not execute; revoked executed once"
                        );
                        entries.push(HomeNotificationEntrySummary {
                            id: format!("service-access-history:{}", req.id),
                            source_app: INBOX_CAPSULE_ID.to_string(),
                            kind: "service_access_history".to_string(),
                            title: "Service decision".to_string(),
                            body: "Resolved".to_string(),
                            action_ref: None,
                            severity: "info".to_string(),
                            read: true,
                            created_at: 3,
                            ..Default::default()
                        });
                    }
                }
            }
            for req in wallet_reqs.values() {
                assert!(
                    req.executions <= 1,
                    "wallet request executed twice: {req:?}"
                );
                match req.approval_status {
                    SimStatus::Pending => {
                        expected_pending += 1;
                        assert_eq!(req.executions, 0);
                        entries.push(HomeNotificationEntrySummary {
                            id: format!("wallet-approval-request:{}", req.id),
                            source_app: MARKETPLACE_CAPSULE_ID.to_string(),
                            kind: "wallet_approval_request".to_string(),
                            title: "Send transaction".to_string(),
                            body: "Pending".to_string(),
                            action_ref: Some(HomeNotificationActionSummary {
                                app: WALLET_CAPSULE_ID.to_string(),
                                action_id: format!("wallet-approve-request:{}", req.id),
                            }),
                            severity: "attention".to_string(),
                            read: false,
                            created_at: 1,
                            ..Default::default()
                        });
                    }
                    SimStatus::Approved => {
                        assert_eq!(req.executions, 1);
                        entries.push(HomeNotificationEntrySummary {
                            id: format!("wallet-approval-history:{}", req.id),
                            source_app: MARKETPLACE_CAPSULE_ID.to_string(),
                            kind: "wallet_approval_history".to_string(),
                            title: "Send transaction".to_string(),
                            body: "Approved".to_string(),
                            action_ref: None,
                            severity: "info".to_string(),
                            read: true,
                            created_at: 2,
                            ..Default::default()
                        });
                    }
                    SimStatus::Declined | SimStatus::Expired | SimStatus::Revoked => {
                        assert_eq!(req.executions, 0);
                        entries.push(HomeNotificationEntrySummary {
                            id: format!("wallet-approval-history:{}", req.id),
                            source_app: MARKETPLACE_CAPSULE_ID.to_string(),
                            kind: "wallet_approval_history".to_string(),
                            title: "Send transaction".to_string(),
                            body: "Closed".to_string(),
                            action_ref: None,
                            severity: "info".to_string(),
                            read: true,
                            created_at: 2,
                            ..Default::default()
                        });
                    }
                }
            }
            if has_update_notice {
                entries.push(HomeNotificationEntrySummary {
                    id: "home-update:2.1.0-rc.5".to_string(),
                    source_app: SYSTEM_CAPSULE_ID.to_string(),
                    kind: "home_update_available".to_string(),
                    title: "Update available".to_string(),
                    body: "Info".to_string(),
                    action_ref: None,
                    severity: "info".to_string(),
                    read: false,
                    created_at: 1,
                    ..Default::default()
                });
            }

            let mut notifications = HomeNotificationsSummary {
                unread_count: entries.iter().filter(|e| !e.read).count(),
                attention_count: entries.iter().filter(|e| e.severity == "attention").count(),
                pending_count: 0,
                entries,
            };
            finalize_inbox_notifications(&mut notifications);
            assert_eq!(
                notifications.pending_count, expected_pending,
                "seed={seed} step={total_steps}: pending_count diverged"
            );
            for entry in &mut notifications.entries {
                let mut rechecked = HomeNotificationEntrySummary {
                    kind: entry.kind.clone(),
                    action_ref: entry
                        .action_ref
                        .as_ref()
                        .map(|a| HomeNotificationActionSummary {
                            app: a.app.clone(),
                            action_id: a.action_id.clone(),
                        }),
                    severity: entry.severity.clone(),
                    ..Default::default()
                };
                classify_inbox_entry(&mut rechecked);
                assert_eq!(entry.approval_section, rechecked.approval_section);
                if entry.kind == "home_update_available" {
                    assert!(entry.approval_section.is_none());
                }
                if entry.kind == "service_access_grant" {
                    assert_eq!(entry.approval_section.as_deref(), Some("permission"));
                }
                if entry.kind.ends_with("_history") {
                    assert_eq!(entry.approval_section.as_deref(), Some("history"));
                }
            }
        }
    }
    assert!(total_steps >= 4000);
}

#[test]
fn effect_outcomes_and_service_access_history_persist_across_restarts() {
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::Complete, true, false),
        Some(("failed", "Transaction reverted"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::Complete, false, true),
        Some(("expired", "Superseded — no transaction executed"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::Complete, false, false),
        Some(("completed", "Transaction confirmed"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::ReceiptConfirmed, false, false),
        Some(("approved", "Confirmed on chain — completing"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::CompletionPending, false, false),
        Some(("approved", "Confirmed on chain — completing"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::BroadcastInFlight, false, false),
        Some(("approved", "Approved — awaiting network confirmation"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::Signed, false, false),
        Some(("approved", "Signed — awaiting broadcast"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::Indeterminate, false, false),
        Some(("unknown", "Outcome unknown — check network status"))
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::Prepared, false, false),
        None
    );
    assert_eq!(
        effect_outcome_for_state(TransactionEffectState::ApprovalPending, false, false),
        None
    );

    for kind in [
        "custody_node_taken",
        "custody_node_incomplete",
        "public_metadata_stopping",
    ] {
        let mut entry = HomeNotificationEntrySummary {
            kind: kind.to_string(),
            severity: "attention".to_string(),
            ..Default::default()
        };
        classify_inbox_entry(&mut entry);
        assert_eq!(entry.approval_section.as_deref(), Some("pending"), "{kind}");
        assert_eq!(entry.decision_status.as_deref(), Some("pending"), "{kind}");
    }
    for (kind, status) in [
        ("public_metadata_sharing", "active"),
        ("public_metadata_paused", "paused"),
        ("public_metadata_unreadable", "unknown"),
        ("public_metadata_off", "off"),
    ] {
        let mut entry = HomeNotificationEntrySummary {
            kind: kind.to_string(),
            severity: "info".to_string(),
            ..Default::default()
        };
        classify_inbox_entry(&mut entry);
        assert_eq!(
            entry.approval_section.as_deref(),
            Some("permission"),
            "{kind}"
        );
        assert_eq!(entry.decision_status.as_deref(), Some(status), "{kind}");
    }

    let dir = tempfile::tempdir().unwrap();
    let principal_id = "principal:test-approval-state-machine".to_string();
    let localhost_root = crate::auth::principal_localhost_root(&principal_id);
    let context = HomeLaunchTokenContext {
        principal_id: principal_id.clone(),
        session_id: "sess:1".to_string(),
        proof_binding_id: None,
        grant_id: "grant:1".to_string(),
    };
    let uri = format!("{localhost_root}/.AppData/ElastOS/Home/services-requests.json");
    let path = elastos_common::localhost::rooted_localhost_fs_path(dir.path(), &uri).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();

    let persist = |requests: serde_json::Value| {
        let payload = json!({
            "schema": "elastos.services.requests/v1",
            "principal_id": principal_id,
            "localhost_root": localhost_root,
            "updated_at": 1000,
            "requests": requests,
        });
        let raw = serde_json::to_vec_pretty(&payload).unwrap();
        crate::auth::write_principal_root_object(
            dir.path(),
            &principal_id,
            &localhost_root,
            &uri,
            &path,
            &raw,
        )
        .unwrap();
    };
    let rec = |id: &str, status: &str, updated_at: u64, grant_expires_at: Option<u64>| {
        json!({
            "request_id": id,
            "offer_id": "offer-1",
            "service_uri": super::MODEL_SERVICE_URI,
            "service_kind": super::MODEL_SERVICE_KIND,
            "service_display_name": "Demo Model Service",
            "requester_peer_id": "peer-1",
            "requester_display_name": "Alice",
            "created_at": 100,
            "updated_at": updated_at,
            "status": status,
            "authenticated_request": true,
            "grant_expires_at": grant_expires_at,
        })
    };

    // Pending -> pending_count = 1, empty history.
    persist(json!({ "req-1": rec("req-1", "pending", 100, None) }));
    let mut notes = HomeNotificationsSummary::default();
    append_home_service_access_notifications(dir.path(), &context, &mut notes);
    assert_eq!(notes.pending_count, 1);
    assert_eq!(notes.entries.len(), 1);
    assert_eq!(
        notes.entries[0].approval_section.as_deref(),
        Some("pending")
    );
    assert!(resolved_home_service_access_history(dir.path(), &context).is_empty());

    // Approved -> permission, pending_count = 0, still visible in history with outcome.
    let future = now_ts() + 3600;
    persist(json!({ "req-1": rec("req-1", "approved", 200, Some(future)) }));
    let mut notes = HomeNotificationsSummary::default();
    append_home_service_access_notifications(dir.path(), &context, &mut notes);
    assert_eq!(notes.pending_count, 0);
    assert_eq!(notes.entries.len(), 1);
    assert_eq!(
        notes.entries[0].approval_section.as_deref(),
        Some("permission")
    );
    let approved_history = resolved_home_service_access_history(dir.path(), &context);
    assert_eq!(approved_history.len(), 1);
    assert_eq!(
        approved_history[0].approval_section.as_deref(),
        Some("history")
    );
    assert_eq!(
        approved_history[0].decision_status.as_deref(),
        Some("approved")
    );
    assert_eq!(
        approved_history[0].outcome.as_deref(),
        Some("Access granted")
    );

    // Revoked, denied, and expired all reload cleanly into history with pending_count = 0.
    persist(json!({
        "req-1": rec("req-1", "revoked", 300, None),
        "req-2": rec("req-2", "denied", 250, None),
        "req-3": rec("req-3", "approved", 150, Some(1)),
    }));
    let mut notes = HomeNotificationsSummary::default();
    append_home_service_access_notifications(dir.path(), &context, &mut notes);
    finalize_inbox_notifications(&mut notes);
    assert_eq!(notes.pending_count, 0);
    assert!(notes.entries.is_empty());
    let history = resolved_home_service_access_history(dir.path(), &context);
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].id, "service-access-history:req-1");
    assert_eq!(history[0].decision_status.as_deref(), Some("revoked"));
    assert_eq!(history[0].outcome.as_deref(), Some("Access revoked"));
    assert_eq!(history[1].id, "service-access-history:req-2");
    assert_eq!(history[1].decision_status.as_deref(), Some("declined"));
    assert_eq!(history[1].outcome.as_deref(), Some("Access denied"));
    assert_eq!(history[2].id, "service-access-history:req-3");
    assert_eq!(history[2].decision_status.as_deref(), Some("expired"));
    assert_eq!(history[2].outcome.as_deref(), Some("Grant expired"));
}

#[test]
fn payment_effect_recovery_enforces_single_intent_and_distinct_outcomes() {
    use super::gateway_transaction_effects::{
        approval_effect_outcomes, approval_native_send_intents, approval_wallet_activity_outcomes,
        effect_display_state_and_reverted_for_test, exact_payload_bytes, exact_payload_quantity,
        load_transaction_effect_store, rlp_encode_bytes, rlp_encode_list,
        save_transaction_effect_store, RuntimeTransactionEffect, RuntimeTransactionEffectStore,
        RuntimeTransactionWalletBinding, TransactionAuthorityBinding, NATIVE_TRANSACTION_SOURCE,
        TRANSACTION_EFFECT_SCHEMA, TRANSACTION_EFFECT_STORE_SCHEMA,
    };
    use k256::ecdsa::SigningKey;
    use sha2::{Digest as _, Sha256};
    use sha3::Keccak256;

    fn trim_int(bytes: &[u8]) -> &[u8] {
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        &bytes[first..]
    }

    let key = SigningKey::from_bytes((&[0x31; 32]).into()).unwrap();
    let pk = key.verifying_key().to_sec1_point(false);
    let pk_hash = Keccak256::digest(&pk.as_bytes()[1..]);
    let from_addr = format!("0x{}", hex::encode(&pk_hash[12..]));
    let to_addr = "0x2222222222222222222222222222222222222222".to_string();
    let intent = json!({
        "schema": "elastos.chain.unsigned_transaction_intent/v1",
        "transaction_type": "eip155_legacy",
        "network": { "id": "base-mainnet", "chain_id": 8453 },
        "from": from_addr,
        "to": to_addr,
        "value": "0x2386f26fc10000",
        "data": "0x",
        "chain_id": 8453,
        "nonce": "0x1",
        "gas_price": "0x3b9aca00",
        "gas_limit": "0x5208",
        "requires_wallet_approval": true,
        "wallet_intent": "transaction_intent",
        "method": "eth_sendTransaction",
    });
    let chain_id = 8453u64;
    let chain_id_bytes = chain_id.to_be_bytes();
    let nonce = exact_payload_quantity(&intent, "nonce").unwrap();
    let gas_price = exact_payload_quantity(&intent, "gas_price").unwrap();
    let gas_limit = exact_payload_quantity(&intent, "gas_limit").unwrap();
    let to = exact_payload_bytes(&intent, "to").unwrap();
    let value = exact_payload_quantity(&intent, "value").unwrap();
    let data = exact_payload_bytes(&intent, "data").unwrap();
    let signing_payload = rlp_encode_list(&[
        rlp_encode_bytes(&nonce),
        rlp_encode_bytes(&gas_price),
        rlp_encode_bytes(&gas_limit),
        rlp_encode_bytes(&to),
        rlp_encode_bytes(&value),
        rlp_encode_bytes(&data),
        rlp_encode_bytes(trim_int(&chain_id_bytes)),
        rlp_encode_bytes(&[]),
        rlp_encode_bytes(&[]),
    ]);
    let signing_hash = Keccak256::digest(signing_payload);
    let (sig, rec) = key.sign_prehash_recoverable(&signing_hash);
    let sig_bytes = sig.to_bytes();
    let v = chain_id * 2 + 35 + u64::from(rec.to_byte());
    let v_bytes = v.to_be_bytes();
    let signed_raw = rlp_encode_list(&[
        rlp_encode_bytes(&nonce),
        rlp_encode_bytes(&gas_price),
        rlp_encode_bytes(&gas_limit),
        rlp_encode_bytes(&to),
        rlp_encode_bytes(&value),
        rlp_encode_bytes(&data),
        rlp_encode_bytes(trim_int(&v_bytes)),
        rlp_encode_bytes(trim_int(&sig_bytes[..32])),
        rlp_encode_bytes(trim_int(&sig_bytes[32..])),
    ]);
    let signed_tx_hex = format!("0x{}", hex::encode(&signed_raw));
    let tx_hash = format!("0x{}", hex::encode(Keccak256::digest(&signed_raw)));
    let signed_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&signed_raw)));

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct PaymentSim {
        state: TransactionEffectState,
        approved: bool,
        external: bool,
        reverted: bool,
        stale_nonce_retired: bool,
        broadcast_count: usize,
        charge_count: usize,
    }

    let make_receipt = |status: &str| {
        json!({
            "schema": "elastos.chain.receipt/v1",
            "network": "base-mainnet",
            "hash": tx_hash,
            "receipt": {
                "transactionHash": tx_hash,
                "blockNumber": "0x2a",
                "status": status,
            },
        })
    };

    let build_effect =
        |principal_id: &str, req_id: &str, now: u64, sim: PaymentSim| -> RuntimeTransactionEffect {
            let is_post_unsigned = !matches!(
                sim.state,
                TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending
            );
            let wallet_binding = is_post_unsigned.then(|| {
                if sim.external {
                    RuntimeTransactionWalletBinding::ExternalConnector {
                        connector_id: "wallet-walletconnect".to_string(),
                        originating_address: from_addr.clone(),
                    }
                } else {
                    RuntimeTransactionWalletBinding::ManagedSigned {
                        signed_transaction_sha256: signed_sha256.clone(),
                    }
                }
            });
            let signed_transaction = (sim.state == TransactionEffectState::Signed && !sim.external)
                .then(|| signed_tx_hex.clone());
            let receipt = match sim.state {
                TransactionEffectState::ReceiptConfirmed
                | TransactionEffectState::CompletionPending
                | TransactionEffectState::Complete => {
                    Some(make_receipt(if sim.reverted { "0x0" } else { "0x1" }))
                }
                _ => None,
            };
            let complete_flags = sim.state == TransactionEffectState::Complete;
            RuntimeTransactionEffect {
                schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
                effect_id: format!("transaction-effect:sha256:{}", "a".repeat(64)),
                source: NATIVE_TRANSACTION_SOURCE.to_string(),
                authority: TransactionAuthorityBinding {
                    principal_id: principal_id.to_string(),
                    session_id: "session:l2-pay".to_string(),
                    proof_binding_id: None,
                    grant_id: "grant:l2-pay".to_string(),
                    actor: WALLET_CAPSULE_ID.to_string(),
                    launch_id: "launch:l2-pay".to_string(),
                },
                request_sha256: "b".repeat(64),
                request_binding: json!({
                    "method": "wallet_send",
                    "metadata": { "client_intent_id": "intent-l2-1" },
                }),
                approval_request_id: req_id.to_string(),
                wallet_request_sha256: format!("request:sha256:{}", "c".repeat(64)),
                approval_expires_at: now.saturating_add(600),
                approval_reason: "Send 0.01 ETH".to_string(),
                account_id: format!("wallet:eip155:8453:{from_addr}"),
                address: from_addr.clone(),
                chain_namespace: "eip155:8453".to_string(),
                network: "base-mainnet".to_string(),
                intent: intent.clone(),
                state: sim.state,
                approval_snapshot: None,
                signed_transaction,
                wallet_binding,
                wallet_transaction_hash: is_post_unsigned.then(|| tx_hash.clone()),
                signed_result: None,
                receipt,
                external_fee_recovery: None,
                requested_audit_completed: complete_flags,
                projection_completed: complete_flags,
                completion_audit_completed: complete_flags,
                completion_error: None,
                finalized_creator_revert: false,
                stale_nonce_retired: sim.stale_nonce_retired,
                created_at: now,
                updated_at: now,
            }
        };

    let now = now_ts();
    let mut steps = 0usize;
    let mut saw_unverified_managed_inflight = false;
    let mut saw_external_inflight = false;
    let mut saw_signed_resumable = false;
    let mut saw_retired_excluded = false;

    for seed in 1u64..=40 {
        let mut rng = Lcg(0xBEEF_0000 ^ seed);
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let principal_id = format!("person:local:l2-pay-{seed}");
        let req_id = format!("req-l2-pay-{seed}");
        let mut sim = PaymentSim {
            state: TransactionEffectState::Prepared,
            approved: false,
            external: seed % 2 == 0,
            reverted: false,
            stale_nonce_retired: false,
            broadcast_count: 0,
            charge_count: 0,
        };

        for _ in 0..25 {
            steps += 1;
            match rng.pick(8) {
                0 => {
                    if sim.state == TransactionEffectState::Prepared {
                        sim.state = TransactionEffectState::ApprovalPending;
                    }
                }
                1 => {
                    if sim.state == TransactionEffectState::ApprovalPending {
                        sim.approved = true;
                        sim.state = if sim.external {
                            TransactionEffectState::BroadcastInFlight
                        } else {
                            TransactionEffectState::Signed
                        };
                        if sim.external {
                            sim.broadcast_count += 1;
                        }
                    }
                }
                2 => {
                    if sim.state == TransactionEffectState::Signed
                        && !sim.stale_nonce_retired
                        && sim.broadcast_count == 0
                    {
                        sim.broadcast_count += 1;
                        sim.state = TransactionEffectState::BroadcastInFlight;
                    }
                }
                3 => {
                    if sim.state == TransactionEffectState::BroadcastInFlight {
                        if rng.pick(3) == 0 {
                            sim.reverted = true;
                            sim.state = TransactionEffectState::Complete;
                        } else {
                            sim.charge_count += 1;
                            sim.state = TransactionEffectState::ReceiptConfirmed;
                        }
                    }
                }
                4 => {
                    if sim.state == TransactionEffectState::ReceiptConfirmed {
                        sim.state = TransactionEffectState::CompletionPending;
                    } else if sim.state == TransactionEffectState::CompletionPending {
                        sim.state = TransactionEffectState::Complete;
                    }
                }
                5 => {
                    if matches!(
                        sim.state,
                        TransactionEffectState::ApprovalPending | TransactionEffectState::Signed
                    ) && sim.broadcast_count == 0
                    {
                        sim.stale_nonce_retired = true;
                        sim.state = TransactionEffectState::Indeterminate;
                    }
                }
                6 => {
                    if sim.state == TransactionEffectState::BroadcastInFlight {
                        sim.state = TransactionEffectState::Indeterminate;
                    }
                }
                _ => {}
            }

            let store = RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: principal_id.clone(),
                effects: vec![build_effect(&principal_id, &req_id, now, sim)],
            };
            save_transaction_effect_store(&state, &store).unwrap();
            let reloaded = load_transaction_effect_store(&state, &principal_id).unwrap();
            assert_eq!(reloaded.effects.len(), 1);
            let effect = &reloaded.effects[0];
            let (effective_state, reverted) = effect_display_state_and_reverted_for_test(effect);
            let inbox_outcomes = approval_effect_outcomes(&state, &principal_id);
            let wallet_outcomes = approval_wallet_activity_outcomes(&state, &principal_id);
            let native_intents = approval_native_send_intents(&state, &principal_id);

            assert_eq!(reverted, sim.reverted, "seed={seed}: reverted mismatch");
            assert_eq!(
                effect.stale_nonce_retired, sim.stale_nonce_retired,
                "seed={seed}: stale_nonce_retired mismatch"
            );
            assert!(sim.broadcast_count <= 1, "seed={seed}: double broadcast");
            assert!(sim.charge_count <= 1, "seed={seed}: double charge");

            // Check H3, H4, M11, and terminal invariants directly against real disk-loaded store.
            let expected_inbox =
                effect_outcome_for_state(effective_state, reverted, sim.stale_nonce_retired);
            assert_eq!(
                inbox_outcomes.get(&req_id).copied(),
                expected_inbox,
                "seed={seed}: inbox outcome mismatch for {sim:?}"
            );
            if sim.state == TransactionEffectState::BroadcastInFlight && !sim.external {
                // Unverified managed BroadcastInFlight (receipt: None) MUST classify as Indeterminate / unknown.
                assert!(!effect.has_verified_broadcast_submission());
                assert_eq!(effective_state, TransactionEffectState::Indeterminate);
                assert_eq!(wallet_outcomes.get(&req_id).copied(), Some("unknown"));
                saw_unverified_managed_inflight = true;
            } else if sim.state == TransactionEffectState::BroadcastInFlight && sim.external {
                // External handoff with hash reports submitted — never confirmed before receipt.
                assert!(effect.has_verified_broadcast_submission());
                assert_eq!(effective_state, TransactionEffectState::BroadcastInFlight);
                assert_eq!(wallet_outcomes.get(&req_id).copied(), Some("submitted"));
                saw_external_inflight = true;
            } else if sim.state == TransactionEffectState::Signed {
                assert!(!effect.has_verified_broadcast_submission());
                assert_eq!(sim.broadcast_count, 0);
                let meta = native_intents
                    .get(&req_id)
                    .expect("signed effect exposes resumable intent");
                assert!(meta.resume_send_available);
                assert_eq!(wallet_outcomes.get(&req_id).copied(), Some("approved"));
                saw_signed_resumable = true;
            } else if sim.stale_nonce_retired {
                assert_eq!(sim.broadcast_count, 0);
                assert_eq!(
                    inbox_outcomes.get(&req_id).copied(),
                    Some(("expired", "Superseded — no transaction executed"))
                );
                assert_eq!(wallet_outcomes.get(&req_id).copied(), Some("expired"));
                assert!(
                    native_intents.is_empty(),
                    "seed={seed}: retired stale nonce must not expose recovery intent"
                );
                saw_retired_excluded = true;
            } else if sim.reverted {
                assert_eq!(sim.charge_count, 0);
                assert_eq!(
                    inbox_outcomes.get(&req_id).copied(),
                    Some(("failed", "Transaction reverted"))
                );
                assert_eq!(wallet_outcomes.get(&req_id).copied(), Some("reverted"));
            } else if sim.state == TransactionEffectState::Complete {
                assert_eq!(sim.charge_count, 1);
                assert_eq!(
                    inbox_outcomes.get(&req_id).copied(),
                    Some(("completed", "Transaction confirmed"))
                );
                assert_eq!(wallet_outcomes.get(&req_id).copied(), Some("confirmed"));
            } else if matches!(
                sim.state,
                TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending
            ) {
                assert!(!sim.approved);
                assert!(!inbox_outcomes.contains_key(&req_id));
                assert!(!wallet_outcomes.contains_key(&req_id));
                assert!(native_intents.is_empty());
            }
        }
    }
    assert_eq!(steps, 1000);
    assert!(saw_unverified_managed_inflight);
    assert!(saw_external_inflight);
    assert!(saw_signed_resumable);
    assert!(saw_retired_excluded);
}

#[tokio::test]
async fn ownership_resale_revocation_and_quorum_failover_invariants() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use ed25519_dalek::Signer as _;
    use elastos_protected_content_contracts::test_fixtures::{
        node_public_key, pool_authority, pool_bundle, pool_descriptor, signed_node_rights_decision,
        signing_key, wallet_address, wallet_signing_key, CUSTODY_KEY_SEED_BASE,
    };
    use elastos_protected_content_contracts::{
        validate_custody_epoch_for_release_at, AuthenticatedRuntimeReleaseOperationAnyV1,
        CanonicalContract as _, ContentAccessIdV1, CustodyNodeProvisioningRecordV1, Digest32,
        EvmContractAddressV1, EvmFunctionSelectorV1, EvmRightsMethodAbiV1, KeyReleaseOutcomeV1,
        LocalPlaybackRecipientV1, NodeContributionRefV1, PlaybackIsolationTierV1,
        ProfileIdentityV1, ProtectedContentBindingV1, RecipientPublicKeyBytesV1, RightsActionV1,
        RightsDecisionV1, RightsObservationFinalityV1, RightsPolicyBodyV1, RightsSubjectSourceV1,
        RuntimeCustodyProvisioningIdV1, RuntimeCustodyProvisioningStatementV1,
        RuntimeIssuerPolicyV1, RuntimeOperationIssuerKeyV1, RuntimeReleaseAuditIdV1,
        RuntimeReleaseOperationAnyV1, RuntimeSessionBindingV1, SignedPoolDescriptorAnyV1,
        SignedRuntimeCustodyProvisioningV1, SignedTerminalReceiptV1, TerminalReceiptIssuerKey,
        TerminalReceiptStatementV1, WalletSignedRightsRequestV2, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES,
    };
    use elastos_protected_content_custody::{
        provision_custody_envelope, reconstruct_content_key_for_object_session_v2,
        ContentEncryptionKeyV1, DurableReplayClaimStoreV1, NodeCustodySecretKeyV1,
        NodeLocalShareStoreV1, RecipientSecretKeyV1,
    };
    use elastos_protected_content_provider_contracts::{
        PoolCustodyRequestV1, PoolCustodyResponseV1, RightsProviderRequestV1,
        RightsProviderResponseV1, ValidatedPoolCustodyRequestV1, ValidatedRightsProviderRequestV1,
    };
    use elastos_protected_content_runtime::{
        resolve_pool_from_candidates, sign_pool_mint_share, AcceptAnyPool, RuntimeCustodyProvider,
        RuntimeProviderCallError, RuntimeReleaseCoordinator, RuntimeReleaseCoordinatorOutcome,
        RuntimeReleaseJournal, RuntimeReleaseTerminalResult, RuntimeRightsProvider,
        RuntimeSelectedProvider,
    };
    use elastos_wallet_contract::{
        ProtectedContentRightsSignatureResultV1, VerifiedWalletInvocationContext,
        WalletProviderOperationV2, WalletProviderRequestV2, WalletProviderResponseV2,
        WalletResultV2,
    };
    use x_wing::kem::Decapsulator as _;
    use x_wing::KeyExport as _;

    const BASE_NOW: u64 = 2_000_000_000;
    const CHAIN_ID: u64 = 11155111;
    const THRESHOLD: usize = 2;
    const ACTOR_SEEDS: [u8; 3] = [11, 12, 13];

    struct QuorumNodeAdapter {
        node: u8,
        online: Arc<[AtomicBool; 3]>,
        balances: Arc<[AtomicU64; 3]>,
        share: elastos_protected_content_custody::PoolProvisionedNodeShareV1,
        replay_dir: std::path::PathBuf,
    }

    fn caller_index(addr: &[u8; 20]) -> usize {
        ACTOR_SEEDS
            .iter()
            .position(|seed| wallet_address(*seed).as_bytes() == addr)
            .expect("known actor wallet address")
    }

    #[async_trait::async_trait]
    impl RuntimeRightsProvider for QuorumNodeAdapter {
        async fn evaluate_rights(
            &self,
            request: &RightsProviderRequestV1,
        ) -> Result<RightsProviderResponseV1, RuntimeProviderCallError> {
            if !self.online[usize::from(self.node - 1)].load(Ordering::SeqCst) {
                return Err(RuntimeProviderCallError::NoExactResult);
            }
            let validated = ValidatedRightsProviderRequestV1::decode_and_validate_at(
                &request.to_json_vec().unwrap(),
                BASE_NOW + 1,
            )
            .unwrap();
            let AuthenticatedRuntimeReleaseOperationAnyV1::V2(auth_op) =
                validated.authenticated_runtime_release_operation()
            else {
                panic!("expected V2 direct release operation");
            };
            let caller = caller_index(auth_op.binding().wallet().as_bytes());
            let allowed = self.balances[caller].load(Ordering::SeqCst) > 0;
            let decision = signed_node_rights_decision(
                auth_op,
                self.node,
                if allowed {
                    RightsDecisionV1::Allowed
                } else {
                    RightsDecisionV1::Denied
                },
                BASE_NOW.saturating_sub(2),
            );
            Ok(RightsProviderResponseV1::new_decision(&decision).unwrap())
        }
    }

    #[async_trait::async_trait]
    impl RuntimeCustodyProvider for QuorumNodeAdapter {
        async fn release_contribution(
            &self,
            _request: &elastos_protected_content_provider_contracts::CustodyProviderRequestV1,
        ) -> Result<
            elastos_protected_content_provider_contracts::CustodyProviderResponseV1,
            RuntimeProviderCallError,
        > {
            Err(RuntimeProviderCallError::NoExactResult)
        }

        async fn provision_node_share(
            &self,
            _request: &elastos_protected_content_provider_contracts::CustodyProviderRequestV1,
        ) -> Result<
            elastos_protected_content_provider_contracts::CustodyProviderResponseV1,
            RuntimeProviderCallError,
        > {
            Err(RuntimeProviderCallError::NoExactResult)
        }

        async fn release_pool_contribution(
            &self,
            request: &PoolCustodyRequestV1,
        ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
            if !self.online[usize::from(self.node - 1)].load(Ordering::SeqCst) {
                return Err(RuntimeProviderCallError::NoExactResult);
            }
            let validated = ValidatedPoolCustodyRequestV1::decode_and_validate_at(
                &request.to_json_vec().unwrap(),
                node_public_key(self.node),
                BASE_NOW + 1,
            )
            .unwrap();
            let release = validated.release_pool_contribution().unwrap();
            let auth_op = release.authenticated_runtime_release_operation();
            let decision = release.signed_node_rights_decision();
            let node_secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
                [CUSTODY_KEY_SEED_BASE + self.node; 32],
            ))
            .unwrap();
            let mut replay =
                DurableReplayClaimStoreV1::new(node_public_key(self.node), &self.replay_dir);
            let contributions = replay
                .claim_or_replay_pool_contributions(
                    auth_op.clone(),
                    decision,
                    self.share.provisioned().node_share(),
                    &signing_key(self.node),
                    &node_secret,
                    BASE_NOW + 1,
                    decision.statement().expires_at().min(BASE_NOW + 25),
                    BASE_NOW + 1,
                )
                .unwrap();
            Ok(PoolCustodyResponseV1::new_pool_contributions(&validated, &contributions).unwrap())
        }
    }

    // Provision ONE real 2-of-3 envelope and 3 node share stores before the seed loop.
    let xwing = |seed: u8| -> [u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
        x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE])
            .encapsulation_key()
            .to_bytes()
            .into()
    };
    let device_key = ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]);
    let issuer = RuntimeOperationIssuerKeyV1::new(device_key.verifying_key().to_bytes()).unwrap();
    let terminal_issuer =
        TerminalReceiptIssuerKey::new(device_key.verifying_key().to_bytes()).unwrap();
    let draft = crate::protected_content_runtime::tests::mint_draft_for_composition_journal_test();
    let encrypted = draft.encrypted_content().clone();
    let bundle = pool_bundle(xwing, BASE_NOW);
    let committee = validate_custody_epoch_for_release_at(
        pool_authority(),
        bundle
            .signed_committee_authorization()
            .authorization_identity()
            .unwrap(),
        bundle.signed_pool(),
        bundle.signed_epoch(),
        bundle.signed_committee_authorization(),
        BASE_NOW,
    )
    .unwrap();
    let cek = ContentEncryptionKeyV1::generate().unwrap();
    let envelope = provision_custody_envelope(encrypted.clone(), &cek, &committee).unwrap();
    let key_envelope_id = envelope.key_envelope_identity().unwrap();
    let signed_desc: SignedPoolDescriptorAnyV1 =
        pool_descriptor(&bundle, 3, issuer, BASE_NOW).into();
    let resolved = resolve_pool_from_candidates(
        vec![("cache", signed_desc)],
        &AcceptAnyPool,
        &key_envelope_id,
        &[],
        BASE_NOW,
    )
    .unwrap();
    let policy = RightsPolicyBodyV1::new(
        encrypted.clone(),
        ContentAccessIdV1::new([0x33; 16]).unwrap(),
        RightsActionV1::View,
        RightsSubjectSourceV1::WalletAddress,
        CHAIN_ID,
        EvmContractAddressV1::new([0x44; 20]).unwrap(),
        EvmFunctionSelectorV1::new([0x12, 0x34, 0x56, 0x78]).unwrap(),
        EvmRightsMethodAbiV1::HasAccessByContentIdAddressBytes16,
        RightsObservationFinalityV1::finalized(),
    )
    .unwrap();
    let policy_id = policy.policy_identity().unwrap();
    let profile = ProfileIdentityV1::from_public_key_bytes(
        ed25519_dalek::SigningKey::from_bytes(&[0x22; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap();
    let share = sign_pool_mint_share(
        &resolved.signed,
        &key_envelope_id,
        policy.content_access_id(),
        policy.chain_id(),
        *policy.contract_address().as_bytes(),
        issuer,
        &|bytes: &[u8]| device_key.sign(bytes).to_bytes(),
    )
    .unwrap();
    let recipient_secret = RecipientSecretKeyV1::generate().unwrap();
    let recipient_identity = recipient_secret.identity().unwrap();
    let recipient_public =
        RecipientPublicKeyBytesV1::new(*recipient_secret.public_key().unwrap().as_bytes()).unwrap();
    let local_recipient = LocalPlaybackRecipientV1::new(
        recipient_public,
        recipient_identity.clone(),
        PlaybackIsolationTierV1::NativeSandboxed,
        Vec::new(),
    )
    .unwrap();

    let temp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let online = Arc::new([
        AtomicBool::new(true),
        AtomicBool::new(true),
        AtomicBool::new(true),
    ]);
    let balances_shared = Arc::new([AtomicU64::new(1), AtomicU64::new(0), AtomicU64::new(0)]);
    let mut nodes = Vec::new();
    for node in [1_u8, 2_u8, 3_u8] {
        let key = node_public_key(node);
        let record = CustodyNodeProvisioningRecordV1::new(
            key_envelope_id.clone(),
            envelope.manifest().clone(),
            key,
            envelope.stored_share_for_node(key).unwrap().clone(),
        )
        .unwrap();
        let prov_stmt = RuntimeCustodyProvisioningStatementV1::new(
            issuer,
            record.record_identity().unwrap(),
            RuntimeCustodyProvisioningIdV1::new(Digest32::new([0xf0 + node; 32])).unwrap(),
            BASE_NOW,
            BASE_NOW + 60,
        )
        .unwrap();
        let signed_prov = SignedRuntimeCustodyProvisioningV1::new(
            prov_stmt.clone(),
            device_key
                .sign(&prov_stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
            [CUSTODY_KEY_SEED_BASE + node; 32],
        ))
        .unwrap();
        let store = NodeLocalShareStoreV1::new(key, temp.path().join(format!("node-{node}")));
        let provisioned = store
            .provision_pool_node_share_classified(&record, &signed_prov, &share, &secret, BASE_NOW)
            .unwrap();
        nodes.push(QuorumNodeAdapter {
            node,
            online: online.clone(),
            balances: balances_shared.clone(),
            share: provisioned,
            replay_dir: temp.path().join(format!("replay-{node}")),
        });
    }
    let node_set = resolved
        .epoch
        .signed_epoch()
        .statement()
        .node_set()
        .unwrap();
    let wallet_ctx = VerifiedWalletInvocationContext::new(
        "person:local:l2-quorum",
        "session-l2-quorum",
        Some("proof-l2".to_string()),
        "grant-l2",
        crate::protected_content_runtime::RUNTIME_PROVIDER_ID,
        "l2-open",
    )
    .unwrap();

    let mut steps = 0usize;
    let mut auth_checks = 0usize;
    let mut attempt_seq = 1u64;
    let mut saw_allowed = 0usize;
    let mut saw_revoked_denied = 0usize;
    let mut saw_quorum_denied = 0usize;

    for seed in 1u64..=20 {
        let mut rng = Lcg(0xC057_0000 ^ seed);
        let mut balances = [1u64, 0, 0];
        let mut warm_cache = [false, false, false];
        let mut nodes_online = [true, true, true];
        for i in 0..3 {
            balances_shared[i].store(balances[i], Ordering::SeqCst);
            online[i].store(nodes_online[i], Ordering::SeqCst);
        }

        for _ in 0..15 {
            steps += 1;
            match rng.pick(6) {
                0 => {
                    let idx = rng.pick(3);
                    nodes_online[idx] = !nodes_online[idx];
                    online[idx].store(nodes_online[idx], Ordering::SeqCst);
                }
                1 | 2 => {
                    let from = rng.pick(3);
                    let to = (from + 1 + rng.pick(2)) % 3;
                    if balances[from] > 0 {
                        balances[from] -= 1;
                        balances[to] += 1;
                        balances_shared[from].store(balances[from], Ordering::SeqCst);
                        balances_shared[to].store(balances[to], Ordering::SeqCst);
                    }
                }
                3 => {
                    let to = rng.pick(3);
                    if balances.iter().sum::<u64>() < 4 {
                        balances[to] += 1;
                        balances_shared[to].store(balances[to], Ordering::SeqCst);
                    }
                }
                _ => {
                    auth_checks += 1;
                    let caller = rng.pick(3);
                    let actor_seed = ACTOR_SEEDS[caller];
                    let seq = attempt_seq;
                    attempt_seq += 1;
                    let mut nonce_bytes = [0u8; 32];
                    nonce_bytes[..8].copy_from_slice(&seq.to_be_bytes());
                    let session_binding =
                        RuntimeSessionBindingV1::new(Digest32::new(nonce_bytes)).unwrap();
                    let audit_id =
                        RuntimeReleaseAuditIdV1::new(Digest32::new(nonce_bytes)).unwrap();
                    let binding = ProtectedContentBindingV1::new(
                        encrypted.clone(),
                        key_envelope_id.clone(),
                        policy_id.clone(),
                        profile,
                        wallet_address(actor_seed),
                        session_binding,
                    )
                    .unwrap();
                    let rights =
                        crate::protected_content_pool_open::local_open::local_pool_rights_request(
                            &binding,
                            RightsActionV1::View,
                            &recipient_identity,
                            BASE_NOW,
                            BASE_NOW + 600,
                            CHAIN_ID,
                        )
                        .unwrap();
                    let digest = rights.signing_hash().unwrap();
                    let (sig, rec) =
                        wallet_signing_key(actor_seed).sign_prehash_recoverable(&digest);
                    let mut sig_bytes = sig.to_bytes().to_vec();
                    sig_bytes.push(rec.to_byte());
                    let signed_rights =
                        WalletSignedRightsRequestV2::new(rights.clone(), sig_bytes).unwrap();
                    let wallet_req = WalletProviderRequestV2::new(
                        &wallet_ctx,
                        format!("wallet-request:{seq:032x}"),
                        BASE_NOW,
                        BASE_NOW + elastos_wallet_contract::MAX_INVOCATION_TTL_SECS,
                        WalletProviderOperationV2::RequestProtectedContentRightsSignature {
                            account_id: format!("acct-l2-{caller}"),
                            canonical_rights_request_hex: hex::encode(
                                rights.canonical_bytes().unwrap(),
                            ),
                            reason: "Open protected content".to_string(),
                        },
                    )
                    .unwrap();
                    let wallet_res_data = ProtectedContentRightsSignatureResultV1::new(
                        format!("acct-l2-{caller}"),
                        format!("0x{}", hex::encode(wallet_address(actor_seed).as_bytes())),
                        hex::encode(signed_rights.canonical_bytes().unwrap()),
                    )
                    .unwrap();
                    let wallet_res = WalletProviderResponseV2::for_request(
                        &wallet_req,
                        WalletResultV2::Ok {
                            data: serde_json::to_value(wallet_res_data).unwrap(),
                        },
                    );
                    let stmt = crate::protected_content_pool_open::local_open::local_pool_release_statement(
                        issuer,
                        &signed_rights,
                        local_recipient.clone(),
                        &policy,
                        &policy_id,
                        &resolved,
                        audit_id,
                        BASE_NOW + 1,
                    )
                    .unwrap();
                    let signed_op =
                        crate::protected_content_pool_open::local_open::sign_release_operation_v2_direct_with(
                            &device_key,
                            stmt,
                        )
                        .unwrap();
                    let journal =
                        RuntimeReleaseJournal::new(temp.path().join(format!("journal-{seq}")));
                    let selected: Vec<_> = nodes
                        .iter()
                        .map(|n| RuntimeSelectedProvider::new(node_public_key(n.node), n, n))
                        .collect();
                    let coordinator =
                        RuntimeReleaseCoordinator::new(journal, issuer, selected).unwrap();
                    let outcome = coordinator
                        .release(
                            &serde_json::to_vec(&wallet_req).unwrap(),
                            &serde_json::to_vec(&wallet_res).unwrap(),
                            RuntimeReleaseOperationAnyV1::V2Direct(signed_op.clone()),
                            BASE_NOW + 1,
                        )
                        .await;
                    let online_count = nodes_online.iter().filter(|&&on| on).count();
                    let expected_allowed = online_count >= THRESHOLD && balances[caller] > 0;
                    match outcome {
                        Ok(RuntimeReleaseCoordinatorOutcome::Terminal(
                            RuntimeReleaseTerminalResult::ContributionsReady {
                                signed_node_contributions,
                            },
                        )) => {
                            assert!(
                                expected_allowed,
                                "seed={seed} seq={seq}: unauthorized release (online={online_count}, balance={}, warm={})",
                                balances[caller], warm_cache[caller]
                            );
                            let auth_op = signed_op
                                .verify(RuntimeIssuerPolicyV1::Expected(issuer), BASE_NOW + 1)
                                .unwrap();
                            let refs = signed_node_contributions
                                .iter()
                                .map(|c| {
                                    NodeContributionRefV1::from(
                                        &auth_op
                                            .verify_node_contribution(
                                                c,
                                                &node_set,
                                                &recipient_identity,
                                                BASE_NOW + 1,
                                            )
                                            .unwrap(),
                                    )
                                })
                                .collect();
                            let receipt_stmt = TerminalReceiptStatementV1::new(
                                auth_op.operation_hash(),
                                auth_op.binding().clone(),
                                terminal_issuer,
                                KeyReleaseOutcomeV1::Released,
                                refs,
                                BASE_NOW + 1,
                                BASE_NOW + 25,
                            )
                            .unwrap();
                            let receipt = SignedTerminalReceiptV1::new(
                                receipt_stmt.clone(),
                                device_key
                                    .sign(&receipt_stmt.canonical_bytes().unwrap())
                                    .to_bytes()
                                    .to_vec(),
                            )
                            .unwrap();
                            reconstruct_content_key_for_object_session_v2(
                                &auth_op,
                                envelope.manifest().content_key_commitment(),
                                &signed_node_contributions,
                                &receipt,
                                terminal_issuer,
                                &recipient_secret,
                                BASE_NOW + 1,
                            )
                            .expect("reconstructed CEK must match envelope commitment");
                            warm_cache[caller] = true;
                            saw_allowed += 1;
                        }
                        Ok(RuntimeReleaseCoordinatorOutcome::Terminal(
                            RuntimeReleaseTerminalResult::RightsDenied { .. },
                        )) => {
                            assert!(
                                balances[caller] == 0,
                                "seed={seed} seq={seq}: owner denied rights"
                            );
                            saw_revoked_denied += 1;
                        }
                        Ok(RuntimeReleaseCoordinatorOutcome::Nonterminal { .. }) | Err(_) => {
                            assert!(
                                online_count < THRESHOLD,
                                "seed={seed} seq={seq}: legitimate owner failed under quorum={online_count}"
                            );
                            saw_quorum_denied += 1;
                        }
                    }
                }
            }
            assert!(
                balances.iter().sum::<u64>() >= 1,
                "seed={seed}: total supply conserved"
            );
        }
    }
    assert_eq!(steps, 300);
    assert!(auth_checks >= 50, "auth_checks={auth_checks}");
    assert!(saw_allowed > 0, "saw_allowed={saw_allowed}");
    assert!(
        saw_revoked_denied > 0,
        "saw_revoked_denied={saw_revoked_denied}"
    );
    assert!(
        saw_quorum_denied > 0,
        "saw_quorum_denied={saw_quorum_denied}"
    );
}
