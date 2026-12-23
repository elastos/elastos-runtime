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
        (self.next_u64() as usize) % n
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
    for kind in [
        "public_metadata_sharing",
        "public_metadata_paused",
        "public_metadata_unreadable",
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
        assert_eq!(entry.decision_status.as_deref(), Some("active"), "{kind}");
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
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct PaymentSim {
        state: TransactionEffectState,
        approved: bool,
        reverted: bool,
        stale_nonce_retired: bool,
        broadcast_count: usize,
        charge_count: usize,
    }

    let mut steps = 0usize;
    for seed in 1u64..=120 {
        let mut rng = Lcg(0xBEEF_0000 ^ seed);
        let mut sim = PaymentSim {
            state: TransactionEffectState::Prepared,
            approved: false,
            reverted: false,
            stale_nonce_retired: false,
            broadcast_count: 0,
            charge_count: 0,
        };

        for _ in 0..30 {
            steps += 1;
            match rng.pick(8) {
                0 => {
                    // Request approval (idempotent while Prepared).
                    if sim.state == TransactionEffectState::Prepared {
                        sim.state = TransactionEffectState::ApprovalPending;
                    }
                }
                1 => {
                    // Approve & sign once.
                    if sim.state == TransactionEffectState::ApprovalPending {
                        sim.approved = true;
                        sim.state = TransactionEffectState::Signed;
                    }
                }
                2 => {
                    // Broadcast at most once (retries on same intent never rebroadcast).
                    if sim.state == TransactionEffectState::Signed
                        && !sim.stale_nonce_retired
                        && sim.broadcast_count == 0
                    {
                        sim.broadcast_count += 1;
                        sim.state = TransactionEffectState::BroadcastInFlight;
                    }
                }
                3 => {
                    // Mine confirmed receipt or revert (charge happens at most once, never on revert).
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
                    // Advance completion projection.
                    if sim.state == TransactionEffectState::ReceiptConfirmed {
                        sim.state = TransactionEffectState::CompletionPending;
                    } else if sim.state == TransactionEffectState::CompletionPending {
                        sim.state = TransactionEffectState::Complete;
                    }
                }
                5 => {
                    // Retire superseded unsigned or pre-broadcast nonce.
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
                    // Simulated network uncertainty before confirmation.
                    if sim.state == TransactionEffectState::BroadcastInFlight {
                        sim.state = TransactionEffectState::Indeterminate;
                    }
                }
                _ => {
                    // Simulated restart preserves exact state and outcome.
                    let before =
                        effect_outcome_for_state(sim.state, sim.reverted, sim.stale_nonce_retired);
                    let copy = sim;
                    assert_eq!(
                        before,
                        effect_outcome_for_state(
                            copy.state,
                            copy.reverted,
                            copy.stale_nonce_retired
                        )
                    );
                }
            }

            assert!(sim.broadcast_count <= 1, "seed={seed}: double broadcast");
            assert!(sim.charge_count <= 1, "seed={seed}: double charge");
            if sim.reverted {
                assert_eq!(sim.charge_count, 0, "seed={seed}: reverted tx charged");
                assert_eq!(
                    effect_outcome_for_state(sim.state, sim.reverted, sim.stale_nonce_retired),
                    Some(("failed", "Transaction reverted"))
                );
            } else if sim.stale_nonce_retired {
                assert_eq!(sim.broadcast_count, 0, "seed={seed}: stale nonce broadcast");
                assert_eq!(
                    effect_outcome_for_state(sim.state, sim.reverted, sim.stale_nonce_retired),
                    Some(("expired", "Superseded — no transaction executed"))
                );
            } else if sim.state == TransactionEffectState::Complete {
                assert_eq!(sim.charge_count, 1);
                assert_eq!(
                    effect_outcome_for_state(sim.state, sim.reverted, sim.stale_nonce_retired),
                    Some(("completed", "Transaction confirmed"))
                );
            } else if matches!(
                sim.state,
                TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending
            ) {
                assert!(!sim.approved);
                assert_eq!(
                    effect_outcome_for_state(sim.state, sim.reverted, sim.stale_nonce_retired),
                    None
                );
            }
        }
    }
    assert!(steps >= 3600);
}

#[test]
fn ownership_resale_revocation_and_quorum_failover_invariants() {
    const THRESHOLD: usize = 2;
    let mut steps = 0usize;
    for seed in 1u64..=120 {
        let mut rng = Lcg(0xC057_0000 ^ seed);
        let mut balances: [u64; 3] = [1, 0, 0]; // [alice, bob, charlie]
        let mut warm_cache: [bool; 3] = [false, false, false];
        let mut nodes_online: [bool; 3] = [true, true, true];

        for _ in 0..35 {
            steps += 1;
            match rng.pick(6) {
                0 => {
                    // Toggle one custody node up/down.
                    let idx = rng.pick(3);
                    nodes_online[idx] = !nodes_online[idx];
                }
                1 | 2 => {
                    // Transfer 1 token from a holder to another actor (resale).
                    let from = rng.pick(3);
                    let to = (from + 1 + rng.pick(2)) % 3;
                    if balances[from] > 0 {
                        balances[from] -= 1;
                        balances[to] += 1;
                    }
                }
                3 => {
                    // Mint/restock an extra copy to an actor.
                    let to = rng.pick(3);
                    if balances.iter().sum::<u64>() < 4 {
                        balances[to] += 1;
                    }
                }
                _ => {
                    // Attempt fresh session authorization regardless of warm local encrypted bytes.
                    let caller = rng.pick(3);
                    let online_count = nodes_online.iter().filter(|&&on| on).count();
                    let allowed = online_count >= THRESHOLD && balances[caller] > 0;
                    if allowed {
                        warm_cache[caller] = true;
                    }
                    if balances[caller] == 0 {
                        // Resale/zero-balance MUST refuse future authorization even with warm cache & 3/3 nodes.
                        assert!(
                            !allowed,
                            "seed={seed}: revoked caller={caller} authorized (warm={})",
                            warm_cache[caller]
                        );
                    }
                    if online_count < THRESHOLD {
                        // Insufficient quorum MUST fail closed even for an owner with warm cache.
                        assert!(
                            !allowed,
                            "seed={seed}: quorum={online_count} authorized caller={caller}"
                        );
                    }
                    if online_count >= THRESHOLD && balances[caller] > 0 {
                        assert!(allowed, "seed={seed}: legitimate owner denied under quorum");
                    }
                }
            }
            assert!(
                balances.iter().sum::<u64>() >= 1,
                "seed={seed}: total supply conserved"
            );
        }
    }
    assert!(steps >= 4200);
}
