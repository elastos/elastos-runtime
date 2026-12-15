//! Mixed-version pool `session.prepare.v2` play: Carrier envelope decode, pool
//! wire refusal, failover before Wallet, and upgrade copy when every member is
//! incompatible.
//!
//! Prior Player and Reader releases without `pool_home_update_required`
//! support fall back to their generic retry message instead of the upgrade copy
//! from [`RUNTIME_CUSTODY_POOL_NEEDS_UPDATE_MESSAGE`].

use super::*;

use elastos_protected_content_runtime::{
    pool_custody_unsupported_op_carrier_error, pool_wire_answer, POOL_CUSTODY_UNSUPPORTED_OP,
    POOL_OP_SESSION_OPEN, POOL_OP_SESSION_PREPARE, POOL_REFUSAL_HOME_UPDATE_REQUIRED,
};
use elastos_runtime::provider::ProviderError;

use crate::carrier::carrier_provider_invoke_result;
use crate::custody_pool_resolver::pool_call_failure;
use crate::custody_surface::{
    carrier_op_allowed, OP_CUSTODY_POOL_SESSION_OPEN, OP_CUSTODY_POOL_SESSION_PREPARE,
    TARGET_CUSTODY_POOL,
};
use crate::protected_content_runtime::{
    RuntimeCustodyOpenProgress, RUNTIME_CUSTODY_NO_ELIGIBLE_SERVER_MESSAGE,
    RUNTIME_CUSTODY_POOL_NEEDS_UPDATE_MESSAGE,
};

/// Prior session v1 surface operations.
const V1_SESSION_PREPARE: &str = "session.prepare";
const V1_SESSION_OPEN: &str = "session.open";

/// Mixed-version holder that refuses `session.prepare.v2` before a successful attestation.
const MIXED_VERSION_PREPARE_REFUSER: u8 = 1;

fn successful_prepare_seeds(servers: &FakeServers<'_>) -> Vec<u8> {
    servers
        .prepared_seeds()
        .into_iter()
        .filter(|seed| *seed != MIXED_VERSION_PREPARE_REFUSER)
        .collect()
}

fn assert_each_seed_prepared_at_most_once(servers: &FakeServers<'_>) {
    let attempts = servers.prepared_seeds();
    for seed in 1..=3u8 {
        let count = attempts.iter().filter(|&&s| s == seed).count();
        assert!(
            count <= 1,
            "seed {seed} must not be prepared twice (including the refuser): {attempts:?}"
        );
    }
}

fn assert_refuser_never_opened(servers: &FakeServers<'_>) {
    assert!(
        !servers
            .opened()
            .iter()
            .any(|(seed, _)| *seed == MIXED_VERSION_PREPARE_REFUSER),
        "the incompatible member must not receive session.open.v2: {:?}",
        servers.opened()
    );
}

fn v1_carrier_unsupported_prepare_v2_envelope() -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "code": "provider_error",
        "error": pool_custody_unsupported_op_carrier_error(),
    })
}

fn mixed_version_prepare_refusal() -> PoolTransportError {
    let wire = carrier_provider_invoke_result(
        TARGET_CUSTODY_POOL,
        POOL_OP_SESSION_PREPARE,
        v1_carrier_unsupported_prepare_v2_envelope(),
    )
    .expect("carrier maps the unsupported-op envelope to pool wire");
    match pool_wire_answer(&wire).expect_err("pool wire refusal") {
        PoolTransportError::Refused(code) => {
            assert_eq!(code, POOL_REFUSAL_HOME_UPDATE_REQUIRED);
            PoolTransportError::Refused(code)
        }
        other => panic!("expected a typed pool refusal, got {other:?}"),
    }
}

#[test]
fn v2_buyer_prepare_op_does_not_match_v1_declared_surface() {
    assert_eq!(OP_CUSTODY_POOL_SESSION_PREPARE, POOL_OP_SESSION_PREPARE);
    assert_eq!(OP_CUSTODY_POOL_SESSION_OPEN, POOL_OP_SESSION_OPEN);
    assert_eq!(POOL_OP_SESSION_PREPARE, "session.prepare.v2");
    assert_eq!(POOL_OP_SESSION_OPEN, "session.open.v2");
    assert!(carrier_op_allowed(
        TARGET_CUSTODY_POOL,
        POOL_OP_SESSION_PREPARE
    ));
    assert!(!carrier_op_allowed(TARGET_CUSTODY_POOL, V1_SESSION_PREPARE));
    assert!(!carrier_op_allowed(TARGET_CUSTODY_POOL, V1_SESSION_OPEN));
    assert_ne!(POOL_OP_SESSION_PREPARE, V1_SESSION_PREPARE);
    assert_ne!(POOL_OP_SESSION_OPEN, V1_SESSION_OPEN);
}

#[test]
fn v1_holder_carrier_envelope_for_v2_prepare_op() {
    let envelope = v1_carrier_unsupported_prepare_v2_envelope();
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["code"], "provider_error");
    assert_eq!(
        envelope["error"],
        pool_custody_unsupported_op_carrier_error()
    );
}

#[test]
fn carrier_decode_maps_only_exact_custody_pool_v2_session_refusal() {
    let envelope = v1_carrier_unsupported_prepare_v2_envelope();
    let wire = carrier_provider_invoke_result(
        TARGET_CUSTODY_POOL,
        POOL_OP_SESSION_PREPARE,
        envelope.clone(),
    )
    .unwrap();
    assert_eq!(
        pool_wire_answer(&wire).unwrap_err(),
        PoolTransportError::Refused(POOL_REFUSAL_HOME_UPDATE_REQUIRED.into())
    );
    let open_wire =
        carrier_provider_invoke_result(TARGET_CUSTODY_POOL, POOL_OP_SESSION_OPEN, envelope.clone())
            .unwrap();
    assert!(matches!(
        pool_wire_answer(&open_wire),
        Err(PoolTransportError::Refused(code)) if code == POOL_REFUSAL_HOME_UPDATE_REQUIRED
    ));
    // Negatives: same text on another target/op, generic codes, and bare ProviderError.
    assert!(carrier_provider_invoke_result("content", "fetch", envelope.clone()).is_err());
    assert!(carrier_provider_invoke_result(
        TARGET_CUSTODY_POOL,
        POOL_OP_SESSION_PREPARE,
        serde_json::json!({
            "ok": false,
            "code": "denied",
            "error": pool_custody_unsupported_op_carrier_error(),
        }),
    )
    .is_err());
    assert!(carrier_provider_invoke_result(TARGET_CUSTODY_POOL, "describe", envelope,).is_err());
    let bare = pool_call_failure(
        POOL_OP_SESSION_PREPARE,
        &ProviderError::Provider(POOL_CUSTODY_UNSUPPORTED_OP.into()),
    );
    assert_eq!(bare, PoolTransportError::NoExactResult);
    assert!(!prepare_fails_over(&bare));
    assert!(!prepare_fails_over(&PoolTransportError::Refused(
        "binding_mismatch".into()
    )));
}

#[test]
fn unsupported_pool_session_prepare_is_failover_eligible() {
    let mapped = mixed_version_prepare_refusal();
    assert!(
        prepare_fails_over(&mapped),
        "mixed-version unsupported prepare must try the next server; got {mapped:?}"
    );
}

#[tokio::test]
async fn mixed_version_member_is_skipped_before_one_wallet_prompt() {
    let refusal = mixed_version_prepare_refusal();
    let pool = pool(1);
    let mut failed_over = false;
    for _ in 0..32 {
        let servers = FakeServers::new(&pool)
            .refusing(1, refusal.clone())
            .refusing(2, refusal.clone());
        let ports = FakePorts::new(&pool, &[WalletMode::Sign]);
        let keys = PoolDeliveryKeys::default();
        let opened = opened(
            open_pool_viewer(context(&pool, &[], None), &servers, &ports, &keys)
                .await
                .unwrap(),
        );
        let tried = servers.prepared_seeds();
        assert_eq!(tried.last(), Some(&3), "{tried:?}");
        assert_eq!(servers.opened()[0].0, 3);
        assert_eq!(opened.sessions.session_ids_hex(), [hex::encode([3u8; 16])]);
        assert_eq!(ports.wallet_calls(), 1, "one Wallet approval for the open");
        failed_over |= tried.len() > 1;
    }
    assert!(failed_over, "the open moved past incompatible members");
}

#[tokio::test]
async fn every_member_unsupported_prepare_shows_upgrade_before_wallet() {
    let refusal = mixed_version_prepare_refusal();
    let pool = pool(1);
    let mut servers = FakeServers::new(&pool);
    for seed in 1..=3 {
        servers = servers.refusing(seed, refusal.clone());
    }
    let ports = FakePorts::new(&pool, &[WalletMode::Sign]);
    let keys = PoolDeliveryKeys::default();
    let error = open_pool_viewer(context(&pool, &[], None), &servers, &ports, &keys)
        .await
        .err()
        .expect("every member is incompatible");
    assert_eq!(ports.wallet_calls(), 0, "no Wallet before upgrade copy");
    assert_eq!(
        error.to_string(),
        RUNTIME_CUSTODY_POOL_NEEDS_UPDATE_MESSAGE,
        "{error:#}"
    );
    let progress = error
        .downcast_ref::<RuntimeCustodyOpenProgress>()
        .expect("upgrade refusal carries typed open progress");
    assert!(!progress.resumable());
    assert_eq!(progress.stage_label(), "pool_home_update_required");
    assert!(
        !error
            .to_string()
            .contains(RUNTIME_CUSTODY_NO_ELIGIBLE_SERVER_MESSAGE),
        "upgrade copy must not read as a transient retry"
    );
    let mut tried = servers.prepared_seeds();
    tried.sort_unstable();
    assert_eq!(tried, [1, 2, 3]);
}

#[tokio::test]
async fn mixed_offline_and_upgrade_refusals_show_update_before_wallet() {
    let refusal = mixed_version_prepare_refusal();
    let pool = pool(1);
    let servers = FakeServers::new(&pool)
        .refusing(1, refusal.clone())
        .refusing(2, PoolTransportError::Unreachable)
        .refusing(3, refusal);
    let ports = FakePorts::new(&pool, &[WalletMode::Sign]);
    let keys = PoolDeliveryKeys::default();
    let error = open_pool_viewer(context(&pool, &[], None), &servers, &ports, &keys)
        .await
        .err()
        .expect("offline members do not hide upgrade");
    assert_eq!(ports.wallet_calls(), 0);
    assert_eq!(error.to_string(), RUNTIME_CUSTODY_POOL_NEEDS_UPDATE_MESSAGE);
}

#[tokio::test]
async fn session_open_skips_upgrade_member_after_wallet_without_second_prepare() {
    let refusal = mixed_version_prepare_refusal();
    let pool = pool(2);
    let servers = FakeServers::new(&pool)
        .refusing(1, refusal.clone())
        .refusing_next_open(refusal);
    let ports = FakePorts::new(&pool, &[WalletMode::Sign]);
    let keys = PoolDeliveryKeys::default();
    let opened = opened(
        open_pool_viewer(context(&pool, &[], None), &servers, &ports, &keys)
            .await
            .unwrap(),
    );
    let prepares = successful_prepare_seeds(&servers);
    assert_eq!(prepares.len(), 2, "one Wallet approval prepares two");
    assert_eq!(ports.wallet_calls(), 1, "no second Wallet pass");
    assert_each_seed_prepared_at_most_once(&servers);
    assert_refuser_never_opened(&servers);
    let attempts = servers.opened();
    assert_eq!(
        attempts.len(),
        2,
        "both prepared recipients received session.open.v2"
    );
    let failed = attempts[0].0;
    let survivor = attempts[1].0;
    assert_ne!(failed, survivor);
    assert_eq!(opened.sessions.servers_hex().len(), 1);
    assert_eq!(opened.sessions.session_ids_hex().len(), 1);
    assert_eq!(
        servers.closes.lock().unwrap().as_slice(),
        &[(failed, [failed; 16])]
    );
}

#[tokio::test]
async fn sole_prepared_server_open_upgrade_ends_with_typed_refusal() {
    let refusal = mixed_version_prepare_refusal();
    let pool = pool(1);
    let servers = FakeServers::new(&pool)
        .refusing(1, refusal.clone())
        .refusing_opens(2, refusal.clone())
        .refusing_opens(3, refusal);
    let ports = FakePorts::new(&pool, &[WalletMode::Sign]);
    let keys = PoolDeliveryKeys::default();
    let error = open_pool_viewer(context(&pool, &[], None), &servers, &ports, &keys)
        .await
        .err()
        .expect("the only prepared server refused open");
    assert_eq!(ports.wallet_calls(), 1);
    let prepares = successful_prepare_seeds(&servers);
    assert_eq!(
        prepares.len(),
        1,
        "exactly one successful prepare after failover"
    );
    assert_each_seed_prepared_at_most_once(&servers);
    assert_refuser_never_opened(&servers);
    let seed = prepares[0];
    assert_eq!(servers.opened().len(), 1);
    assert_eq!(servers.opened()[0].0, seed);
    assert_eq!(
        servers.closes.lock().unwrap().as_slice(),
        &[(seed, [seed; 16])]
    );
    assert_eq!(error.to_string(), RUNTIME_CUSTODY_POOL_NEEDS_UPDATE_MESSAGE);
    assert!(error
        .downcast_ref::<RuntimeCustodyOpenProgress>()
        .is_some_and(|progress| !progress.resumable()));
}
