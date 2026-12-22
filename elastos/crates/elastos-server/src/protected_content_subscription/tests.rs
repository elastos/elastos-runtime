use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use super::*;

#[cfg(unix)]
fn owner_only_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(not(unix))]
fn owner_only_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
}

const PRINCIPAL: &str = "person:local:subscription-fixture";

fn stage(name: &str) -> RuntimeCustodyPurchaseStageRecord {
    RuntimeCustodyPurchaseStageRecord {
        stage: name.to_string(),
        effect_id: "runtime-effect:11111111111111111111111111111111".to_string(),
        approval_request_id: "wallet-request:11111111111111111111111111111111".to_string(),
        request_sha256: format!("sha256:{}", "33".repeat(32)),
        chain_namespace: "eip155:8453".to_string(),
        network: "base".to_string(),
        to: "0x0000000000000000000000000000000000000c01".to_string(),
        value: "0x2710".to_string(),
        data: "0x".to_string(),
    }
}

fn record(attempt: &str) -> RuntimeSubscriptionRecord {
    RuntimeSubscriptionRecord {
        schema: RUNTIME_SUBSCRIPTION_SCHEMA_V1.to_string(),
        principal_id: PRINCIPAL.to_string(),
        account_id: "wallet-account-fixture".to_string(),
        address: "0x0000000000000000000000000000000000000077".to_string(),
        chain_namespace: "eip155:8453".to_string(),
        network: "base".to_string(),
        channel: "0x0000000000000000000000000000000000000c01".to_string(),
        terms: RuntimeSubscriptionTerms {
            plan_id: 2,
            price: "0x2710".to_string(),
            pay_token: "0x0000000000000000000000000000000000000000".to_string(),
            duration: "0x278d00".to_string(),
        },
        attempt_id: attempt.repeat(32),
        approval_stage: None,
        subscribe_stage: stage("subscribe"),
        progress: RuntimeSubscriptionProgress::Pending {
            confirmed_approval: None,
            confirmed_subscribe: None,
        },
        created_at: 1,
        updated_at: 1,
    }
}

fn data_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    owner_only_dir(dir.path());
    dir
}

#[test]
fn a_new_attempt_is_created_once_and_a_second_press_finds_it() {
    let dir = data_dir();
    let first = record("a");
    assert!(matches!(
        create_runtime_subscription(dir.path(), &first).unwrap(),
        RuntimeSubscriptionCreateOutcome::Created
    ));
    // Another plan of the same channel is the same record: one payment per
    // channel at a time.
    let mut other_plan = record("b");
    other_plan.terms.plan_id = 3;
    match create_runtime_subscription(dir.path(), &other_plan).unwrap() {
        RuntimeSubscriptionCreateOutcome::Existing(existing) => assert_eq!(*existing, first),
        other => panic!("expected the recorded attempt, got {other:?}"),
    }
    assert_eq!(
        load_runtime_subscription(dir.path(), PRINCIPAL, &first.key()).unwrap(),
        Some(first)
    );
}

#[test]
fn only_the_recorded_attempt_can_advance_or_retire_its_record() {
    let dir = data_dir();
    let first = record("a");
    create_runtime_subscription(dir.path(), &first).unwrap();
    let mut stale = record("b");
    stale.updated_at = 9;
    assert!(!update_runtime_subscription(dir.path(), &stale).unwrap());
    assert!(
        !retire_runtime_subscription(dir.path(), PRINCIPAL, &first.key(), &"b".repeat(32)).unwrap()
    );
    let mut advanced = first.clone();
    advanced.updated_at = 2;
    assert!(update_runtime_subscription(dir.path(), &advanced).unwrap());
    assert!(
        retire_runtime_subscription(dir.path(), PRINCIPAL, &first.key(), &first.attempt_id)
            .unwrap()
    );
    assert_eq!(
        load_runtime_subscription(dir.path(), PRINCIPAL, &first.key()).unwrap(),
        None
    );
    assert!(!update_runtime_subscription(dir.path(), &advanced).unwrap());
}

#[test]
fn records_are_kept_apart_per_principal_and_channel() {
    let dir = data_dir();
    let first = record("a");
    create_runtime_subscription(dir.path(), &first).unwrap();
    let mut other_channel = record("b");
    other_channel.channel = "0x0000000000000000000000000000000000000c02".to_string();
    assert!(matches!(
        create_runtime_subscription(dir.path(), &other_channel).unwrap(),
        RuntimeSubscriptionCreateOutcome::Created
    ));
    assert_eq!(
        load_runtime_subscription(dir.path(), "person:local:someone-else", &first.key()).unwrap(),
        None
    );
}

#[test]
fn a_record_that_is_not_canonical_is_refused_before_any_write() {
    let dir = data_dir();
    let cases: Vec<fn(&mut RuntimeSubscriptionRecord)> = vec![
        |r| r.terms.plan_id = 0,
        |r| r.terms.price = "0x0".to_string(),
        |r| r.terms.price = "0x02710".to_string(),
        |r| r.terms.duration = "0x0".to_string(),
        |r| r.terms.pay_token = "0xZZ".to_string(),
        |r| r.channel = "0x0000000000000000000000000000000000000C01".to_string(),
        |r| r.channel = "../escape".to_string(),
        |r| r.chain_namespace = "eip155:08453".to_string(),
        |r| r.chain_namespace = "solana:1".to_string(),
        |r| r.attempt_id = "short".to_string(),
        |r| r.schema = "elastos.library.channel-subscription/v0".to_string(),
    ];
    for change in cases {
        let mut bad = record("a");
        change(&mut bad);
        assert!(create_runtime_subscription(dir.path(), &bad).is_err());
    }
    // Refused before the lock: nothing was created on disk.
    assert!(!dir.path().join(RUNTIME_SUBSCRIPTION_ROOT).exists());
}

#[test]
fn a_record_written_for_another_principal_or_channel_does_not_load() {
    let dir = data_dir();
    let mut swapped = record("a");
    create_runtime_subscription(dir.path(), &swapped).unwrap();
    let path = runtime_subscription_path(dir.path(), PRINCIPAL, &swapped.key()).unwrap();
    swapped.principal_id = "person:local:someone-else".to_string();
    write_owner_only_bytes(&path, &serde_json::to_vec(&swapped).unwrap()).unwrap();
    assert!(load_runtime_subscription(dir.path(), PRINCIPAL, &record("a").key()).is_err());
}

#[test]
fn a_stored_record_with_fields_from_a_later_version_still_loads() {
    let dir = data_dir();
    let original = record("a");
    create_runtime_subscription(dir.path(), &original).unwrap();
    let path = runtime_subscription_path(dir.path(), PRINCIPAL, &original.key()).unwrap();
    let mut stored = serde_json::to_value(&original).unwrap();
    stored["later_field"] = serde_json::json!("kept by a newer Runtime");
    stored["terms"]["later_field"] = serde_json::json!(1);
    stored["progress"]["pending"]["later_field"] = serde_json::json!(true);
    write_owner_only_bytes(&path, &serde_json::to_vec(&stored).unwrap()).unwrap();
    assert_eq!(
        load_runtime_subscription(dir.path(), PRINCIPAL, &original.key()).unwrap(),
        Some(original.clone())
    );

    // A known field with a value outside its rules is still refused.
    let mut invalid = stored.clone();
    invalid["terms"]["price"] = serde_json::json!("0x0");
    write_owner_only_bytes(&path, &serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert!(load_runtime_subscription(dir.path(), PRINCIPAL, &original.key()).is_err());
    let mut invalid = stored;
    invalid["attempt_id"] = serde_json::json!("not-an-attempt");
    write_owner_only_bytes(&path, &serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert!(load_runtime_subscription(dir.path(), PRINCIPAL, &original.key()).is_err());
}
