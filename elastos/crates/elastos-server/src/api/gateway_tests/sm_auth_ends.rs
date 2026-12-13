use super::*;
use crate::api::hosted_egress_admission::{
    acquire_admission, admission_gate, hold_admission_for_test,
};
use crate::api::model_provider_egress_decision as decisions;
use std::time::Duration;

const OFFER: &str = "model:hosted-0123456789abcdef0123456789abcdef";

fn approved(dir: &std::path::Path, authority: &TestPasskeyAuthority) -> String {
    crate::api::seed_model_provider_operator_offers_for_test(dir, vec![]).unwrap();
    let scope = decisions::EgressScope {
        offer_id: OFFER.into(),
        effect: "validate_models".into(),
        method: "GET".into(),
        url: "https://openrouter.ai/api/v1/models".into(),
        origin: "https://openrouter.ai".into(),
        recipient: "openrouter.ai".into(),
        payer: "this Home".into(),
        provider: "OpenRouter".into(),
        purpose: "Load hosted model choices".into(),
        configuration_id: "a".repeat(64),
    };
    let id = decisions::request(dir, &scope, Some(&authority.proof_binding_id)).unwrap();
    decisions::approve(dir, &id, &authority.proof_binding_id).unwrap();
    id
}

fn assert_status(dir: &std::path::Path, status: &str) {
    let bytes = crate::api::model_provider_config::read_hosted_egress_decisions(dir)
        .unwrap()
        .unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["decisions"][0]["status"], status);
}

async fn system_end_revoked_during_drain(delete: bool) {
    let dir = tempfile::tempdir().unwrap();
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    approved(dir.path(), &authority);
    let state = test_state(dir.path());
    let mut headers = test_browser_request("localhost:61180", "null")
        .headers_ref()
        .unwrap()
        .clone();
    headers.insert(
        "x-elastos-home-token",
        authority.system_token.parse().unwrap(),
    );
    let held = hold_admission_for_test(dir.path(), OFFER).await;
    let gate = admission_gate(dir.path(), OFFER);
    let mut task = Box::pin(async {
        if delete {
            super::super::gateway_home_system_ai_provider::system_ai_provider_delete(
                AxumState(state),
                headers,
                AxumJson(serde_json::from_value(json!({"id":OFFER})).unwrap()),
            )
            .await
        } else {
            super::super::gateway_home_system_ai_provider::system_approval_lens_revoke(
                AxumState(state),
                headers,
                AxumJson(serde_json::from_value(json!({"id":OFFER})).unwrap()),
            )
            .await
        }
    });
    assert!(tokio::time::timeout(Duration::from_millis(30), &mut task)
        .await
        .is_err());
    assert_status(dir.path(), "approved");
    assert_eq!(gate.ending.load(std::sync::atomic::Ordering::Acquire), 1);
    crate::auth::revoke_passkey_binding(
        dir.path(),
        &authority.proof_binding_id,
        crate::auth::now_ts(),
    )
    .unwrap();
    drop(held);
    let response = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap();
    assert!(!response.status().is_success());
    assert_status(dir.path(), "approved");
    assert_eq!(gate.ending.load(std::sync::atomic::Ordering::Acquire), 0);
    drop(
        tokio::time::timeout(Duration::from_secs(1), acquire_admission(&gate))
            .await
            .unwrap(),
    );
}

#[tokio::test]
async fn gateway_home_system_ai_provider_lens_revoke_rechecks_after_drain() {
    system_end_revoked_during_drain(false).await;
}

#[tokio::test]
async fn gateway_home_system_ai_provider_delete_rechecks_after_drain() {
    system_end_revoked_during_drain(true).await;
}

#[tokio::test]
async fn gateway_inbox_end_drains_before_decision_and_rechecks_admin() {
    for lose_admin in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let authority = passkey_authority_with_name(dir.path(), Some("admin"));
        if lose_admin {
            passkey_authority_with_name_role_credential(
                dir.path(),
                Some("remaining admin"),
                crate::auth::RuntimePrincipalRole::Admin,
                "remaining-admin-credential",
            );
        }
        let id = approved(dir.path(), &authority);
        let inbox_token = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &authority);
        let state = test_state(dir.path());
        let mut headers = test_browser_request("localhost:61180", "null")
            .headers_ref()
            .unwrap()
            .clone();
        headers.insert("x-elastos-home-token", inbox_token.parse().unwrap());
        headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
        let held = hold_admission_for_test(dir.path(), OFFER).await;
        let gate = admission_gate(dir.path(), OFFER);
        let body = Bytes::from(
            serde_json::to_vec(&json!({"action_id":format!("model-egress-end:{id}")})).unwrap(),
        );
        let mut task = Box::pin(super::super::gateway_inbox::inbox_action(
            AxumState(state),
            headers,
            body,
        ));
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut task)
            .await
            .is_err());
        assert_status(dir.path(), "approved");
        assert_eq!(gate.ending.load(std::sync::atomic::Ordering::Acquire), 1);
        if lose_admin {
            crate::auth::demote_passkey_to_guest(
                dir.path(),
                &authority.proof_binding_id,
                crate::auth::now_ts(),
            )
            .unwrap();
        }
        drop(held);
        let response = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap();
        if lose_admin {
            assert!(!response.status().is_success());
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert!(String::from_utf8_lossy(&bytes).contains("admin passkey required"));
            assert_status(dir.path(), "approved");
        } else {
            assert_eq!(response.status(), StatusCode::OK);
            assert_status(dir.path(), "ended");
        }
        assert_eq!(gate.ending.load(std::sync::atomic::Ordering::Acquire), 0);
        drop(
            tokio::time::timeout(Duration::from_secs(1), acquire_admission(&gate))
                .await
                .unwrap(),
        );
    }
}
