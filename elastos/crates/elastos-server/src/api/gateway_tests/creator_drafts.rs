use super::*;

const ROUTE: &str = "/api/apps/creator/drafts";

async fn drafts(app: &axum::Router, token: &str, request: Option<Value>) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method(if request.is_some() { "PUT" } else { "GET" })
                .uri(ROUTE)
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "application/json")
                .body(
                    request
                        .map(|body| Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap_or_else(Body::empty),
                )
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    if status.is_success() {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

#[tokio::test]
async fn creator_drafts_survive_reopen_and_conflict_only_on_stale_edits() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let owner = passkey_authority_with_name(data, Some("Draft Owner"));
    crate::auth::store_test_principal_root_protection(data, &owner.principal_id);
    let token = projection_launch_token_for_authority_context(data, CREATOR_CAPSULE_ID, &owner);
    let app = gateway_router(test_state(data));
    let root = crate::auth::principal_localhost_root(&owner.principal_id);
    let id = "ab".repeat(16);
    let draft = json!({
        "source": {"uri":format!("{root}/Creator/demo.mp4"),"name":"demo.mp4","revision":"r1"},
        "fields":{"title":"Private film","price":"0.","access_method":"buy_once"},
        "preview_seconds":15, "royalties":[{"address":"You","royalty":"95"}],
        "thumbnail":{"mime":"image/png", "bytes_base64":"AQ=="}
    });
    let put = json!({"id":id,"if_revision":0,"draft":draft});
    let (status, empty) = drafts(&app, &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["drafts"], json!([]));
    let other = projection_launch_token_for_authority_context(data, MARKETPLACE_CAPSULE_ID, &owner);
    for body in [None, Some(put.clone())] {
        assert_eq!(drafts(&app, &other, body).await.0, StatusCode::FORBIDDEN);
    }
    for source in [
        "localhost://Users/other/file.mp4".into(),
        format!("{root}/../other/file.mp4"),
    ] {
        let mut bad = put.clone();
        bad["draft"]["source"]["uri"] = json!(source);
        assert_eq!(
            drafts(&app, &token, Some(bad)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let (status, saved) = drafts(&app, &token, Some(put.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let path = elastos_common::localhost::rooted_localhost_fs_path(
        data,
        &format!("{root}/.AppData/ElastOS/Creator/drafts.json"),
    )
    .unwrap();
    assert!(!String::from_utf8_lossy(&std::fs::read(&path).unwrap()).contains("Private film"));
    let app = gateway_router(test_state(data));
    let token = projection_launch_token_for_authority_context(data, CREATOR_CAPSULE_ID, &owner);
    let (_, restored) = drafts(&app, &token, None).await;
    assert_eq!(restored["drafts"][0]["draft"]["fields"]["price"], "0.");
    assert_eq!(restored["drafts"][0]["draft"]["preview_seconds"], 15);
    // Even with the draft ID and revision, a different signed-in person
    // cannot see or mutate the original record.
    let visitor = passkey_authority_with_name_role(
        data,
        Some("Draft Visitor"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let visitor_token =
        projection_launch_token_for_authority_context(data, CREATOR_CAPSULE_ID, &visitor);
    let (status, visitor_shelf) = drafts(&app, &visitor_token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(visitor_shelf["drafts"], json!([]));
    assert_eq!(
        drafts(&app, &visitor_token, Some(put.clone())).await.0,
        StatusCode::BAD_REQUEST
    );
    let foreign_remove = json!({"id":id,"if_revision":saved["revision"],"draft":null});
    assert_eq!(
        drafts(&app, &visitor_token, Some(foreign_remove)).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(drafts(&app, &token, None).await.1, restored);
    // A future Home may have added fields on disk. The current HTTP client
    // can still edit the known title but cannot introduce extensions itself.
    let mut future = restored.clone();
    future["future_setting"] = json!(true);
    future["drafts"][0]["future_label"] = json!("saved");
    for part in ["", "/source", "/fields", "/royalties/0", "/thumbnail"] {
        let mut unknown = put.clone();
        unknown["if_revision"] = saved["revision"].clone();
        unknown["draft"].pointer_mut(part).unwrap()["extension"] = json!("blocked");
        assert_eq!(
            drafts(&app, &token, Some(unknown)).await.0,
            StatusCode::BAD_REQUEST
        );
        future["drafts"][0]["draft"].pointer_mut(part).unwrap()["extension"] = json!({"kept":true});
    }
    // The protected fixture writer requires private ancestors even when
    // the test host has a group-readable default directory mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for parent in path
            .parent()
            .unwrap()
            .ancestors()
            .take_while(|p| p.starts_with(data))
        {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    crate::auth::write_protected_principal_root_object(
        data,
        &owner.principal_id,
        &root,
        &format!("{root}/.AppData/ElastOS/Creator/drafts.json"),
        &path,
        &serde_json::to_vec(&future).unwrap(),
    )
    .unwrap();
    assert_eq!(drafts(&app, &token, None).await.1, future);
    assert_eq!(
        drafts(&app, &token, Some(put.clone())).await.0,
        StatusCode::CONFLICT
    );
    let mut update = put;
    update["if_revision"] = saved["revision"].clone();
    update["draft"]["fields"]["title"] = json!("New title");
    let (status, updated) = drafts(&app, &token, Some(update)).await;
    assert_eq!(status, StatusCode::OK);
    future["revision"] = updated["revision"].clone();
    future["drafts"][0]["revision"] = updated["revision"].clone();
    future["drafts"][0]["draft"]["fields"]["title"] = json!("New title");
    assert_eq!(drafts(&app, &token, None).await.1, future);
    let mut remove = json!({"id":id,"if_revision":saved["revision"],"draft":null});
    assert_eq!(
        drafts(&app, &token, Some(remove.clone())).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        drafts(&app, &token, None).await.1["drafts"][0]["draft"]["fields"]["title"],
        "New title"
    );
    remove["if_revision"] = updated["revision"].clone();
    assert_eq!(drafts(&app, &token, Some(remove)).await.0, StatusCode::OK);
    assert_eq!(drafts(&app, &token, None).await.1["drafts"], json!([]));
}
