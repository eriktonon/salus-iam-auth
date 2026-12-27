#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use http::{Method, StatusCode};
use serde_json::json;

use crate::common::{bootstrap_and_login, make_test_state, send_json};

#[tokio::test]
async fn e2e_client_lifecycle_patch_rotate_delete_idor_and_allowed_audiences() {
    let (_state, app) = make_test_state();
    let (root_tid, root_cookie) = bootstrap_and_login(&app, "root", "admin@salus.local").await;

    // 1. Create a plugin S2S client with explicit allowed_audiences and custom TTL (120s)
    //    Notice: never grants token-exchange nor iam:authz:write (§17.1C)
    let (st_create, _, created) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_tid}/apps"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "name": "Cost Explorer Plugin",
            "app_kind": "s2s_pqc_service",
            "allowed_grant_types": ["client_credentials"],
            "allowed_scopes": ["cost:read"],
            "allowed_audiences": ["plugin:cost-explorer"],
            "access_token_ttl_seconds": 120
        })),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "create failed: {created}");
    let client_id = created["client_id"].as_str().unwrap().to_owned();
    let secret_v1 = created["client_secret_once"].as_str().unwrap().to_owned();
    assert!(secret_v1.starts_with("siam_sec_"));
    assert_eq!(created["status"], "active");
    assert_eq!(
        created["allowed_audiences"],
        json!(["plugin:cost-explorer"])
    );
    assert_eq!(created["access_token_ttl_seconds"], 120);

    // GET /apps lists the app without exposing client_secret_once
    let (st_list, _, list_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/tenants/{root_tid}/apps"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    let listed = list_body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["client_id"] == client_id)
        .unwrap();
    assert!(listed.get("client_secret_once").is_none());
    assert_eq!(listed["allowed_audiences"], json!(["plugin:cost-explorer"]));
    assert_eq!(listed["access_token_ttl_seconds"], 120);

    // 2. P0-2 Enforcement on client_credentials: disallowed audience -> 400 invalid_target
    let (st_denied_aud, _, denied_aud) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "wally-west-api"
        })),
    )
    .await;
    assert_eq!(st_denied_aud, StatusCode::BAD_REQUEST);
    assert_eq!(denied_aud["error"], "invalid_target");

    // Allowed audience -> 200 OK with configured TTL (120s)
    let (st_ok_aud, _, ok_aud) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer"
        })),
    )
    .await;
    assert_eq!(st_ok_aud, StatusCode::OK, "token issue failed: {ok_aud}");
    assert_eq!(ok_aud["expires_in"], 120);

    // 3. Backward compatibility: client with empty allowed_audiences still accepts arbitrary audience
    let (st_legacy, _, legacy_app) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_tid}/apps"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "name": "Legacy S2S App",
            "app_kind": "s2s_pqc_service",
            "allowed_grant_types": ["client_credentials"],
            "allowed_scopes": ["orders:read"]
        })),
    )
    .await;
    assert_eq!(st_legacy, StatusCode::CREATED);
    assert_eq!(legacy_app["allowed_audiences"], json!([]));
    assert_eq!(legacy_app["access_token_ttl_seconds"], 300);

    let (st_legacy_tok, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": legacy_app["client_id"],
            "client_secret": legacy_app["client_secret_once"],
            "scope": "orders:read",
            "audience": "any-legacy-api"
        })),
    )
    .await;
    assert_eq!(st_legacy_tok, StatusCode::OK);

    // 4. Rotate secret: previous secret immediately invalidated, new secret works
    let (st_rot, _, rot_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}:rotate-secret"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK, "rotate failed: {rot_body}");
    let secret_v2 = rot_body["client_secret_once"].as_str().unwrap().to_owned();
    assert!(secret_v2.starts_with("siam_sec_"));
    assert_ne!(secret_v2, secret_v1);

    // Old secret rejected immediately (401)
    let (st_old_sec, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer"
        })),
    )
    .await;
    assert_eq!(st_old_sec, StatusCode::UNAUTHORIZED);

    // New secret succeeds (200)
    let (st_new_sec, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v2,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer"
        })),
    )
    .await;
    assert_eq!(st_new_sec, StatusCode::OK);

    // 5. PATCH status=disabled -> client immediately refused at /oauth2/token (403)
    let (st_patch_dis, _, patched_dis) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "status": "disabled",
            "allowed_audiences": ["plugin:cost-explorer-v2"],
            "allowed_scopes": ["cost:read", "cost:export"],
            "access_token_ttl_seconds": 90
        })),
    )
    .await;
    assert_eq!(st_patch_dis, StatusCode::OK);
    assert_eq!(patched_dis["status"], "disabled");
    assert_eq!(
        patched_dis["allowed_audiences"],
        json!(["plugin:cost-explorer-v2"])
    );
    assert_eq!(patched_dis["access_token_ttl_seconds"], 90);

    let (st_disabled_tok, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v2,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer-v2"
        })),
    )
    .await;
    assert_eq!(st_disabled_tok, StatusCode::FORBIDDEN);

    // Re-enable and verify updated audience + TTL take effect
    let (st_patch_act, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        Some(json!({ "status": "active" })),
    )
    .await;
    assert_eq!(st_patch_act, StatusCode::OK);

    let (st_old_aud, _, old_aud_err) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v2,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer"
        })),
    )
    .await;
    assert_eq!(st_old_aud, StatusCode::BAD_REQUEST);
    assert_eq!(old_aud_err["error"], "invalid_target");

    let (st_v2_aud, _, v2_tok) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v2,
            "scope": "cost:export",
            "audience": "plugin:cost-explorer-v2"
        })),
    )
    .await;
    assert_eq!(st_v2_aud, StatusCode::OK);
    assert_eq!(v2_tok["expires_in"], 90);

    // 6. Cross-tenant IDOR protection: tenant B admin cannot PATCH/rotate/DELETE tenant A's app
    let (st_tb, _, tb_created) = send_json(
        &app,
        Method::POST,
        "/api/v1/tenants",
        &[("cookie", &root_cookie)],
        Some(json!({
            "slug": "tenant-b",
            "display_name": "Tenant B",
            "allow_self_registration": false,
            "bot_defense_mode": "sovereign_lan_offline"
        })),
    )
    .await;
    assert_eq!(st_tb, StatusCode::CREATED);
    let tb_id = tb_created["id"].as_str().unwrap().to_owned();

    // Create a tenant-b admin user and log in
    let (st_tb_u, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tb_id}/users"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "email": "admin@tenant-b.local",
            "display_name": "Tenant B Admin",
            "password": "TenantB-Admin-Password-2026!",
            "role": "admin"
        })),
    )
    .await;
    assert_eq!(st_tb_u, StatusCode::CREATED);

    let (st_tb_login, tb_hdrs, _) = send_json(
        &app,
        Method::POST,
        "/t/tenant-b/authn/login",
        &[],
        Some(json!({
            "email": "admin@tenant-b.local",
            "password": "TenantB-Admin-Password-2026!"
        })),
    )
    .await;
    assert_eq!(st_tb_login, StatusCode::OK);
    let tb_cookie = tb_hdrs
        .get(http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    for (method, path, body) in [
        (
            Method::PATCH,
            format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
            Some(json!({ "status": "disabled" })),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{root_tid}/apps/{client_id}:rotate-secret"),
            None,
        ),
        (
            Method::DELETE,
            format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
            None,
        ),
    ] {
        let (st_idor, _, _) = send_json(&app, method, &path, &[("cookie", &tb_cookie)], body).await;
        assert_eq!(
            st_idor,
            StatusCode::FORBIDDEN,
            "IDOR must be blocked on {path}"
        );
    }

    // 7. DELETE removes the app; subsequent token request returns 401 and second DELETE returns 404
    let (st_del, _, del_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    assert_eq!(del_body["deleted"], true);
    assert_eq!(del_body["client_id"], client_id);

    let (st_after_del, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v2,
            "scope": "cost:export",
            "audience": "plugin:cost-explorer-v2"
        })),
    )
    .await;
    assert_eq!(st_after_del, StatusCode::UNAUTHORIZED);

    let (st_del2, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_del2, StatusCode::NOT_FOUND);
}
