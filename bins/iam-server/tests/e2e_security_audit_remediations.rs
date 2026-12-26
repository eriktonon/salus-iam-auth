#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{Method, StatusCode, header};
use iam_server::{IamAppState, IamServerConfig, build_rest_router};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::common::{bootstrap_and_login, make_test_state, send_json};

#[tokio::test]
async fn f01_bootstrap_setup_token_and_single_root_tenant_enforced() {
    let mut cfg = IamServerConfig::for_test(
        "https://iam.salus.internal:8460",
        "iam.salus.internal",
        "https://iam.salus.internal:8460",
    );
    cfg.bootstrap_setup_token = Some("sovereign-setup-secret-2026".to_owned());
    let state = IamAppState::new_in_memory_with_config(cfg).unwrap();
    let app = build_rest_router(state);

    let payload = json!({
        "org_name": "Root Org",
        "tenant_slug": "root",
        "admin_email": "root@corp.local",
        "admin_password": "Sovereign-PQC-Password-2026!",
        "admin_display_name": "Root Admin"
    });
    let (st_missing, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        &[],
        Some(payload.clone()),
    )
    .await;
    assert_eq!(st_missing, StatusCode::UNAUTHORIZED);

    let (st_wrong, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        &[("x-bootstrap-token", "wrong-secret")],
        Some(payload.clone()),
    )
    .await;
    assert_eq!(st_wrong, StatusCode::FORBIDDEN);

    let (st_ok, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        &[("x-bootstrap-token", "sovereign-setup-secret-2026")],
        Some(payload),
    )
    .await;
    assert_eq!(st_ok, StatusCode::CREATED);

    let (st_second_root, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        &[("x-bootstrap-token", "sovereign-setup-secret-2026")],
        Some(json!({
            "org_name": "Evil Root 2",
            "tenant_slug": "root2",
            "admin_email": "evil@corp.local",
            "admin_password": "Sovereign-PQC-Password-2026!",
            "admin_display_name": "Evil Root"
        })),
    )
    .await;
    assert_eq!(st_second_root, StatusCode::CONFLICT);
}

#[tokio::test]
async fn f01_vertical_escalation_and_f02_unregistered_redirect_uri_blocked() {
    let (_state, app) = make_test_state();
    let (root_id, root_cookie) = bootstrap_and_login(&app, "root", "admin@root.local").await;

    let (st_self_reg_blocked, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/authn/register",
        &[],
        Some(json!({
            "email": "mallory@root.local",
            "password": "Mallory-Password-2026!",
            "display_name": "Mallory Regular"
        })),
    )
    .await;
    assert_eq!(st_self_reg_blocked, StatusCode::FORBIDDEN);

    let (st_reg, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_id}/users"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "email": "mallory@root.local",
            "password": "Mallory-Password-2026!",
            "display_name": "Mallory Regular",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED);
    let (_, login_hdrs, _) = send_json(
        &app,
        Method::POST,
        "/t/root/authn/login",
        &[],
        Some(json!({"email": "mallory@root.local", "password": "Mallory-Password-2026!"})),
    )
    .await;
    let mallory_cookie = login_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    for (method, path, body) in [
        (
            Method::POST,
            "/api/v1/tenants".to_owned(),
            Some(
                json!({"slug":"rogue","display_name":"R","bot_defense_mode":"sovereign_lan_offline"}),
            ),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{root_id}/scim/tokens"),
            Some(json!({"name":"rogue-scim"})),
        ),
        (
            Method::PUT,
            format!("/api/v1/tenants/{root_id}/authz/schema"),
            Some(json!({"schema_dsl":"definition user {}"})),
        ),
        (
            Method::GET,
            format!("/api/v1/tenants/{root_id}/audit/anchors"),
            None,
        ),
        (Method::GET, "/api/v1/pqc/cbom".to_owned(), None),
    ] {
        let (st, _, _) = send_json(&app, method, &path, &[("cookie", &mallory_cookie)], body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 on {path}");
    }

    let (st_empty_redir, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_id}/apps"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "name": "Bad App",
            "app_kind": "public_spa_mobile",
            "redirect_uris": [],
            "allowed_grant_types": ["authorization_code"],
            "allowed_scopes": ["openid"]
        })),
    )
    .await;
    assert_eq!(st_empty_redir, StatusCode::BAD_REQUEST);

    let (st_app, _, app_json) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_id}/apps"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "name": "Good App",
            "app_kind": "public_spa_mobile",
            "redirect_uris": ["https://app.salus.internal/cb"],
            "allowed_grant_types": ["authorization_code"],
            "allowed_scopes": ["openid", "iam:admin"]
        })),
    )
    .await;
    assert_eq!(st_app, StatusCode::CREATED);
    let cid = app_json["client_id"].as_str().unwrap();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(
        b"pkce_s256_verifier_mallory_test_12345678901234",
    ));

    let (st_evil_redir, _, _) = send_json(
        &app,
        Method::GET,
        &format!(
            "/t/root/oauth2/authorize?client_id={cid}&response_type=code&redirect_uri=https://evil.attacker.tld/cb&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
        ),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_evil_redir, StatusCode::BAD_REQUEST);

    let (st_priv_scope, _, _) = send_json(
        &app,
        Method::GET,
        &format!(
            "/t/root/oauth2/authorize?client_id={cid}&response_type=code&redirect_uri=https://app.salus.internal/cb&scope=openid%20iam:admin&code_challenge={challenge}&code_challenge_method=S256"
        ),
        &[("cookie", &mallory_cookie)],
        None,
    )
    .await;
    assert_eq!(st_priv_scope, StatusCode::FORBIDDEN);
}
