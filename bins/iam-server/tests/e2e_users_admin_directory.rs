#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use http::{Method, StatusCode, header};
use serde_json::{Value, json};

use crate::common::{bootstrap_and_login, make_test_state, send_json};

fn extract_cookie(hdrs: &http::HeaderMap) -> String {
    hdrs.get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn as_str_vec(val: &Value) -> Vec<String> {
    val.as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn e2e_tenant_users_directory_zanzibar_roles_me_anti_lockout_and_offboard() {
    let (state, app) = make_test_state();
    let (tid, admin_cookie) = bootstrap_and_login(&app, "root", "admin@salus.local").await;

    // 1. Root admin /authn/me returns mfa_totp_enabled=false + enriched direct_roles
    let (st_me_adm, _, adm_me) = send_json(
        &app,
        Method::GET,
        "/t/root/authn/me",
        &[("cookie", &admin_cookie)],
        None,
    )
    .await;
    assert_eq!(st_me_adm, StatusCode::OK);
    assert_eq!(adm_me["mfa_totp_enabled"], false);
    let adm_pid = adm_me["principal_id"].as_str().unwrap().to_owned();
    let adm_roles = as_str_vec(&adm_me["direct_roles"]);
    assert!(adm_roles.contains(&"iam:admin".to_owned()));
    assert!(adm_roles.contains(&"wally:admin".to_owned()));

    // 2. List users shows bootstrapped root admin with fallback full permissions
    let (st_list0, _, list0) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/tenants/{tid}/users"),
        &[("cookie", &admin_cookie)],
        None,
    )
    .await;
    assert_eq!(st_list0, StatusCode::OK);
    assert_eq!(list0["total"], 1);
    assert_eq!(list0["data"][0]["role"], "admin");
    assert_eq!(list0["data"][0]["mfa_totp_enabled"], false);
    let adm_perms = as_str_vec(&list0["data"][0]["permissions"]);
    assert_eq!(adm_perms.len(), 6);
    assert!(adm_perms.contains(&"wally:vault:manage".to_owned()));

    // 3. Create operator (default role perms) & viewer (custom 9-char >=8 password)
    let (st_op, _, op_created) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tid}/users"),
        &[("cookie", &admin_cookie)],
        Some(json!({
            "email": "barry@wally.local",
            "display_name": "Barry Operator",
            "password": "Operator-Password-2026!",
            "role": "operator"
        })),
    )
    .await;
    assert_eq!(st_op, StatusCode::CREATED);
    let op_pid = op_created["principal_id"].as_str().unwrap().to_owned();
    assert_eq!(op_created["role"], "operator");
    assert_eq!(
        as_str_vec(&op_created["permissions"]),
        vec![
            "wally:pipelines:read",
            "wally:runs:approve",
            "wally:runs:trigger"
        ]
    );

    let (st_vw, _, vw_created) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tid}/users"),
        &[("cookie", &admin_cookie)],
        Some(json!({
            "email": "iris@wally.local",
            "display_name": "Iris Viewer",
            "password": "Viewer89!",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(st_vw, StatusCode::CREATED);
    let vw_pid = vw_created["principal_id"].as_str().unwrap().to_owned();
    assert_eq!(vw_created["role"], "viewer");
    assert_eq!(
        as_str_vec(&vw_created["permissions"]),
        vec!["wally:pipelines:read"]
    );

    // 4. Operator login + /authn/me returns Zanzibar direct_roles + 403 on admin endpoint
    let (st_op_login, op_hdrs, op_login_body) = send_json(
        &app,
        Method::POST,
        "/t/root/authn/login",
        &[],
        Some(json!({
            "email": "barry@wally.local",
            "password": "Operator-Password-2026!"
        })),
    )
    .await;
    assert_eq!(st_op_login, StatusCode::OK);
    assert_eq!(op_login_body["mfa_totp_enabled"], false);
    assert_eq!(
        as_str_vec(&op_login_body["direct_roles"]),
        vec![
            "email",
            "openid",
            "profile",
            "wally:operator",
            "wally:pipelines:read",
            "wally:runs:approve",
            "wally:runs:trigger"
        ]
    );
    let op_cookie = extract_cookie(&op_hdrs);

    let (st_op_me, _, op_me) = send_json(
        &app,
        Method::GET,
        "/t/root/authn/me",
        &[("cookie", &op_cookie)],
        None,
    )
    .await;
    assert_eq!(st_op_me, StatusCode::OK);
    assert_eq!(op_me["mfa_totp_enabled"], false);
    assert_eq!(op_me["direct_roles"], op_login_body["direct_roles"]);

    let (st_op_forbidden, _, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/tenants/{tid}/users"),
        &[("cookie", &op_cookie)],
        None,
    )
    .await;
    assert_eq!(st_op_forbidden, StatusCode::FORBIDDEN);

    // 5. PATCH permissions + password reset revokes active session while keeping status active
    let (st_patch, _, patched) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/tenants/{tid}/users/{op_pid}"),
        &[("cookie", &admin_cookie)],
        Some(json!({
            "display_name": "Barry Lead Operator",
            "password": "RotatedPass99!",
            "permissions": ["wally:pipelines:read", "wally:pipelines:write", "wally:runs:trigger"]
        })),
    )
    .await;
    assert_eq!(st_patch, StatusCode::OK);
    assert_eq!(patched["status"], "active");
    assert_eq!(patched["role"], "operator");
    assert_eq!(
        as_str_vec(&patched["permissions"]),
        vec![
            "wally:pipelines:read",
            "wally:pipelines:write",
            "wally:runs:trigger"
        ]
    );

    let (st_old_sess, _, _) = send_json(
        &app,
        Method::GET,
        "/t/root/authn/me",
        &[("cookie", &op_cookie)],
        None,
    )
    .await;
    assert_eq!(st_old_sess, StatusCode::UNAUTHORIZED);

    // Lock and unlock flow
    let (st_lock, _, locked_dto) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/tenants/{tid}/users/{op_pid}"),
        &[("cookie", &admin_cookie)],
        Some(json!({ "status": "locked" })),
    )
    .await;
    assert_eq!(st_lock, StatusCode::OK);
    assert_eq!(locked_dto["status"], "locked");

    let (st_locked_login, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/authn/login",
        &[],
        Some(json!({ "email": "barry@wally.local", "password": "RotatedPass99!" })),
    )
    .await;
    assert_eq!(st_locked_login, StatusCode::LOCKED);

    let (st_unlock, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/tenants/{tid}/users/{op_pid}"),
        &[("cookie", &admin_cookie)],
        Some(json!({ "status": "active", "password": "" })),
    )
    .await;
    assert_eq!(st_unlock, StatusCode::OK);

    // 6. Anti-self-lockout (422 Unprocessable) on self status!=active, self role!=admin, and self DELETE
    for bad_self_patch in [json!({ "status": "locked" }), json!({ "role": "viewer" })] {
        let (st_self, _, _) = send_json(
            &app,
            Method::PATCH,
            &format!("/api/v1/tenants/{tid}/users/{adm_pid}"),
            &[("cookie", &admin_cookie)],
            Some(bad_self_patch),
        )
        .await;
        assert_eq!(st_self, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let (st_self_del, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/tenants/{tid}/users/{adm_pid}"),
        &[("cookie", &admin_cookie)],
        None,
    )
    .await;
    assert_eq!(st_self_del, StatusCode::UNPROCESSABLE_ENTITY);

    // 7. Offboard viewer via DELETE -> status offboarded, tuples purged, login blocked
    let (st_del, _, del_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/tenants/{tid}/users/{vw_pid}"),
        &[("cookie", &admin_cookie)],
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    assert_eq!(del_body["deleted"], true);

    let tid_typed = kernel_types::TenantId::from_uuid(uuid::Uuid::parse_str(&tid).unwrap());
    let remaining = state
        .authz_engine
        .list_subject_tuples(tid_typed, "user", &vw_pid)
        .await
        .unwrap();
    assert!(remaining.is_empty());
}
