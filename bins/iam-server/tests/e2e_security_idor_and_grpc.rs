#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use bc_authz_zanzibar::{TupleMutation, WriteTuplesInput};
use http::{Method, StatusCode, header};
use iam_server::grpc::proto;
use iam_server::server_runtime::serve_router_auto;
use iam_server::{AuthzGrpcClient, build_grpc_router};
use kernel_types::{CorrelationId, TenantId};
use serde_json::json;
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::common::{bootstrap_and_login, make_test_state, mint_control_plane_token, send_json};

#[tokio::test]
async fn f01_cross_tenant_idor_and_grpc_scope_and_tenant_isolation_enforced() {
    let (state, app) = make_test_state();
    let (root_id, root_cookie) = bootstrap_and_login(&app, "root", "admin@root.local").await;

    let (st_beta, _, beta) = send_json(
        &app,
        Method::POST,
        "/api/v1/tenants",
        &[("cookie", &root_cookie)],
        Some(json!({
            "slug": "beta",
            "display_name": "Beta Corp",
            "allow_self_registration": true,
            "bot_defense_mode": "sovereign_lan_offline"
        })),
    )
    .await;
    assert_eq!(st_beta, StatusCode::CREATED);
    let beta_id = beta["id"].as_str().unwrap().to_owned();
    let beta_tid = TenantId::from_uuid(Uuid::parse_str(&beta_id).unwrap());

    let (_, _, beta_reg) = send_json(
        &app,
        Method::POST,
        "/t/beta/authn/register",
        &[],
        Some(json!({
            "email": "badmin@beta.local",
            "password": "Beta-Admin-Password-2026!",
            "display_name": "Beta Admin"
        })),
    )
    .await;
    let beta_pid = beta_reg["principal_id"].as_str().unwrap();
    state
        .authz_engine
        .write_tuples(WriteTuplesInput {
            tenant_id: beta_tid,
            writes: vec![
                TupleMutation::parse_raw("tenant:beta", "admin", &format!("user:{beta_pid}"), None)
                    .unwrap(),
            ],
            deletes: vec![],
            actor_principal_id: None,
            idempotency_key: None,
            correlation_id: CorrelationId::new(),
        })
        .await
        .unwrap();

    let (_, bhdrs, _) = send_json(
        &app,
        Method::POST,
        "/t/beta/authn/login",
        &[],
        Some(json!({"email": "badmin@beta.local", "password": "Beta-Admin-Password-2026!"})),
    )
    .await;
    let beta_cookie = bhdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Beta admin attempting cross-tenant IDOR on root_id or provisioning global tenants -> 403 FORBIDDEN
    let (st_idor_scim, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_id}/scim/tokens"),
        &[("cookie", &beta_cookie)],
        Some(json!({"name": "idor-attempt"})),
    )
    .await;
    assert_eq!(st_idor_scim, StatusCode::FORBIDDEN);

    let (st_idor_introspect, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/introspect",
        &[("cookie", &beta_cookie)],
        Some(json!({"token": "dummy"})),
    )
    .await;
    assert_eq!(st_idor_introspect, StatusCode::FORBIDDEN);

    let (st_non_root_create_tenant, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/tenants",
        &[("cookie", &beta_cookie)],
        Some(json!({"slug":"gamma","display_name":"G","bot_defense_mode":"sovereign_lan_offline"})),
    )
    .await;
    assert_eq!(st_non_root_create_tenant, StatusCode::FORBIDDEN);

    // gRPC :8461 read-only check scope vs write scope + cross-tenant isolation
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let grpc_router = build_grpc_router(state);
    let grpc_task = tokio::spawn(async move {
        let _ = serve_router_auto(grpc_listener, grpc_router, None).await;
    });

    let read_only_jwt = mint_control_plane_token(
        &app,
        &root_id,
        "root",
        &root_cookie,
        "openid iam:authz:check",
        false,
    )
    .await;
    let mut ro_grpc = AuthzGrpcClient::connect(format!("http://{grpc_addr}"))
        .await
        .unwrap()
        .with_bearer_token(read_only_jwt);

    let wr_denied = ro_grpc
        .write_tuples(proto::WriteTuplesRequest {
            tenant_id: root_id,
            writes: vec![],
            deletes: vec![],
            idempotency_key: "ro1".to_owned(),
            correlation_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(wr_denied.code(), tonic::Code::PermissionDenied);

    let xtenant_denied = ro_grpc
        .check(proto::CheckRequest {
            tenant_id: beta_id,
            subject: "user:bob".to_owned(),
            relation: "admin".to_owned(),
            object: "tenant:beta".to_owned(),
            consistency: None,
            context: None,
            correlation_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(xtenant_denied.code(), tonic::Code::PermissionDenied);
    grpc_task.abort();
}
