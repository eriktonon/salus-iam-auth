#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;

use http::{Method, StatusCode};
use iam_server::grpc::proto;
use iam_server::server_runtime::serve_router_auto;
use iam_server::{AuthzGrpcClient, build_grpc_router};
use serde_json::json;
use tokio::net::TcpListener;

use crate::common::{bootstrap_and_login, make_test_state, mint_control_plane_token, send_json};

#[tokio::test]
async fn e2e_story3_rest_and_grpc_zanzibar_dag_caveats_and_zookie_consistency() {
    let (state, app) = make_test_state();
    let (tenant_id, cookie) = bootstrap_and_login(&app, "corp", "alice@corp.com").await;

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let grpc_router = build_grpc_router(state);
    let grpc_task = tokio::spawn(async move {
        let _ = serve_router_auto(grpc_listener, grpc_router, None).await;
    });

    // STORY-3 AC-3(a): DAG cycle rejection (422 AUTHZ_SCHEMA_CYCLE)
    let (st_cycle, _, cycle_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/v1/tenants/{tenant_id}/authz/schema"),
        &[("cookie", &cookie)],
        Some(json!({
            "schema_dsl": "definition a { relation b: b; permission v = b->v }\ndefinition b { relation a: a; permission v = a->v }"
        })),
    )
    .await;
    assert_eq!(st_cycle, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(cycle_body["error"], "AUTHZ_SCHEMA_CYCLE");

    let valid_dsl = r#"
    definition user {}
    definition group { relation member: user | group#member }
    definition folder {
        relation parent: folder
        relation direct_viewer: user | group#member
        permission viewer = direct_viewer + parent->viewer
    }
    "#;
    let (st_schema, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/v1/tenants/{tenant_id}/authz/schema"),
        &[("cookie", &cookie)],
        Some(json!({ "schema_dsl": valid_dsl })),
    )
    .await;
    assert_eq!(st_schema, StatusCode::OK);

    // Real HTTP/2 gRPC AuthzService client (:8461) — unauthenticated call MUST fail ([F-01])
    let mut unauth_grpc = AuthzGrpcClient::connect(format!("http://{grpc_addr}"))
        .await
        .unwrap();
    let unauth_err = unauth_grpc
        .check(proto::CheckRequest {
            tenant_id: tenant_id.clone(),
            subject: "user:bob".to_owned(),
            relation: "viewer".to_owned(),
            object: "folder:secret".to_owned(),
            consistency: None,
            context: None,
            correlation_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(unauth_err.code(), tonic::Code::Unauthenticated);

    let admin_jwt =
        mint_control_plane_token(&app, &tenant_id, "corp", &cookie, "openid iam:admin", true).await;
    let mut grpc = unauth_grpc.with_bearer_token(admin_jwt);

    let wr1 = grpc
        .write_tuples(proto::WriteTuplesRequest {
            tenant_id: tenant_id.clone(),
            writes: vec![
                proto::RelationshipTuple {
                    object: "group:eng".to_owned(),
                    relation: "member".to_owned(),
                    subject: "user:bob".to_owned(),
                    caveat: None,
                },
                proto::RelationshipTuple {
                    object: "folder:secret".to_owned(),
                    relation: "direct_viewer".to_owned(),
                    subject: "group:eng#member".to_owned(),
                    caveat: Some(proto::CaveatBinding {
                        caveat_name: "lan_or_passkey".to_owned(),
                        params_json: r#"{"cidrs":["10.20.30.0/24"]}"#.to_owned(),
                    }),
                },
            ],
            deletes: vec![],
            idempotency_key: "w1".to_owned(),
            correlation_id: String::new(),
        })
        .await
        .unwrap();
    let z_before = wr1.zookie;

    let chk_allow = grpc
        .check(proto::CheckRequest {
            tenant_id: tenant_id.clone(),
            subject: "user:bob".to_owned(),
            relation: "viewer".to_owned(),
            object: "folder:secret".to_owned(),
            consistency: None,
            context: Some(proto::CaveatContext {
                client_ip: "10.20.30.94".to_owned(),
                amr: vec![],
                request_time_rfc3339: String::new(),
                attributes: HashMap::new(),
                numeric_attributes: HashMap::new(),
            }),
            correlation_id: String::new(),
        })
        .await
        .unwrap();
    assert!(chk_allow.allowed);

    // Remove user:bob from group:eng -> advances Zookie; AtLeastAsFresh eliminates New Enemy Problem!
    let wr2 = grpc
        .write_tuples(proto::WriteTuplesRequest {
            tenant_id: tenant_id.clone(),
            writes: vec![],
            deletes: vec![proto::RelationshipTuple {
                object: "group:eng".to_owned(),
                relation: "member".to_owned(),
                subject: "user:bob".to_owned(),
                caveat: None,
            }],
            idempotency_key: "w2".to_owned(),
            correlation_id: String::new(),
        })
        .await
        .unwrap();
    assert!(wr2.zookie > z_before);

    let chk_fresh = grpc
        .check(proto::CheckRequest {
            tenant_id: tenant_id.clone(),
            subject: "user:bob".to_owned(),
            relation: "viewer".to_owned(),
            object: "folder:secret".to_owned(),
            consistency: Some(proto::Consistency {
                mode: 2,
                at_least_as_fresh_zookie: wr2.zookie,
            }),
            context: Some(proto::CaveatContext {
                client_ip: "10.20.30.94".to_owned(),
                amr: vec![],
                request_time_rfc3339: String::new(),
                attributes: HashMap::new(),
                numeric_attributes: HashMap::new(),
            }),
            correlation_id: String::new(),
        })
        .await
        .unwrap();
    assert!(!chk_fresh.allowed);

    let phantom_raw = cookie
        .strip_prefix("sovereign_iam_sid=")
        .unwrap()
        .to_owned();
    let intro = grpc
        .introspect_token(proto::IntrospectTokenRequest {
            tenant_id,
            raw_token: phantom_raw,
            correlation_id: String::new(),
        })
        .await
        .unwrap();
    assert!(intro.active);
    assert_eq!(intro.token_format, "phantom_opaque");

    grpc_task.abort();
}
