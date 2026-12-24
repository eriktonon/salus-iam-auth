#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use iam_server::build_metrics_router;
use serde_json::json;
use tower::ServiceExt;

use crate::common::{make_test_state, send_json};

#[tokio::test]
async fn e2e_story1_health_metrics_pqc_cbom_and_bot_defense_nonce_replay() {
    let (state, app) = make_test_state();
    let metrics_app = build_metrics_router(state);

    let (st, _, health) = send_json(&app, Method::GET, "/health", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["pqc_kat_verified"], true);

    let (st_ready, _, ready) = send_json(&app, Method::GET, "/ready", &[], None).await;
    assert_eq!(st_ready, StatusCode::OK);
    assert_eq!(ready["ready"], true);

    let m_resp = metrics_app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let m_text = String::from_utf8(
        m_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(m_text.contains("iam_pqc_kat_verified 1"));

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        &[],
        Some(json!({
            "org_name": "Sovereign Corp",
            "tenant_slug": "root",
            "admin_email": "admin@sovereign.local",
            "admin_password": "Sovereign-PQC-Password-2026!",
            "admin_display_name": "Root PQC Admin"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, chal) = send_json(
        &app,
        Method::POST,
        "/api/v1/defense/challenge",
        &[],
        Some(json!({
            "tenant_slug": "root",
            "action": "authn_login",
            "client_capabilities": ["hmac_nonce_v1"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let verify_payload = json!({
        "challenge_id": chal["challenge_id"],
        "tenant_slug": "root",
        "action": "authn_login",
        "proof": {
            "kind": "hmac_nonce_v1",
            "nonce_b64u": chal["nonce_b64u"],
            "hmac_tag_b64u": chal["hmac_tag_b64u"]
        }
    });
    let (st, _, att) = send_json(
        &app,
        Method::POST,
        "/api/v1/defense/verify",
        &[],
        Some(verify_payload.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let att_token = att["attestation_token"].as_str().unwrap().to_owned();

    // Replay of single-use nonce MUST fail with 409 CONFLICT
    let (replay_st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/defense/verify",
        &[],
        Some(verify_payload),
    )
    .await;
    assert_eq!(replay_st, StatusCode::CONFLICT);

    let (st, login_hdrs, _) = send_json(
        &app,
        Method::POST,
        "/t/root/authn/login",
        &[("x-bot-attestation", &att_token)],
        Some(json!({
            "email": "admin@sovereign.local",
            "password": "Sovereign-PQC-Password-2026!"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let set_cookie = login_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.len() <= 180);
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    let (st, _, posture) = send_json(
        &app,
        Method::GET,
        "/api/v1/pqc/posture",
        &[("cookie", &cookie_pair)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(posture["dalek_version"], "3.0.0");

    let (st, _, cbom) = send_json(
        &app,
        Method::GET,
        "/api/v1/pqc/cbom",
        &[("cookie", &cookie_pair)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
}
