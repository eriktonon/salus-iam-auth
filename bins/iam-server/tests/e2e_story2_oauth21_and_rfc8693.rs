#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use http::{Method, StatusCode, header};
use iam_pqc_sdk::{TokenVerificationOptions, verify_eddsa_oidc_jwt, verify_hybrid_pqc_token};
use kernel_pqc::{PqcJwksDocument, StandardJwksDocument};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::common::{bootstrap_and_login, make_test_state, send_json};

#[tokio::test]
async fn e2e_story2_oauth21_par_pkce_refresh_family_kill_and_rfc8693_hybrid_pqc() {
    let (_state, app) = make_test_state();
    let (tenant_id, cookie_pair) = bootstrap_and_login(&app, "root", "admin@sovereign.local").await;

    let (st, _, client) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/apps"),
        &[("cookie", &cookie_pair)],
        Some(json!({
            "name": "Sovereign Portal BFF",
            "app_kind": "confidential_web",
            "redirect_uris": ["https://portal.salus.internal/cb"],
            "allowed_grant_types": [
                "authorization_code",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:token-exchange"
            ],
            "allowed_scopes": ["openid", "profile", "email", "iam:admin"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let client_id = client["client_id"].as_str().unwrap().to_owned();
    let client_secret = client["client_secret_once"].as_str().unwrap().to_owned();

    let verifier = "pkce_s256_verifier_sovereign_iam_2026_quantum_safe_token";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let (st, _, par) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/par",
        &[],
        Some(json!({
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": "https://portal.salus.internal/cb",
            "response_type": "code",
            "scope": "openid profile iam:admin",
            "state": "xyz123",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let req_uri = par["request_uri"].as_str().unwrap();

    let (st, auth_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/t/root/oauth2/authorize?client_id={client_id}&request_uri={req_uri}"),
        &[("cookie", &cookie_pair)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    let loc = auth_hdrs.get(header::LOCATION).unwrap().to_str().unwrap();
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_owned();

    let (st, _, tok1) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "authorization_code",
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "redirect_uri": "https://portal.salus.internal/cb",
            "code_verifier": verifier
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let eddsa_jwt = tok1["access_token"].as_str().unwrap().to_owned();
    let rt1 = tok1["refresh_token"].as_str().unwrap().to_owned();

    let (_, _, std_jwks_json) = send_json(
        &app,
        Method::GET,
        "/t/root/.well-known/jwks.json",
        &[],
        None,
    )
    .await;
    let std_jwks: StandardJwksDocument = serde_json::from_value(std_jwks_json).unwrap();
    let opts = TokenVerificationOptions::new(
        "https://iam.salus.internal:8460/t/root",
        &client_id,
        Utc::now(),
    );
    verify_eddsa_oidc_jwt(&eddsa_jwt, &std_jwks, &opts).unwrap();

    // RFC 8693 Token Exchange -> 4-part Hybrid Ed25519 + ML-DSA-65 Token + Offline SDK Verify + Key Rotation
    let (st, _, pqc_tok) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": client_id,
            "client_secret": client_secret,
            "subject_token": eddsa_jwt,
            "requested_token_type": "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt",
            "audience": "urn:sovereign:service:vault",
            "scope": "openid iam:admin"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hybrid_jwt = pqc_tok["access_token"].as_str().unwrap().to_owned();
    assert_eq!(hybrid_jwt.split('.').count(), 4);

    let (_, _, pqc_jwks_json) = send_json(
        &app,
        Method::GET,
        "/t/root/.well-known/pqc-jwks.json",
        &[],
        None,
    )
    .await;
    let pqc_jwks: PqcJwksDocument = serde_json::from_value(pqc_jwks_json).unwrap();
    let pqc_opts = TokenVerificationOptions::new(
        "https://iam.salus.internal:8460/t/root",
        "urn:sovereign:service:vault",
        Utc::now(),
    );
    verify_hybrid_pqc_token(&hybrid_jwt, &pqc_jwks, &pqc_opts).unwrap();

    // External S2S token ("urn:sovereign:service:vault") MUST be rejected by Control Plane ([F-02] anti-Confused Deputy)
    let external_bearer_hdr = format!("Bearer {hybrid_jwt}");
    let (st_confused, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/keys:rotate"),
        &[("authorization", &external_bearer_hdr)],
        None,
    )
    .await;
    assert_eq!(st_confused, StatusCode::UNAUTHORIZED);

    // Mint Control Plane-scoped 4-part Hybrid PQC token ("sovereign-iam-api") -> Key Rotation succeeds
    let (st_cp, cp_hdrs, cp_tok) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": client_id,
            "client_secret": client_secret,
            "subject_token": eddsa_jwt,
            "requested_token_type": "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt",
            "audience": "sovereign-iam-api",
            "scope": "openid iam:admin"
        })),
    )
    .await;
    assert_eq!(st_cp, StatusCode::OK);
    assert_eq!(
        cp_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let cp_hybrid_jwt = cp_tok["access_token"].as_str().unwrap();
    let bearer_hdr = format!("Bearer {cp_hybrid_jwt}");
    let (st, _, rot) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/keys:rotate"),
        &[("authorization", &bearer_hdr)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rot["new_active_key_id"].as_str().is_some());

    // Refresh rotation + instant family kill on reuse
    let (st, _, tok2) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": rt1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rt2 = tok2["refresh_token"].as_str().unwrap().to_owned();

    let (st_replay, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": rt1
        })),
    )
    .await;
    assert_eq!(st_replay, StatusCode::UNAUTHORIZED);

    let (st_rt2, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": rt2
        })),
    )
    .await;
    assert_eq!(st_rt2, StatusCode::UNAUTHORIZED);
}
