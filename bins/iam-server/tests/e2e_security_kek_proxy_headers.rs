#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use bc_tenants::unseal_tenant_hybrid_signer;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use iam_server::auth_extract::extract_client_ip;
use iam_server::server_runtime::load_optional_pqc_tls_acceptor;
use iam_server::{IamAppState, IamServerConfig, PeerClientIp, build_rest_router};
use kernel_pqc::{MlKemVariant, parse_pqc_master_seed_hex};
use kernel_types::TenantId;
use kernel_vault::PqcEnvelopeVault;
use serde_json::json;
use uuid::Uuid;

use crate::common::{
    bootstrap_and_login, mint_control_plane_token, send_json, send_json_with_peer,
};

const TEST_MASTER_SEED_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\
     2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";

#[tokio::test]
async fn f03_deterministic_kek_restart_and_prod_fail_closed_and_tls_disabled_flag() {
    // 1. IAM_TLS_ENABLED=false MUST ignore IAM_TLS_CERT_PATH=/nonexistent/...
    let vars = HashMap::from([
        ("IAM_ENV", "production"),
        ("IAM_HTTPS_BIND_ADDR", "0.0.0.0:8460"),
        ("IAM_GRPC_BIND_ADDR", "0.0.0.0:8461"),
        ("IAM_METRICS_BIND_ADDR", "0.0.0.0:8462"),
        ("IAM_TLS_ENABLED", "false"),
        (
            "IAM_TLS_CERT_PATH",
            "/etc/sovereign-iam/certs/nonexistent.crt",
        ),
        (
            "IAM_TLS_KEY_PATH",
            "/etc/sovereign-iam/certs/nonexistent.key",
        ),
        ("IAM_PQC_MASTER_SEED_HEX", TEST_MASTER_SEED_HEX),
        (
            "IAM_BOOTSTRAP_SETUP_TOKEN",
            "prod-bootstrap-token-32-chars-minimum!",
        ),
        (
            "IAM_BOT_DEFENSE_HMAC_SECRET",
            "prod-hmac-secret-at-least-32-bytes-long-2026!",
        ),
    ]);
    let prod_cfg = IamServerConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned()));
    assert!(prod_cfg.is_production());
    assert!(!prod_cfg.tls_enabled);
    let (cp, kp) = prod_cfg.effective_tls_paths();
    assert!(cp.is_none() && kp.is_none());
    assert!(load_optional_pqc_tls_acceptor(cp, kp).unwrap().is_none());

    // Missing master seed or HMAC secret in production MUST fail closed on boot
    let mut broken_prod = prod_cfg.clone();
    broken_prod.pqc_master_seed_hex = None;
    assert!(IamAppState::new_in_memory_with_config(broken_prod).is_err());

    let mut broken_hmac = prod_cfg.clone();
    broken_hmac.bot_defense_hmac_secret = None;
    assert!(IamAppState::new_in_memory_with_config(broken_hmac).is_err());

    // 2. Deterministic KEK unseals tenant signing keys across simulated process restart!
    let mut seeded_cfg = IamServerConfig::for_test(
        "https://iam.salus.internal:8460",
        "iam.salus.internal",
        "https://iam.salus.internal:8460",
    );
    seeded_cfg.pqc_master_seed_hex = Some(zeroize::Zeroizing::new(TEST_MASTER_SEED_HEX.to_owned()));
    let state1 = IamAppState::new_in_memory_with_config(seeded_cfg).unwrap();
    let app1 = build_rest_router(state1.clone());
    let (tid_str, _cookie) = bootstrap_and_login(&app1, "persist", "admin@persist.local").await;
    let tid = TenantId::from_uuid(Uuid::parse_str(&tid_str).unwrap());

    // Simulate brand-new process boot reconstructing PqcEnvelopeVault solely from TEST_MASTER_SEED_HEX
    let seed_bytes = parse_pqc_master_seed_hex(TEST_MASTER_SEED_HEX).unwrap();
    let restarted_vault = Arc::new(
        PqcEnvelopeVault::from_master_seed(
            "kek-root-01",
            "vault://sovereign-iam/pqc-kek/kek-01",
            MlKemVariant::MlKem768,
            &seed_bytes,
        )
        .unwrap(),
    );
    let sealed = state1
        .tenant_repo
        .find_active_sealed_key(tid, "token_signing")
        .await
        .unwrap()
        .unwrap();
    let unsealed_signer = unseal_tenant_hybrid_signer(&restarted_vault, tid, &sealed).unwrap();
    assert!(!unsealed_signer.key_id().is_empty());
}

#[tokio::test]
async fn f04_audit_anchors_readonly_and_f05_proxy_ip_spoofing_and_security_headers() {
    let mut cfg = IamServerConfig::for_test(
        "https://iam.salus.internal:8460",
        "iam.salus.internal",
        "https://iam.salus.internal:8460",
    );
    cfg.trust_proxy_headers = false;
    cfg.bot_tier0_rps_limit = Some(5);
    let state = IamAppState::new_in_memory_with_config(cfg.clone()).unwrap();
    let app = build_rest_router(state.clone());
    let (tid_str, admin_cookie) = bootstrap_and_login(&app, "sec", "admin@sec.local").await;
    let hybrid_jwt = mint_control_plane_token(
        &app,
        &tid_str,
        "sec",
        &admin_cookie,
        "openid iam:admin",
        true,
    )
    .await;
    let hybrid_bearer = format!("Bearer {hybrid_jwt}");

    // [F-04] GET /audit/anchors is strictly read-only on iam-server (does NOT seal pending events!)
    let unanchored_before = state.audit_repo.fetch_unanchored_batch(100).await.unwrap();
    assert!(!unanchored_before.is_empty());

    let (st_anc, sec_hdrs, anc_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/tenants/{tid_str}/audit/anchors"),
        &[("authorization", &hybrid_bearer)],
        None,
    )
    .await;
    assert_eq!(st_anc, StatusCode::OK);
    assert_eq!(anc_body["total"], 0);
    let unanchored_after = state.audit_repo.fetch_unanchored_batch(100).await.unwrap();
    assert_eq!(unanchored_before.len(), unanchored_after.len());

    // [F-05] Mandatory OWASP HTTP Security Headers + Cache-Control: no-store
    assert_eq!(
        sec_hdrs.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(sec_hdrs.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(
        sec_hdrs.get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    assert_eq!(
        sec_hdrs.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'none'; frame-ancestors 'none'"
    );
    assert!(
        sec_hdrs
            .get(header::STRICT_TRANSPORT_SECURITY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("max-age=63072000")
    );
    assert_eq!(sec_hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");

    // [F-05] Trusted vs Untrusted X-Forwarded-For extraction unit verification
    let mut spoof_hdrs = HeaderMap::new();
    spoof_hdrs.insert(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.42, 127.0.0.1"),
    );
    let attacker_peer = Some(PeerClientIp(IpAddr::from([203, 0, 113, 77])));
    assert_eq!(
        extract_client_ip(attacker_peer, &spoof_hdrs, &cfg),
        IpAddr::from([203, 0, 113, 77])
    );

    let mut proxy_cfg = cfg;
    proxy_cfg.trust_proxy_headers = true;
    proxy_cfg.trusted_proxy_cidrs = vec!["127.0.0.0/8".to_owned()];
    assert_eq!(
        extract_client_ip(
            Some(PeerClientIp(IpAddr::from([127, 0, 0, 1]))),
            &spoof_hdrs,
            &proxy_cfg
        ),
        IpAddr::from([198, 51, 100, 42])
    );
    assert_eq!(
        extract_client_ip(attacker_peer, &spoof_hdrs, &proxy_cfg),
        IpAddr::from([203, 0, 113, 77])
    );

    // [F-05] E2E rate-limit anti-spoofing: rotating X-Forwarded-For from same PeerClientIp hits BotDefense elevation!
    let peer_ip = IpAddr::from([203, 0, 113, 88]);
    let mut elevated = false;
    for i in 1..=40u8 {
        let fake_xff = format!("198.51.100.{i}");
        let (st, _, _) = send_json_with_peer(
            &app,
            Method::POST,
            "/t/sec/authn/login",
            &[("x-forwarded-for", &fake_xff)],
            Some(json!({"email": format!("user{i}@sec.local"), "password": "wrong"})),
            Some(peer_ip),
        )
        .await;
        if st == StatusCode::FORBIDDEN {
            elevated = true;
            break;
        }
    }
    assert!(
        elevated,
        "spoofed rotating X-Forwarded-For headers must NOT bypass IP sliding-window rate limiter"
    );
}
