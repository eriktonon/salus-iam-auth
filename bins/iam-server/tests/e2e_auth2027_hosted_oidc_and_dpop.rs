#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;

use axum::body::Body;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bc_authn_oidc::compute_oidc_at_hash_s512;
use chrono::Utc;
use http::{Method, StatusCode, header};
use iam_pqc_sdk::{TokenVerificationOptions, verify_eddsa_oidc_jwt, verify_pqc_access_token};
use iam_server::{IamAppState, IamServerConfig, build_rest_router};
use kernel_pqc::{
    DpopProofClaims, HybridSigner, PqcJwksDocument, SUITE_SIG_MLDSA65_AKP, StandardJwksDocument,
    compute_access_token_hash_s256, compute_jwk_thumbprint_s256, dpop_jwk_for_signer,
    sign_dpop_proof,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::common::{extract_hidden_input, get_json, post_form, post_json, send_raw};

const SEED_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
                        a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";

fn mint_mldsa65_dpop(sig: &HybridSigner, htm: &str, htu: &str, at: Option<&str>) -> String {
    let claims = DpopProofClaims {
        jti: Uuid::now_v7().to_string(),
        htm: htm.to_owned(),
        htu: htu.to_owned(),
        iat: Utc::now().timestamp(),
        ath: at.map(compute_access_token_hash_s256),
        nonce: None,
    };
    sign_dpop_proof(sig, SUITE_SIG_MLDSA65_AKP, &claims).unwrap()
}

#[tokio::test]
async fn e2e_auth2027_hosted_oidc_login_basic_auth_claims_and_mldsa65_dpop() {
    let vault_dir = std::env::temp_dir().join(format!("salus-e2e-vault-{}", Uuid::now_v7()));
    let base = "http://127.0.0.1:8460";
    let iss = "http://127.0.0.1:8460/t/lastro";
    let ui_path = "/t/lastro/oauth2/userinfo";
    let mut cfg = IamServerConfig::for_test(base, "127.0.0.1", base);
    cfg.tls_enabled = false;
    cfg.vault_mode = "local_sealed_file".to_owned();
    cfg.local_vault_dir = vault_dir.display().to_string();
    cfg.pqc_master_seed_hex = Some(zeroize::Zeroizing::new(SEED_HEX.to_owned()));
    cfg.bootstrap_setup_token = Some("setup-tok-2027-32-bytes-minimum!".to_owned());
    let app = build_rest_router(IamAppState::new_in_memory_with_config(cfg).unwrap());

    let (_, _, health) = get_json(&app, "/health", &[]).await;
    let suites = health["active_suites"].to_string();
    assert!(!suites.contains("X25519MLKEM768"));

    // 1. Bootstrap Root Master Tenant & provision child tenant `lastro` + apps + user as Root Admin
    let boot = json!({"org_name":"Salus Root","tenant_slug":"root","admin_email":"root@salus.internal","admin_password":"Root-PQC-Password-2027!","admin_display_name":"Root Admin"});
    let (st_b, _, _) = post_json(
        &app,
        "/api/v1/bootstrap",
        &[("x-bootstrap-token", "setup-tok-2027-32-bytes-minimum!")],
        boot,
    )
    .await;
    assert_eq!(st_b, StatusCode::CREATED);

    let (_, rh, _) = post_json(
        &app,
        "/t/root/authn/login",
        &[],
        json!({"email":"root@salus.internal","password":"Root-PQC-Password-2027!"}),
    )
    .await;
    let r_sc = rh[header::SET_COOKIE].to_str().unwrap();
    assert!(r_sc.contains("SameSite=Lax") && !r_sc.contains("Secure"));
    let rck = r_sc.split(';').next().unwrap().to_owned();
    let (_, _, post) = get_json(&app, "/api/v1/pqc/posture", &[("cookie", &rck)]).await;
    assert!(!post["slh_dsa_pub_b64u"].as_str().unwrap().is_empty());

    let (_, _, lt) = post_json(&app, "/api/v1/tenants", &[("cookie", &rck)], json!({"slug":"lastro","display_name":"Lastro Treasury","allow_self_registration":false,"bot_defense_mode":"sovereign_lan_offline"})).await;
    let lid = lt["id"].as_str().unwrap();
    let cb_uri = "http://127.0.0.1:8250/api/v1/auth/callback";

    let (_, _, wapp) = post_json(&app, &format!("/api/v1/tenants/{lid}/apps"), &[("cookie", &rck)], json!({"name":"Lastro Web","app_kind":"confidential_web","redirect_uris":[cb_uri],"allowed_grant_types":["authorization_code","refresh_token"],"allowed_scopes":["openid","profile","email","lastro:admin"],"require_dpop":false,"first_party_skip_consent":true})).await;
    let (wcid, wsec) = (
        wapp["client_id"].as_str().unwrap(),
        wapp["client_secret_once"].as_str().unwrap(),
    );

    let (_, _, sapp) = post_json(&app, &format!("/api/v1/tenants/{lid}/apps"), &[("cookie", &rck)], json!({"name":"Lastro S2S DPoP","app_kind":"confidential_web","redirect_uris":[],"allowed_grant_types":["client_credentials"],"allowed_scopes":["openid","profile","email","lastro:agent"],"require_dpop":true})).await;
    let (scid, ssec) = (
        sapp["client_id"].as_str().unwrap(),
        sapp["client_secret_once"].as_str().unwrap(),
    );

    let (st_u, _, _) = post_json(&app, &format!("/api/v1/tenants/{lid}/users"), &[("cookie", &rck)], json!({"email":"admin@lastro.io","display_name":"Lastro Admin","password":"Lastro-PQC-Password-2027!","role":"admin","permissions":["lastro:admin"]})).await;
    assert_eq!(st_u, StatusCode::CREATED);

    let (_, _, disc) = get_json(&app, "/t/lastro/.well-known/openid-configuration", &[]).await;
    assert_eq!(
        disc["userinfo_endpoint"],
        "http://127.0.0.1:8460/t/lastro/oauth2/userinfo"
    );

    // 2. Full Browser OIDC Hosted Login Flow -> Set-Cookie SameSite=Lax -> 302 callback -> Basic token -> UserInfo
    let verifier = "pkce_s256_lastro_hosted_browser_flow_verifier_auth_2027_ok";
    let chal = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let az_uri = format!(
        "/t/lastro/oauth2/authorize?client_id={wcid}&response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A8250%2Fapi%2Fv1%2Fauth%2Fcallback&scope=openid%20profile%20email%20lastro%3Aadmin&state=st_safe_%26%3D1&nonce=nonce-lastro-2027&code_challenge={chal}&code_challenge_method=S256"
    );
    let (st_az, az_h, _) = send_raw(
        &app,
        Method::GET,
        &az_uri,
        &[("accept", "text/html")],
        Body::empty(),
    )
    .await;
    assert_eq!(st_az, StatusCode::FOUND);
    let login_loc = az_h.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(login_loc.starts_with("/t/lastro/login?"));

    let (st_gl, gl_h, html) = send_raw(
        &app,
        Method::GET,
        login_loc,
        &[("accept", "text/html")],
        Body::empty(),
    )
    .await;
    assert_eq!(st_gl, StatusCode::OK);
    assert!(
        gl_h.get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("style-src 'nonce-")
    );
    let (csrf, ruri) = (
        extract_hidden_input(&html, "csrf_token"),
        extract_hidden_input(&html, "request_uri"),
    );

    let (st_pl, pl_h, _) = post_form(
        &app,
        "/t/lastro/login",
        &[],
        &[
            ("client_id", wcid),
            ("request_uri", &ruri),
            ("csrf_token", &csrf),
            ("email", "admin@lastro.io"),
            ("password", "Lastro-PQC-Password-2027!"),
        ],
    )
    .await;
    assert_eq!(st_pl, StatusCode::FOUND);
    let sid_ck = pl_h[header::SET_COOKIE].to_str().unwrap();
    assert!(sid_ck.contains("sovereign_iam_sid=") && sid_ck.contains("SameSite=Lax"));
    let cb_url = url::Url::parse(pl_h[header::LOCATION].to_str().unwrap()).unwrap();
    let qp: HashMap<_, _> = cb_url.query_pairs().into_owned().collect();
    assert_eq!(qp["state"], "st_safe_&=1");
    assert_eq!(qp["iss"], "http://127.0.0.1:8460/t/lastro");

    let basic_w = format!("Basic {}", STANDARD.encode(format!("{wcid}:{wsec}")));
    let (st_t, _, t_str) = post_form(
        &app,
        "/t/lastro/oauth2/token",
        &[("authorization", &basic_w)],
        &[
            ("grant_type", "authorization_code"),
            ("code", &qp["code"]),
            ("redirect_uri", cb_uri),
            ("code_verifier", verifier),
        ],
    )
    .await;
    assert_eq!(st_t, StatusCode::OK);
    let t_json: Value = serde_json::from_str(&t_str).unwrap();
    let (at, idt) = (
        t_json["access_token"].as_str().unwrap(),
        t_json["id_token"].as_str().unwrap(),
    );

    let (_, _, jwks_v) = get_json(&app, "/t/lastro/.well-known/jwks.json", &[]).await;
    let std_jwks: StandardJwksDocument = serde_json::from_value(jwks_v).unwrap();
    let w_opts = TokenVerificationOptions::new(iss, wcid, Utc::now());
    let id_c = verify_eddsa_oidc_jwt(idt, &std_jwks, &w_opts).unwrap();
    assert_eq!(id_c.nonce.as_deref(), Some("nonce-lastro-2027"));
    let expected_ath = compute_oidc_at_hash_s512(at);
    assert_eq!(id_c.at_hash.as_deref(), Some(expected_ath.as_str()));
    assert_eq!(id_c.email.as_deref(), Some("admin@lastro.io"));
    assert_eq!(id_c.groups, vec!["lastro:admin"]);

    let b_at = format!("Bearer {at}");
    let (st_ui, _, ui) = get_json(&app, ui_path, &[("authorization", &b_at)]).await;
    assert_eq!(st_ui, StatusCode::OK);
    assert_eq!(ui["email"], "admin@lastro.io");
    assert_eq!(ui["groups"], json!(["lastro:admin"]));
    let b_idt = format!("Bearer {idt}");
    let (st_id_cp, _, _) =
        get_json(&app, "/api/v1/pqc/posture", &[("authorization", &b_idt)]).await;
    assert_eq!(st_id_cp, StatusCode::UNAUTHORIZED);

    // 3. S2S Post-Quantum ML-DSA-65 (AKP) DPoP Flow + Anti-Downgrade & Anti-Replay
    let dsig = HybridSigner::generate("s2s-mldsa65-dpop").unwrap();
    let djwk = dpop_jwk_for_signer(&dsig, SUITE_SIG_MLDSA65_AKP).unwrap();
    let jkt = compute_jwk_thumbprint_s256(&djwk);
    let p1 = mint_mldsa65_dpop(
        &dsig,
        "POST",
        "http://127.0.0.1:8460/t/lastro/oauth2/token",
        None,
    );
    let basic_s = format!("Basic {}", STANDARD.encode(format!("{scid}:{ssec}")));
    let (st_dt, _, dt) = post_json(
        &app,
        "/t/lastro/oauth2/token",
        &[("authorization", &basic_s), ("dpop", &p1)],
        json!({"grant_type":"client_credentials","scope":"openid profile email"}),
    )
    .await;
    assert_eq!(st_dt, StatusCode::OK);
    assert_eq!(dt["token_type"], "DPoP");
    let (_, _, pjwks_v) = get_json(&app, "/t/lastro/.well-known/pqc-jwks.json", &[]).await;
    let pqc_jwks: PqcJwksDocument = serde_json::from_value(pjwks_v).unwrap();
    let dat = dt["access_token"].as_str().unwrap();
    let s_opts = TokenVerificationOptions::new(iss, scid, Utc::now());
    let dc = verify_pqc_access_token(dat, &pqc_jwks, &s_opts).unwrap();
    assert_eq!(dc.cnf.unwrap().jkt, jkt);

    let p2 = mint_mldsa65_dpop(
        &dsig,
        "GET",
        "http://127.0.0.1:8460/t/lastro/oauth2/userinfo",
        Some(dat),
    );
    let d_at = format!("DPoP {dat}");
    let b_dat = format!("Bearer {dat}");
    let (st_dok, _, _) = get_json(&app, ui_path, &[("authorization", &d_at), ("dpop", &p2)]).await;
    assert_eq!(st_dok, StatusCode::OK);
    let (st_down, _, _) = get_json(&app, ui_path, &[("authorization", &b_dat)]).await;
    assert_eq!(st_down, StatusCode::UNAUTHORIZED);
    let (st_rep, _, _) = get_json(&app, ui_path, &[("authorization", &d_at), ("dpop", &p2)]).await;
    assert_eq!(st_rep, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&vault_dir);
}
