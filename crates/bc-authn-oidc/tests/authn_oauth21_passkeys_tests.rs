#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_authn_oidc::{
    Argon2Bulkhead, AuthnService, InMemoryAuthnRepository, LoginInput, PasskeyAuthFinishInput,
    PasskeyRegisterFinishInput, PasskeyService, RegisterInput, build_authenticator_data,
    encode_cose_okp_ed25519_pubkey,
};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use kernel_pqc::fill_os_random;
use kernel_types::TenantId;
use sha2::{Digest, Sha256};

#[tokio::test]
async fn phantom_cookie_size_argon2_dummy_hash_and_passkey_anti_cloning() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthnRepository::new());
    let bulkhead = Arc::new(Argon2Bulkhead::fast_test_default(8, 250).unwrap());
    let authn = AuthnService::new(repo.clone(), bulkhead);
    let passkeys = PasskeyService::new(repo);

    // 1. Unknown user login executes dummy Argon2id check and returns 401
    let missing_err = authn
        .login_password(LoginInput {
            tenant_id,
            email: "ghost@acme.internal".to_owned(),
            password: "WrongPassword123!".to_owned(),
            totp_code: None,
            session_ttl_seconds: 3600,
            lockout_max_attempts: 5,
            lockout_window_seconds: 900,
            client_ip: None,
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(missing_err.status_code(), 401);

    // 2. Register & login -> Set-Cookie Phantom <= 180 B (AC-3)
    let principal = authn
        .register_principal(RegisterInput {
            tenant_id,
            email: "alice@acme.internal".to_owned(),
            password: "SovereignPassword2026!".to_owned(),
            display_name: "Alice Eng".to_owned(),
        })
        .await
        .unwrap();

    let login = authn
        .login_password(LoginInput {
            tenant_id,
            email: "alice@acme.internal".to_owned(),
            password: "SovereignPassword2026!".to_owned(),
            totp_code: None,
            session_ttl_seconds: 3600,
            lockout_max_attempts: 5,
            lockout_window_seconds: 900,
            client_ip: Some("10.20.30.94".to_owned()),
            now,
        })
        .await
        .unwrap();
    assert!(login.cookie.set_cookie_header.len() <= 180);

    // 3. Passkey registration (sign_count = 5) + auth (sign_count = 6) + cloned replay (sign_count = 6 -> 401)
    let mut hw_seed = [0u8; 32];
    fill_os_random(&mut hw_seed);
    let hw_sk = SigningKey::from_bytes(&hw_seed);
    let cose_pub = encode_cose_okp_ed25519_pubkey(&hw_sk.verifying_key().to_bytes());
    let cred_id_b64u = URL_SAFE_NO_PAD.encode([0xAA_u8; 24]);

    let reg_chal = passkeys
        .begin_registration(
            tenant_id,
            principal.id,
            "iam.salus.internal",
            "https://iam.salus.internal:8460",
            now,
        )
        .unwrap();
    let reg_cdj = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": reg_chal.challenge_b64u,
        "origin": "https://iam.salus.internal:8460"
    }))
    .unwrap();
    let reg_auth_data = build_authenticator_data("iam.salus.internal", true, 5);
    passkeys
        .finish_registration(PasskeyRegisterFinishInput {
            ceremony_id: reg_chal.ceremony_id,
            tenant_id,
            principal_id: principal.id,
            credential_id_b64u: cred_id_b64u.clone(),
            public_key_cose_b64u: URL_SAFE_NO_PAD.encode(&cose_pub),
            client_data_json_b64u: URL_SAFE_NO_PAD.encode(&reg_cdj),
            authenticator_data_b64u: URL_SAFE_NO_PAD.encode(&reg_auth_data),
            label: "YubiKey 5C".to_owned(),
            now,
        })
        .await
        .unwrap();

    let auth_chal = passkeys
        .begin_authentication(
            tenant_id,
            "iam.salus.internal",
            "https://iam.salus.internal:8460",
            now,
        )
        .unwrap();
    let auth_cdj = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": auth_chal.challenge_b64u,
        "origin": "https://iam.salus.internal:8460"
    }))
    .unwrap();
    let auth_data_6 = build_authenticator_data("iam.salus.internal", true, 6);
    let mut signed_6 = auth_data_6.clone();
    signed_6.extend_from_slice(&Sha256::digest(&auth_cdj));
    let sig_6 = hw_sk.sign(&signed_6).to_bytes();
    let pk_cookie = passkeys
        .finish_authentication(PasskeyAuthFinishInput {
            ceremony_id: auth_chal.ceremony_id,
            tenant_id,
            credential_id_b64u: cred_id_b64u.clone(),
            client_data_json_b64u: URL_SAFE_NO_PAD.encode(&auth_cdj),
            authenticator_data_b64u: URL_SAFE_NO_PAD.encode(&auth_data_6),
            signature_b64u: URL_SAFE_NO_PAD.encode(sig_6),
            session_ttl_seconds: 3600,
            client_ip: None,
            now,
        })
        .await
        .unwrap();
    assert!(pk_cookie.session.amr.contains(&"passkey".to_owned()));

    let auth_chal2 = passkeys
        .begin_authentication(
            tenant_id,
            "iam.salus.internal",
            "https://iam.salus.internal:8460",
            now,
        )
        .unwrap();
    let auth_cdj2 = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": auth_chal2.challenge_b64u,
        "origin": "https://iam.salus.internal:8460"
    }))
    .unwrap();
    let mut signed_clone = auth_data_6.clone();
    signed_clone.extend_from_slice(&Sha256::digest(&auth_cdj2));
    let sig_clone = hw_sk.sign(&signed_clone).to_bytes();
    let clone_err = passkeys
        .finish_authentication(PasskeyAuthFinishInput {
            ceremony_id: auth_chal2.ceremony_id,
            tenant_id,
            credential_id_b64u: cred_id_b64u,
            client_data_json_b64u: URL_SAFE_NO_PAD.encode(&auth_cdj2),
            authenticator_data_b64u: URL_SAFE_NO_PAD.encode(&auth_data_6),
            signature_b64u: URL_SAFE_NO_PAD.encode(sig_clone),
            session_ttl_seconds: 3600,
            client_ip: None,
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(clone_err.status_code(), 401);
}
