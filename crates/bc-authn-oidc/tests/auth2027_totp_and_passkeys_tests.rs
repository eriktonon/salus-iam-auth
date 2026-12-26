#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_authn_oidc::{
    Argon2Bulkhead, AuthnRepository, AuthnService, COSE_ALG_EDDSA, COSE_ALG_ES256,
    COSE_ALG_MLDSA65, InMemoryAuthnRepository, LoginInput, PasskeyAuthFinishInput,
    PasskeyRegisterFinishInput, PasskeyService, PrincipalStatus, RegisterInput,
    build_authenticator_data, encode_cose_akp_mldsa65_pubkey, generate_totp_code_6,
};
use chrono::Utc;
use kernel_pqc::HybridSigner;
use kernel_types::TenantId;
use sha2::{Digest, Sha256};

#[tokio::test]
async fn f15_totp_lockout_and_antireplay_and_f16_cose_mldsa65_passkeys() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthnRepository::new());
    let bulkhead = Arc::new(Argon2Bulkhead::fast_test_default(8, 250).unwrap());
    let authn = AuthnService::new(repo.clone(), bulkhead);
    let passkeys = PasskeyService::with_max_ceremonies(repo.clone(), 4);

    let p = authn
        .register_principal(RegisterInput {
            tenant_id,
            email: "mfa@salus.internal".to_owned(),
            password: "SovereignPassword2027!".to_owned(),
            display_name: "MFA Operator".to_owned(),
        })
        .await
        .unwrap();
    let totp_seed = b"0123456789abcdef0123456789abcdef".to_vec();
    repo.configure_principal_totp(tenant_id, p.id, Some(totp_seed.clone()))
        .await
        .unwrap();

    // Valid TOTP succeeds once, then replaying same 30s OTP fails AND increments failed_login_count
    let otp = generate_totp_code_6(&totp_seed, now, 0).unwrap();
    let ok_login = authn
        .login_password(LoginInput {
            tenant_id,
            email: "mfa@salus.internal".to_owned(),
            password: "SovereignPassword2027!".to_owned(),
            totp_code: Some(otp.clone()),
            session_ttl_seconds: 3600,
            lockout_max_attempts: 3,
            lockout_window_seconds: 900,
            client_ip: None,
            now,
        })
        .await
        .unwrap();
    assert!(ok_login.cookie.session.amr.contains(&"otp".to_owned()));

    for expected_status in [401_u16, 401, 401, 423] {
        let err = authn
            .login_password(LoginInput {
                tenant_id,
                email: "mfa@salus.internal".to_owned(),
                password: "SovereignPassword2027!".to_owned(),
                totp_code: Some(otp.clone()),
                session_ttl_seconds: 3600,
                lockout_max_attempts: 3,
                lockout_window_seconds: 900,
                client_ip: None,
                now,
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), expected_status);
    }
    repo.update_principal_admin(tenant_id, p.id, None, Some(PrincipalStatus::Active), None)
        .await
        .unwrap();

    // F-16: COSE alg = -49 (ML-DSA-65, 1952 B pub / 3309 B sig) Passkey ceremony + lockout check
    let reg = passkeys
        .begin_registration(
            tenant_id,
            p.id,
            "iam.salus.internal",
            "https://iam.salus.internal:8460",
            now,
        )
        .unwrap();
    assert_eq!(
        reg.pub_key_cred_params
            .iter()
            .map(|x| x.alg)
            .collect::<Vec<_>>(),
        vec![COSE_ALG_MLDSA65, COSE_ALG_EDDSA, COSE_ALG_ES256]
    );
    assert!(reg.user.is_some());

    let pqc_hw = HybridSigner::generate("yubikey-pqc-mldsa65").unwrap();
    let cose_mldsa = encode_cose_akp_mldsa65_pubkey(&pqc_hw.verifying_key().mldsa65_pub).unwrap();
    let cred_id_b64u = URL_SAFE_NO_PAD.encode([0x55_u8; 24]);
    let reg_cdj = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": reg.challenge_b64u,
        "origin": "https://iam.salus.internal:8460"
    }))
    .unwrap();
    let reg_ad = build_authenticator_data("iam.salus.internal", true, 1);
    passkeys
        .finish_registration(PasskeyRegisterFinishInput {
            ceremony_id: reg.ceremony_id,
            tenant_id,
            principal_id: p.id,
            credential_id_b64u: cred_id_b64u.clone(),
            public_key_cose_b64u: URL_SAFE_NO_PAD.encode(&cose_mldsa),
            client_data_json_b64u: URL_SAFE_NO_PAD.encode(&reg_cdj),
            authenticator_data_b64u: URL_SAFE_NO_PAD.encode(&reg_ad),
            label: "PQC Security Key".to_owned(),
            now,
        })
        .await
        .unwrap();

    let auth = passkeys
        .begin_authentication(
            tenant_id,
            "iam.salus.internal",
            "https://iam.salus.internal:8460",
            now,
        )
        .unwrap();
    let auth_cdj = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": auth.challenge_b64u,
        "origin": "https://iam.salus.internal:8460"
    }))
    .unwrap();
    let auth_ad = build_authenticator_data("iam.salus.internal", true, 2);
    let mut payload = auth_ad.clone();
    payload.extend_from_slice(&Sha256::digest(&auth_cdj));
    let mldsa_sig = pqc_hw.sign_mldsa65_akp(&payload).unwrap();
    assert_eq!(mldsa_sig.len(), 3309);

    let pk_sess = passkeys
        .finish_authentication(PasskeyAuthFinishInput {
            ceremony_id: auth.ceremony_id,
            tenant_id,
            credential_id_b64u: cred_id_b64u.clone(),
            client_data_json_b64u: URL_SAFE_NO_PAD.encode(&auth_cdj),
            authenticator_data_b64u: URL_SAFE_NO_PAD.encode(&auth_ad),
            signature_b64u: URL_SAFE_NO_PAD.encode(&mldsa_sig),
            session_ttl_seconds: 3600,
            client_ip: None,
            now,
        })
        .await
        .unwrap();
    assert!(pk_sess.session.amr.contains(&"pqc".to_owned()));

    // Locked principal MUST be denied Passkey login (423 Locked)
    repo.update_principal_admin(tenant_id, p.id, None, Some(PrincipalStatus::Locked), None)
        .await
        .unwrap();
    let auth2 = passkeys
        .begin_authentication(
            tenant_id,
            "iam.salus.internal",
            "https://iam.salus.internal:8460",
            now,
        )
        .unwrap();
    let auth_cdj2 = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": auth2.challenge_b64u,
        "origin": "https://iam.salus.internal:8460"
    }))
    .unwrap();
    let auth_ad3 = build_authenticator_data("iam.salus.internal", true, 3);
    let mut payload2 = auth_ad3.clone();
    payload2.extend_from_slice(&Sha256::digest(&auth_cdj2));
    let sig2 = pqc_hw.sign_mldsa65_akp(&payload2).unwrap();
    let locked_err = passkeys
        .finish_authentication(PasskeyAuthFinishInput {
            ceremony_id: auth2.ceremony_id,
            tenant_id,
            credential_id_b64u: cred_id_b64u,
            client_data_json_b64u: URL_SAFE_NO_PAD.encode(&auth_cdj2),
            authenticator_data_b64u: URL_SAFE_NO_PAD.encode(&auth_ad3),
            signature_b64u: URL_SAFE_NO_PAD.encode(&sig2),
            session_ttl_seconds: 3600,
            client_ip: None,
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(locked_err.status_code(), 423);
}
