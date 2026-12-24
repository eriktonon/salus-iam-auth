#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use bc_bot_defense::{
    BotDefensePort, BotDefenseService, ClientCapability, DefenseProof, DefenseRequestContext,
    DefenseTier, DefenseVerdict, EnrolledDeviceKey, HmacChallengeAuthority,
    InMemoryDeviceKeyRegistry, InMemoryNonceReplayStore, InMemoryRiskPolicyStore,
    IssueChallengeInput, ProtectedAction, SlidingWindowRateLimiter, Tier2CircuitBreaker,
    VerifyProofInput, build_device_attestation_transcript, compute_composite_key_thumbprint,
    issue_privacy_pass_token,
};
use chrono::Utc;
use kernel_pqc::{CTX_BOT_ATTEST, HybridSigner};
use kernel_types::TenantId;

#[tokio::test]
async fn tier0_rate_limit_hmac_replay_and_tier1_pqc_device_and_privacy_pass_work_offline() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let ip = IpAddr::from_str("10.20.30.94").unwrap();

    let hmac_auth = Arc::new(HmacChallengeAuthority::generate());
    let limiter = Arc::new(SlidingWindowRateLimiter::new(1024));
    let replay = Arc::new(InMemoryNonceReplayStore::new());
    let devices = Arc::new(InMemoryDeviceKeyRegistry::new());
    let policies = Arc::new(InMemoryRiskPolicyStore::new());
    let breaker = Arc::new(Tier2CircuitBreaker::new(3, 60));

    let device_signer = HybridSigner::generate("workstation-dev-01").unwrap();
    let dev_jwk = device_signer.verifying_key().to_composite_jwk();
    let thumb =
        compute_composite_key_thumbprint(&dev_jwk.ed25519_pub_b64u, &dev_jwk.mldsa65_pub_b64u);
    devices
        .enroll(EnrolledDeviceKey {
            tenant_id,
            key_id: "workstation-dev-01".to_owned(),
            attestation_kind: "pqc_device_ed25519_mldsa65".to_owned(),
            ed25519_pub_b64u: dev_jwk.ed25519_pub_b64u.clone(),
            mldsa65_pub_b64u: dev_jwk.mldsa65_pub_b64u.clone(),
            thumbprint_sha256: thumb,
            active: true,
            expires_at: None,
        })
        .unwrap();

    let pp_issuer = HybridSigner::generate("pp-issuer-01").unwrap();
    let pp_jwk = pp_issuer.verifying_key().to_composite_jwk();
    let pp_thumb =
        compute_composite_key_thumbprint(&pp_jwk.ed25519_pub_b64u, &pp_jwk.mldsa65_pub_b64u);
    devices
        .enroll(EnrolledDeviceKey {
            tenant_id,
            key_id: "pp-issuer-01".to_owned(),
            attestation_kind: "privacy_pass_rfc9578_issuer".to_owned(),
            ed25519_pub_b64u: pp_jwk.ed25519_pub_b64u,
            mldsa65_pub_b64u: pp_jwk.mldsa65_pub_b64u,
            thumbprint_sha256: pp_thumb,
            active: true,
            expires_at: None,
        })
        .unwrap();

    let svc = BotDefenseService::new(hmac_auth, limiter, replay, devices, policies, None, breaker);

    let v0 = svc
        .evaluate_request(&DefenseRequestContext {
            tenant_id,
            tenant_slug: "acme-prod".to_owned(),
            action: ProtectedAction::AuthnLogin,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: true,
            origin: "https://iam.salus.internal:8460".to_owned(),
            attestation_header: None,
            now,
        })
        .await
        .unwrap();
    assert!(matches!(v0, DefenseVerdict::AllowTier0 { .. }));

    let v_elev = svc
        .evaluate_request(&DefenseRequestContext {
            tenant_id,
            tenant_slug: "acme-prod".to_owned(),
            action: ProtectedAction::AuthnLogin,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: false,
            origin: "https://iam.salus.internal:8460".to_owned(),
            attestation_header: None,
            now,
        })
        .await
        .unwrap();
    assert!(matches!(
        v_elev,
        DefenseVerdict::RequireElevation {
            required_tier: DefenseTier::Tier1OfflineAttest,
            ..
        }
    ));

    let chal = svc
        .issue_challenge(IssueChallengeInput {
            tenant_id,
            tenant_slug: "acme-prod".to_owned(),
            action: ProtectedAction::AuthnLogin,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: true,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_capabilities: vec![ClientCapability::PqcDeviceAttestV1],
            now,
        })
        .await
        .unwrap();

    let transcript = build_device_attestation_transcript(
        tenant_id,
        chal.challenge_id,
        ProtectedAction::AuthnLogin,
        "https://iam.salus.internal:8460",
        &chal.nonce_b64u,
        now.timestamp(),
    );
    let dsig = device_signer
        .sign_with_context(&transcript, CTX_BOT_ATTEST)
        .unwrap();

    let proof_input = VerifyProofInput {
        tenant_id,
        tenant_slug: "acme-prod".to_owned(),
        challenge_id: chal.challenge_id,
        action: ProtectedAction::AuthnLogin,
        origin: "https://iam.salus.internal:8460".to_owned(),
        client_ip: ip,
        tls_pqc_negotiated: false,
        proof: DefenseProof::PqcDeviceAttestV1 {
            nonce_b64u: chal.nonce_b64u,
            hmac_tag_b64u: chal.hmac_tag_b64u,
            timestamp_unix: now.timestamp(),
            device_ed25519_pub_b64u: dev_jwk.ed25519_pub_b64u,
            device_mldsa65_pub_b64u: dev_jwk.mldsa65_pub_b64u,
            ed25519_sig_b64u: dsig.classical_b64u(),
            mldsa65_sig_b64u: dsig.pqc_b64u(),
        },
        now,
    };
    let attested = svc.verify_proof(proof_input.clone()).await.unwrap();
    assert!(attested.single_use);
    assert_eq!(
        svc.verify_proof(proof_input)
            .await
            .unwrap_err()
            .status_code(),
        409
    );

    let req_with_ticket = DefenseRequestContext {
        tenant_id,
        tenant_slug: "acme-prod".to_owned(),
        action: ProtectedAction::AuthnLogin,
        client_ip: ip,
        identifier_sha256: None,
        tls_pqc_negotiated: false,
        origin: "https://iam.salus.internal:8460".to_owned(),
        attestation_header: Some(attested.attestation_token),
        now,
    };
    assert!(matches!(
        svc.evaluate_request(&req_with_ticket).await.unwrap(),
        DefenseVerdict::AllowAttested { .. }
    ));
    assert_eq!(
        svc.evaluate_request(&req_with_ticket)
            .await
            .unwrap_err()
            .status_code(),
        409
    );

    let chal2 = svc
        .issue_challenge(IssueChallengeInput {
            tenant_id,
            tenant_slug: "acme-prod".to_owned(),
            action: ProtectedAction::AuthnLogin,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: true,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_capabilities: vec![ClientCapability::PrivacyPassV1],
            now,
        })
        .await
        .unwrap();
    let (pp_ed, pp_pqc) =
        issue_privacy_pass_token(&pp_issuer, tenant_id, chal2.challenge_id, &chal2.nonce_b64u)
            .unwrap();
    let pp_res = svc
        .verify_proof(VerifyProofInput {
            tenant_id,
            tenant_slug: "acme-prod".to_owned(),
            challenge_id: chal2.challenge_id,
            action: ProtectedAction::AuthnLogin,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_ip: ip,
            tls_pqc_negotiated: true,
            proof: DefenseProof::PrivacyPassV1 {
                nonce_b64u: chal2.nonce_b64u,
                hmac_tag_b64u: chal2.hmac_tag_b64u,
                issuer_key_id: "pp-issuer-01".to_owned(),
                token_ed25519_sig_b64u: pp_ed,
                token_mldsa65_sig_b64u: pp_pqc,
            },
            now,
        })
        .await
        .unwrap();
    assert_eq!(pp_res.verified_tier, "tier1_offline_attest");
}
