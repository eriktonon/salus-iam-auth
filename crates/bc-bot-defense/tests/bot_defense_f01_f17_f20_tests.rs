#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use bc_bot_defense::{
    BotDefensePort, BotDefenseService, ClientCapability, ConsumeNonceRecord, DefenseProof,
    DefenseRequestContext, DefenseTier, DefenseVerdict, EnrolledDeviceKey, HmacChallengeAuthority,
    HttpExternalChallengeVerifier, InMemoryDeviceKeyRegistry, InMemoryNonceReplayStore,
    InMemoryRiskPolicyStore, IssueChallengeInput, NonceKind, NonceReplayStorePort, ProtectedAction,
    SlidingWindowRateLimiter, TenantRiskPolicy, Tier2CircuitBreaker, VerifyProofInput,
    build_device_attestation_transcript, compute_composite_key_thumbprint,
    issue_privacy_pass_token,
};
use chrono::{Duration, Utc};
use kernel_pqc::{CTX_BOT_ATTEST, HybridSigner};
use kernel_types::TenantId;
use uuid::Uuid;

#[tokio::test]
async fn f01_tier_downgrade_blocked_on_verify_proof_and_evaluate_request() {
    assert!(DefenseTier::Tier0Nonce < DefenseTier::Tier1OfflineAttest);
    assert!(DefenseTier::Tier1OfflineAttest < DefenseTier::Tier2ExternalOpt);

    let now = Utc::now();
    let tenant_id = TenantId::new();
    let ip = IpAddr::from_str("10.20.30.95").unwrap();

    let hmac_auth = Arc::new(HmacChallengeAuthority::generate());
    let limiter = Arc::new(SlidingWindowRateLimiter::new(1024));
    let replay = Arc::new(InMemoryNonceReplayStore::new());
    let devices = Arc::new(InMemoryDeviceKeyRegistry::new());
    let policies = Arc::new(InMemoryRiskPolicyStore::new());
    let breaker = Arc::new(Tier2CircuitBreaker::new(3, 60));

    let svc = BotDefenseService::new(
        hmac_auth.clone(),
        limiter,
        replay,
        devices,
        policies,
        None,
        breaker,
    );

    // Issue challenge under unencrypted/non-PQC transport -> requires Tier1OfflineAttest
    let tier1_chal = svc
        .issue_challenge(IssueChallengeInput {
            tenant_id,
            tenant_slug: "acme".to_owned(),
            action: ProtectedAction::AuthnLogin,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: false,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_capabilities: vec![ClientCapability::HmacNonceV1],
            now,
        })
        .await
        .unwrap();
    assert_eq!(tier1_chal.required_tier, DefenseTier::Tier1OfflineAttest);

    // F-01: Attempting to satisfy a Tier1OfflineAttest challenge with Tier0 HmacNonceV1 MUST fail!
    let downgrade_err = svc
        .verify_proof(VerifyProofInput {
            tenant_id,
            tenant_slug: "acme".to_owned(),
            challenge_id: tier1_chal.challenge_id,
            action: ProtectedAction::AuthnLogin,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_ip: ip,
            tls_pqc_negotiated: false,
            proof: DefenseProof::HmacNonceV1 {
                nonce_b64u: tier1_chal.nonce_b64u,
                hmac_tag_b64u: tier1_chal.hmac_tag_b64u,
            },
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(downgrade_err.status_code(), 403);

    // Mint a valid Tier0Nonce ticket, then present it on a request requiring Tier1OfflineAttest
    let (tier0_token, _) = hmac_auth
        .mint_attestation_ticket(
            tenant_id,
            ProtectedAction::AuthnLogin,
            DefenseTier::Tier0Nonce,
            now,
            60,
        )
        .unwrap();
    let verdict = svc
        .evaluate_request(&DefenseRequestContext {
            tenant_id,
            tenant_slug: "acme".to_owned(),
            action: ProtectedAction::AuthnLogin,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: false,
            origin: "https://iam.salus.internal:8460".to_owned(),
            attestation_header: Some(tier0_token),
            now,
        })
        .await
        .unwrap();
    assert!(matches!(
        verdict,
        DefenseVerdict::RequireElevation {
            required_tier: DefenseTier::Tier1OfflineAttest,
            ..
        }
    ));
}

#[tokio::test]
async fn f17_f20_capacity_bounds_attestation_kind_nonce_ttl_and_urlencoded_body() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let policy = TenantRiskPolicy::sovereign_default(tenant_id);

    // F-17: SlidingWindowRateLimiter hard capacity ceiling fails closed
    let small_limiter = SlidingWindowRateLimiter::new(2);
    for host in [1_u8, 2_u8] {
        let eval = small_limiter
            .evaluate_and_consume(
                tenant_id,
                IpAddr::from([10, 20, 30, host]),
                None,
                true,
                &policy,
                now,
            )
            .unwrap();
        assert!(eval.allowed_within_budget);
    }
    let cap_err = small_limiter
        .evaluate_and_consume(
            tenant_id,
            IpAddr::from([10, 20, 30, 3]),
            None,
            true,
            &policy,
            now,
        )
        .unwrap_err();
    assert_eq!(cap_err.status_code(), 429);

    // F-17: InMemoryNonceReplayStore hard capacity ceiling fails closed until expiry
    let small_replay = InMemoryNonceReplayStore::with_capacity(2);
    for h in [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ] {
        assert!(
            small_replay
                .try_consume_once(ConsumeNonceRecord {
                    tenant_id,
                    nonce_jti_sha256: h,
                    kind: NonceKind::Tier0HmacNonce,
                    action: ProtectedAction::AuthnLogin,
                    client_ip_hash: None,
                    tls_pqc_negotiated: true,
                    now,
                    expires_at: now + Duration::seconds(60),
                })
                .await
                .unwrap()
        );
    }
    assert!(
        !small_replay
            .try_consume_once(ConsumeNonceRecord {
                tenant_id,
                nonce_jti_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                kind: NonceKind::Tier0HmacNonce,
                action: ProtectedAction::AuthnLogin,
                client_ip_hash: None,
                tls_pqc_negotiated: true,
                now,
                expires_at: now + Duration::seconds(60),
            })
            .await
            .unwrap()
    );

    // F-20: Nonce TTL > 125s ceiling rejected
    let hmac_auth = HmacChallengeAuthority::generate();
    let cid = Uuid::now_v7();
    let (long_nonce, long_tag) = hmac_auth
        .issue_stateless_nonce(
            tenant_id,
            cid,
            ProtectedAction::AuthnLogin,
            DefenseTier::Tier0Nonce,
            now + Duration::seconds(300),
        )
        .unwrap();
    let ttl_err = hmac_auth
        .verify_stateless_nonce(
            tenant_id,
            cid,
            ProtectedAction::AuthnLogin,
            DefenseTier::Tier0Nonce,
            &long_nonce,
            &long_tag,
            now,
        )
        .unwrap_err();
    assert_eq!(ttl_err.status_code(), 401);

    // F-17: Attestation kind cross-type confusion rejected
    let devices = Arc::new(InMemoryDeviceKeyRegistry::new());
    let pp_signer = HybridSigner::generate("pp-cross-01").unwrap();
    let jwk = pp_signer.verifying_key().to_composite_jwk();
    let thumb = compute_composite_key_thumbprint(&jwk.ed25519_pub_b64u, &jwk.mldsa65_pub_b64u);
    devices
        .enroll(EnrolledDeviceKey {
            tenant_id,
            key_id: "pp-cross-01".to_owned(),
            attestation_kind: "privacy_pass_rfc9578_issuer".to_owned(),
            ed25519_pub_b64u: jwk.ed25519_pub_b64u.clone(),
            mldsa65_pub_b64u: jwk.mldsa65_pub_b64u.clone(),
            thumbprint_sha256: thumb,
            active: true,
            expires_at: None,
        })
        .unwrap();
    let svc = BotDefenseService::new(
        Arc::new(hmac_auth),
        Arc::new(SlidingWindowRateLimiter::new(64)),
        Arc::new(InMemoryNonceReplayStore::new()),
        devices,
        Arc::new(InMemoryRiskPolicyStore::new()),
        None,
        Arc::new(Tier2CircuitBreaker::new(3, 60)),
    );
    let ch = svc
        .issue_challenge(IssueChallengeInput {
            tenant_id,
            tenant_slug: "acme".to_owned(),
            action: ProtectedAction::AuthnLogin,
            client_ip: IpAddr::from([10, 20, 30, 9]),
            identifier_sha256: None,
            tls_pqc_negotiated: false,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_capabilities: vec![ClientCapability::PqcDeviceAttestV1],
            now,
        })
        .await
        .unwrap();
    let tr = build_device_attestation_transcript(
        tenant_id,
        ch.challenge_id,
        ProtectedAction::AuthnLogin,
        "https://iam.salus.internal:8460",
        &ch.nonce_b64u,
        now.timestamp(),
    );
    let sig = pp_signer.sign_with_context(&tr, CTX_BOT_ATTEST).unwrap();
    let kind_err = svc
        .verify_proof(VerifyProofInput {
            tenant_id,
            tenant_slug: "acme".to_owned(),
            challenge_id: ch.challenge_id,
            action: ProtectedAction::AuthnLogin,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_ip: IpAddr::from([10, 20, 30, 9]),
            tls_pqc_negotiated: false,
            proof: DefenseProof::PqcDeviceAttestV1 {
                nonce_b64u: ch.nonce_b64u.clone(),
                hmac_tag_b64u: ch.hmac_tag_b64u.clone(),
                timestamp_unix: now.timestamp(),
                device_ed25519_pub_b64u: jwk.ed25519_pub_b64u,
                device_mldsa65_pub_b64u: jwk.mldsa65_pub_b64u,
                ed25519_sig_b64u: sig.classical_b64u(),
                mldsa65_sig_b64u: sig.pqc_b64u(),
            },
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(kind_err.status_code(), 401);

    let _ = issue_privacy_pass_token;
    let body = String::from_utf8(HttpExternalChallengeVerifier::encode_siteverify_form(
        "s+1&2",
        "tok=abc",
        "203.0.113.7",
    ))
    .unwrap();
    assert_eq!(
        body,
        "secret=s%2B1%262&response=tok%3Dabc&remoteip=203.0.113.7"
    );
}
