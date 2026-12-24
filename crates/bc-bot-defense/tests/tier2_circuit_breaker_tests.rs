#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use bc_bot_defense::{
    BotDefensePort, BotDefenseService, CircuitBreakerState, ClientCapability, DefenseMode,
    DefenseProof, DefenseTier, ExternalChallengeVerifierPort, ExternalVerifierKind,
    HmacChallengeAuthority, InMemoryDeviceKeyRegistry, InMemoryNonceReplayStore,
    InMemoryRiskPolicyStore, IssueChallengeInput, ProtectedAction, SlidingWindowRateLimiter,
    TenantRiskPolicy, Tier2CircuitBreaker, VerifyProofInput, WanOutageFallback,
};
use chrono::Utc;
use kernel_types::{KernelError, TenantId, VaultRef};

struct SimulatedUnreachableTier2 {
    calls: AtomicUsize,
}

#[async_trait]
impl ExternalChallengeVerifierPort for SimulatedUnreachableTier2 {
    async fn verify_external_token(
        &self,
        _tenant_id: TenantId,
        _provider: ExternalVerifierKind,
        _secret_vault_ref: &VaultRef,
        _token: &str,
        _remote_ip: &str,
        _timeout_ms: u64,
    ) -> Result<bool, KernelError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(KernelError::ServiceUnavailable(
            "simulated WAN timeout".to_owned(),
        ))
    }
}

#[tokio::test]
async fn tier2_circuit_breaker_opens_after_3_failures_and_respects_fallback_vs_fail_closed() {
    let now = Utc::now();
    let tenant_lan = TenantId::new();
    let tenant_wan = TenantId::new();
    let ip = IpAddr::from_str("203.0.113.50").unwrap();

    let hmac_auth = Arc::new(HmacChallengeAuthority::generate());
    let limiter = Arc::new(SlidingWindowRateLimiter::new(1024));
    let replay = Arc::new(InMemoryNonceReplayStore::new());
    let devices = Arc::new(InMemoryDeviceKeyRegistry::new());
    let policies = Arc::new(InMemoryRiskPolicyStore::new());
    let breaker = Arc::new(Tier2CircuitBreaker::new(3, 60));
    let simulated_t2 = Arc::new(SimulatedUnreachableTier2 {
        calls: AtomicUsize::new(0),
    });

    let mut lan_policy = TenantRiskPolicy::sovereign_default(tenant_lan);
    lan_policy.defense_mode = DefenseMode::AdaptiveWanTier2Fallback;
    lan_policy.external_verifier_kind = ExternalVerifierKind::CustomHttpVerifier;
    lan_policy.external_secret_vault_ref =
        Some(VaultRef::parse("vault://sovereign-iam/tier2/ext").unwrap());
    lan_policy.wan_outage_fallback = WanOutageFallback::FallbackToTier1;
    lan_policy.tier2_elevation_score = 30;
    lan_policy.tier1_elevation_score = 10;
    policies.upsert(lan_policy).unwrap();

    let mut wan_policy = TenantRiskPolicy::sovereign_default(tenant_wan);
    wan_policy.defense_mode = DefenseMode::StrictWanFailClosed;
    wan_policy.external_verifier_kind = ExternalVerifierKind::CustomHttpVerifier;
    wan_policy.external_secret_vault_ref =
        Some(VaultRef::parse("vault://sovereign-iam/tier2/ext").unwrap());
    wan_policy.wan_outage_fallback = WanOutageFallback::FailClosed;
    wan_policy.tier2_elevation_score = 30;
    wan_policy.tier1_elevation_score = 10;
    policies.upsert(wan_policy).unwrap();

    let svc = BotDefenseService::new(
        hmac_auth,
        limiter,
        replay,
        devices,
        policies,
        Some(simulated_t2.clone()),
        breaker.clone(),
    );

    for _ in 0..3 {
        let ch = svc
            .issue_challenge(IssueChallengeInput {
                tenant_id: tenant_lan,
                tenant_slug: "lan".to_owned(),
                action: ProtectedAction::AuthnRegister,
                client_ip: ip,
                identifier_sha256: None,
                tls_pqc_negotiated: false,
                origin: "https://iam.salus.internal:8460".to_owned(),
                client_capabilities: vec![ClientCapability::ExternalTier2V1],
                now,
            })
            .await
            .unwrap();
        let err = svc
            .verify_proof(VerifyProofInput {
                tenant_id: tenant_lan,
                tenant_slug: "lan".to_owned(),
                challenge_id: ch.challenge_id,
                action: ProtectedAction::AuthnRegister,
                origin: "https://iam.salus.internal:8460".to_owned(),
                client_ip: ip,
                tls_pqc_negotiated: false,
                proof: DefenseProof::ExternalTier2V1 {
                    nonce_b64u: ch.nonce_b64u,
                    hmac_tag_b64u: ch.hmac_tag_b64u,
                    external_verifier_token: "upstream-token".to_owned(),
                },
                now,
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), 403);
    }

    assert_eq!(breaker.state(now), CircuitBreakerState::Open);
    assert_eq!(simulated_t2.calls.load(Ordering::SeqCst), 3);

    let ch_lan = svc
        .issue_challenge(IssueChallengeInput {
            tenant_id: tenant_lan,
            tenant_slug: "lan".to_owned(),
            action: ProtectedAction::AuthnRegister,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: false,
            origin: "https://iam.salus.internal:8460".to_owned(),
            client_capabilities: vec![ClientCapability::PqcDeviceAttestV1],
            now,
        })
        .await
        .unwrap();
    assert_eq!(ch_lan.required_tier, DefenseTier::Tier1OfflineAttest);

    let err_wan = svc
        .issue_challenge(IssueChallengeInput {
            tenant_id: tenant_wan,
            tenant_slug: "wan".to_owned(),
            action: ProtectedAction::AuthnRegister,
            client_ip: ip,
            identifier_sha256: None,
            tls_pqc_negotiated: false,
            origin: "https://iam.example.com".to_owned(),
            client_capabilities: vec![ClientCapability::ExternalTier2V1],
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(err_wan.status_code(), 503);
    assert_eq!(simulated_t2.calls.load(Ordering::SeqCst), 3);
}
