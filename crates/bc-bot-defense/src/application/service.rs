use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use kernel_types::KernelError;

use crate::application::circuit_breaker::Tier2CircuitBreaker;
use crate::application::hmac_nonce::{HmacChallengeAuthority, sha256_hex};
use crate::application::rate_limiter::SlidingWindowRateLimiter;
use crate::domain::models::{
    DefenseMode, DefenseRequestContext, DefenseTier, DefenseVerdict, ExternalVerifierKind,
    IssueChallengeInput, IssuedChallenge, NonceKind, TenantRiskPolicy, VerifiedAttestation,
    VerifyProofInput, WanOutageFallback,
};
use crate::domain::ports::{
    BotDefensePort, ConsumeNonceRecord, DeviceKeyRegistryPort, ExternalChallengeVerifierPort,
    NonceReplayStorePort, RateLimiterPort, RiskPolicyRepositoryPort,
};

/// Hexagonal 3-Tier server-side `BotDefenseService` (`AD-05`, zero PoW, zero visual puzzle).
pub struct BotDefenseService {
    pub(crate) hmac_auth: Arc<HmacChallengeAuthority>,
    pub(crate) rate_limiter: Arc<dyn RateLimiterPort>,
    pub(crate) replay_store: Arc<dyn NonceReplayStorePort>,
    pub(crate) device_registry: Arc<dyn DeviceKeyRegistryPort>,
    pub(crate) policy_repo: Arc<dyn RiskPolicyRepositoryPort>,
    pub(crate) tier2_verifier: Option<Arc<dyn ExternalChallengeVerifierPort>>,
    pub(crate) circuit_breaker: Arc<Tier2CircuitBreaker>,
}

impl BotDefenseService {
    #[must_use]
    pub fn new(
        hmac_auth: Arc<HmacChallengeAuthority>,
        rate_limiter: Arc<SlidingWindowRateLimiter>,
        replay_store: Arc<dyn NonceReplayStorePort>,
        device_registry: Arc<dyn DeviceKeyRegistryPort>,
        policy_repo: Arc<dyn RiskPolicyRepositoryPort>,
        tier2_verifier: Option<Arc<dyn ExternalChallengeVerifierPort>>,
        circuit_breaker: Arc<Tier2CircuitBreaker>,
    ) -> Self {
        Self::with_distributed_rate_limiter(
            hmac_auth,
            rate_limiter,
            replay_store,
            device_registry,
            policy_repo,
            tier2_verifier,
            circuit_breaker,
        )
    }

    #[must_use]
    pub fn with_distributed_rate_limiter(
        hmac_auth: Arc<HmacChallengeAuthority>,
        rate_limiter: Arc<dyn RateLimiterPort>,
        replay_store: Arc<dyn NonceReplayStorePort>,
        device_registry: Arc<dyn DeviceKeyRegistryPort>,
        policy_repo: Arc<dyn RiskPolicyRepositoryPort>,
        tier2_verifier: Option<Arc<dyn ExternalChallengeVerifierPort>>,
        circuit_breaker: Arc<Tier2CircuitBreaker>,
    ) -> Self {
        Self {
            hmac_auth,
            rate_limiter,
            replay_store,
            device_registry,
            policy_repo,
            tier2_verifier,
            circuit_breaker,
        }
    }

    pub(crate) fn select_tier(&self, risk_score: u8, policy: &TenantRiskPolicy) -> DefenseTier {
        if risk_score >= policy.tier2_elevation_score {
            match policy.defense_mode {
                DefenseMode::SovereignLanOffline => DefenseTier::Tier1OfflineAttest,
                DefenseMode::AdaptiveWanTier2Fallback | DefenseMode::StrictWanFailClosed => {
                    if policy.external_verifier_kind == ExternalVerifierKind::None {
                        DefenseTier::Tier1OfflineAttest
                    } else {
                        DefenseTier::Tier2ExternalOpt
                    }
                }
            }
        } else if risk_score >= policy.tier1_elevation_score
            || (policy.defense_mode == DefenseMode::SovereignLanOffline && risk_score > 0)
        {
            DefenseTier::Tier1OfflineAttest
        } else {
            DefenseTier::Tier0Nonce
        }
    }

    pub(crate) fn resolve_effective_tier(
        &self,
        risk_score: u8,
        policy: &TenantRiskPolicy,
        now: DateTime<Utc>,
    ) -> DefenseTier {
        let mut required_tier = self.select_tier(risk_score, policy);
        if required_tier == DefenseTier::Tier2ExternalOpt
            && !self.circuit_breaker.allow_call(now)
            && policy.wan_outage_fallback == WanOutageFallback::FallbackToTier1
        {
            required_tier = DefenseTier::Tier1OfflineAttest;
        }
        required_tier
    }
}

#[async_trait]
impl BotDefensePort for BotDefenseService {
    async fn evaluate_request(
        &self,
        ctx: &DefenseRequestContext,
    ) -> Result<DefenseVerdict, KernelError> {
        let policy = self
            .policy_repo
            .get_policy_or_default(ctx.tenant_id)
            .await?;
        let rate = self
            .rate_limiter
            .evaluate_and_consume(
                ctx.tenant_id,
                ctx.client_ip,
                ctx.identifier_sha256.as_deref(),
                ctx.tls_pqc_negotiated,
                &policy,
                ctx.now,
            )
            .await?;
        if !rate.allowed_within_budget {
            return Err(KernelError::RateLimited(
                "BotDefensePort Tier 0 sliding-window rate budget exceeded".to_owned(),
            ));
        }

        let required_tier = self.resolve_effective_tier(rate.computed_risk_score, &policy, ctx.now);

        if let Some(raw_ticket) = ctx.attestation_header.as_deref() {
            let ticket = self.hmac_auth.verify_attestation_ticket(
                raw_ticket,
                ctx.tenant_id,
                ctx.action,
                ctx.now,
            )?;
            if ticket.verified_tier < required_tier {
                return Ok(DefenseVerdict::RequireElevation {
                    required_tier,
                    risk_score: rate.computed_risk_score,
                });
            }
            let ip_hash = sha256_hex(&ctx.client_ip.to_string());
            let jti_hash = sha256_hex(&ticket.jti.to_string());
            let fresh = self
                .replay_store
                .try_consume_once(ConsumeNonceRecord {
                    tenant_id: ctx.tenant_id,
                    nonce_jti_sha256: &jti_hash,
                    kind: NonceKind::BotAttestationJti,
                    action: ctx.action,
                    client_ip_hash: Some(&ip_hash),
                    tls_pqc_negotiated: ctx.tls_pqc_negotiated,
                    now: ctx.now,
                    expires_at: ticket.expires_at,
                })
                .await?;
            if !fresh {
                return Err(KernelError::conflict_code(
                    "NONCE_REPLAY_DETECTED",
                    "single-use X-Bot-Attestation ticket replay blocked",
                    None,
                ));
            }
            return Ok(DefenseVerdict::AllowAttested {
                tier: ticket.verified_tier,
                jti: ticket.jti,
            });
        }

        if required_tier == DefenseTier::Tier0Nonce {
            Ok(DefenseVerdict::AllowTier0 {
                risk_score: rate.computed_risk_score,
            })
        } else {
            Ok(DefenseVerdict::RequireElevation {
                required_tier,
                risk_score: rate.computed_risk_score,
            })
        }
    }

    async fn issue_challenge(
        &self,
        req: IssueChallengeInput,
    ) -> Result<IssuedChallenge, KernelError> {
        let policy = self
            .policy_repo
            .get_policy_or_default(req.tenant_id)
            .await?;
        let rate = self
            .rate_limiter
            .evaluate_and_consume(
                req.tenant_id,
                req.client_ip,
                req.identifier_sha256.as_deref(),
                req.tls_pqc_negotiated,
                &policy,
                req.now,
            )
            .await?;
        if !rate.allowed_within_budget {
            return Err(KernelError::RateLimited(
                "BotDefensePort challenge rate limit exceeded".to_owned(),
            ));
        }

        let mut required_tier = self.select_tier(rate.computed_risk_score, &policy);
        if required_tier == DefenseTier::Tier2ExternalOpt
            && !self.circuit_breaker.allow_call(req.now)
        {
            match policy.wan_outage_fallback {
                WanOutageFallback::FallbackToTier1 => {
                    required_tier = DefenseTier::Tier1OfflineAttest;
                }
                WanOutageFallback::FailClosed => {
                    return Err(KernelError::ServiceUnavailable(
                        "Tier 2 external verifier circuit breaker open (FailClosed policy)"
                            .to_owned(),
                    ));
                }
            }
        }

        let challenge_id = uuid::Uuid::now_v7();
        let expires_at = req.now + Duration::seconds(policy.clamped_attestation_ttl_secs());
        let (nonce_b64u, hmac_tag_b64u) = self.hmac_auth.issue_stateless_nonce(
            req.tenant_id,
            challenge_id,
            req.action,
            required_tier,
            expires_at,
        )?;

        Ok(IssuedChallenge {
            challenge_id,
            required_tier,
            nonce_b64u,
            hmac_tag_b64u,
            accessible_instructions:
                "Verificacao criptografica automatica WCAG 2.1 AA sem puzzle visual e sem PoW."
                    .to_owned(),
            expires_at,
        })
    }

    async fn verify_proof(
        &self,
        req: VerifyProofInput,
    ) -> Result<VerifiedAttestation, KernelError> {
        self.execute_verify_proof(req).await
    }
}
