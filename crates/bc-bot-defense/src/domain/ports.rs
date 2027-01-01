use std::net::IpAddr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, VaultRef};

use crate::domain::models::{
    DefenseRequestContext, DefenseVerdict, EnrolledDeviceKey, ExternalVerifierKind,
    IssueChallengeInput, IssuedChallenge, NonceKind, ProtectedAction, TenantRiskPolicy,
    VerifiedAttestation, VerifyProofInput,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateEvaluation {
    pub allowed_within_budget: bool,
    pub computed_risk_score: u8,
}

/// Distributed or in-memory Tier 0 sliding-window token-bucket rate limiter port (`AD-05`).
#[async_trait]
pub trait RateLimiterPort: Send + Sync {
    async fn evaluate_and_consume(
        &self,
        tenant_id: TenantId,
        client_ip: IpAddr,
        identifier_sha256: Option<&str>,
        tls_pqc_negotiated: bool,
        policy: &TenantRiskPolicy,
        now: DateTime<Utc>,
    ) -> Result<RateEvaluation, KernelError>;
}

/// Hexagonal 3-Tier server-side BotDefensePort (`sovereign-iam-api-contract.md` §4, `AD-05`).
#[async_trait]
pub trait BotDefensePort: Send + Sync {
    /// Evaluates incoming edge request in `< 0.3 ms` WITHOUT holding any `PgPool` lock.
    async fn evaluate_request(
        &self,
        ctx: &DefenseRequestContext,
    ) -> Result<DefenseVerdict, KernelError>;

    async fn issue_challenge(
        &self,
        req: IssueChallengeInput,
    ) -> Result<IssuedChallenge, KernelError>;

    async fn verify_proof(&self, req: VerifyProofInput)
    -> Result<VerifiedAttestation, KernelError>;
}

#[derive(Debug, Clone)]
pub struct ConsumeNonceRecord<'a> {
    pub tenant_id: TenantId,
    pub nonce_jti_sha256: &'a str,
    pub kind: NonceKind,
    pub action: ProtectedAction,
    pub client_ip_hash: Option<&'a str>,
    pub tls_pqc_negotiated: bool,
    pub now: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Atomic `O(1)` single-use JTI & nonce replay prevention port (`defense.consumed_nonces`).
#[async_trait]
pub trait NonceReplayStorePort: Send + Sync {
    /// Atomically records `nonce_jti_sha256` if unseen; returns `Ok(true)` on first consumption,
    /// `Ok(false)` if replay is detected.
    async fn try_consume_once(&self, rec: ConsumeNonceRecord<'_>) -> Result<bool, KernelError>;
}

/// Registry of enrolled Tier 1 PQC workstation/device keys & Privacy Pass issuers (`defense.client_device_keys`).
#[async_trait]
pub trait DeviceKeyRegistryPort: Send + Sync {
    async fn find_active_by_thumbprint(
        &self,
        tenant_id: TenantId,
        thumbprint_sha256: &str,
    ) -> Result<Option<EnrolledDeviceKey>, KernelError>;

    async fn find_active_by_key_id(
        &self,
        tenant_id: TenantId,
        key_id: &str,
    ) -> Result<Option<EnrolledDeviceKey>, KernelError>;
}

/// Per-tenant risk policy lookup port (`defense.risk_policies`).
#[async_trait]
pub trait RiskPolicyRepositoryPort: Send + Sync {
    async fn get_policy_or_default(
        &self,
        tenant_id: TenantId,
    ) -> Result<TenantRiskPolicy, KernelError>;
}

/// Optional Tier 2 external challenge verifier isolated strictly under `PublicWanClient` (`AD-05`).
#[async_trait]
pub trait ExternalChallengeVerifierPort: Send + Sync {
    async fn verify_external_token(
        &self,
        tenant_id: TenantId,
        provider: ExternalVerifierKind,
        secret_vault_ref: &VaultRef,
        token: &str,
        remote_ip: &str,
        timeout_ms: u64,
    ) -> Result<bool, KernelError>;
}
