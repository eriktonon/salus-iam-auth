use std::net::IpAddr;

use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, VaultRef};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseMode {
    SovereignLanOffline,
    AdaptiveWanTier2Fallback,
    StrictWanFailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedAction {
    AuthnLogin,
    AuthnRegister,
    FederationExchange,
    PasswordRecovery,
}

impl ProtectedAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthnLogin => "authn_login",
            Self::AuthnRegister => "authn_register",
            Self::FederationExchange => "federation_exchange",
            Self::PasswordRecovery => "password_recovery",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "authn_login" => Ok(Self::AuthnLogin),
            "authn_register" => Ok(Self::AuthnRegister),
            "federation_exchange" => Ok(Self::FederationExchange),
            "password_recovery" => Ok(Self::PasswordRecovery),
            _ => Err(KernelError::validation_field(
                "action",
                "unsupported action",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseTier {
    Tier0Nonce,
    Tier1OfflineAttest,
    Tier2ExternalOpt,
}

impl DefenseTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0Nonce => "tier0_nonce",
            Self::Tier1OfflineAttest => "tier1_offline_attest",
            Self::Tier2ExternalOpt => "tier2_external_opt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCapability {
    HmacNonceV1,
    PqcDeviceAttestV1,
    WebauthnPasskeyV1,
    PrivacyPassV1,
    ExternalTier2V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonceKind {
    Tier0HmacNonce,
    Tier1PqcDeviceAttest,
    Tier1PrivacyPass,
    Tier2ExternalTicket,
    BotAttestationJti,
}

impl NonceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0HmacNonce => "tier0_hmac_nonce",
            Self::Tier1PqcDeviceAttest => "tier1_pqc_device_attest",
            Self::Tier1PrivacyPass => "tier1_privacy_pass",
            Self::Tier2ExternalTicket => "tier2_external_ticket",
            Self::BotAttestationJti => "bot_attestation_jti",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalVerifierKind {
    None,
    CloudflareTurnstile,
    HcaptchaEnterprise,
    CustomHttpVerifier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WanOutageFallback {
    FallbackToTier1,
    FailClosed,
}

/// Per-tenant 3-Tier BotDefense risk policy (`V3__defense_nonces_and_attestations.sql`).
#[derive(Debug, Clone)]
pub struct TenantRiskPolicy {
    pub tenant_id: TenantId,
    pub defense_mode: DefenseMode,
    pub tier0_ip_rps_limit: u32,
    pub tier0_identifier_burst_limit: u32,
    pub tier0_window_seconds: u64,
    pub tier1_elevation_score: u8,
    pub tier2_elevation_score: u8,
    pub require_pqc_tls_signal: bool,
    pub attestation_ttl_seconds: u16,
    pub external_verifier_kind: ExternalVerifierKind,
    pub external_secret_vault_ref: Option<VaultRef>,
    pub external_timeout_ms: u16,
    pub circuit_breaker_failure_threshold: u8,
    pub wan_outage_fallback: WanOutageFallback,
}

impl TenantRiskPolicy {
    #[must_use]
    pub fn sovereign_default(tenant_id: TenantId) -> Self {
        Self {
            tenant_id,
            defense_mode: DefenseMode::SovereignLanOffline,
            tier0_ip_rps_limit: 20,
            tier0_identifier_burst_limit: 5,
            tier0_window_seconds: 60,
            tier1_elevation_score: 30,
            tier2_elevation_score: 75,
            require_pqc_tls_signal: true,
            attestation_ttl_seconds: 120,
            external_verifier_kind: ExternalVerifierKind::None,
            external_secret_vault_ref: None,
            external_timeout_ms: 1500,
            circuit_breaker_failure_threshold: 3,
            wan_outage_fallback: WanOutageFallback::FallbackToTier1,
        }
    }

    #[must_use]
    pub fn clamped_attestation_ttl_secs(&self) -> i64 {
        i64::from(self.attestation_ttl_seconds.clamp(15, 120))
    }

    #[must_use]
    pub fn clamped_external_timeout_ms(&self) -> u64 {
        u64::from(self.external_timeout_ms.clamp(200, 1500))
    }
}

#[derive(Debug, Clone)]
pub struct DefenseRequestContext {
    pub tenant_id: TenantId,
    pub tenant_slug: String,
    pub action: ProtectedAction,
    pub client_ip: IpAddr,
    pub identifier_sha256: Option<String>,
    pub tls_pqc_negotiated: bool,
    pub origin: String,
    pub attestation_header: Option<String>,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenseVerdict {
    AllowTier0 {
        risk_score: u8,
    },
    AllowAttested {
        tier: DefenseTier,
        jti: Uuid,
    },
    RequireElevation {
        required_tier: DefenseTier,
        risk_score: u8,
    },
}

#[derive(Debug, Clone)]
pub struct IssueChallengeInput {
    pub tenant_id: TenantId,
    pub tenant_slug: String,
    pub action: ProtectedAction,
    pub client_ip: IpAddr,
    pub identifier_sha256: Option<String>,
    pub tls_pqc_negotiated: bool,
    pub origin: String,
    pub client_capabilities: Vec<ClientCapability>,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedChallenge {
    pub challenge_id: Uuid,
    pub required_tier: DefenseTier,
    pub nonce_b64u: String,
    pub hmac_tag_b64u: String,
    pub accessible_instructions: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum DefenseProof {
    HmacNonceV1 {
        nonce_b64u: String,
        hmac_tag_b64u: String,
    },
    PqcDeviceAttestV1 {
        nonce_b64u: String,
        hmac_tag_b64u: String,
        timestamp_unix: i64,
        device_ed25519_pub_b64u: String,
        device_mldsa65_pub_b64u: String,
        ed25519_sig_b64u: String,
        mldsa65_sig_b64u: String,
    },
    PrivacyPassV1 {
        nonce_b64u: String,
        hmac_tag_b64u: String,
        issuer_key_id: String,
        token_ed25519_sig_b64u: String,
        token_mldsa65_sig_b64u: String,
    },
    ExternalTier2V1 {
        nonce_b64u: String,
        hmac_tag_b64u: String,
        external_verifier_token: String,
    },
}

#[derive(Debug, Clone)]
pub struct VerifyProofInput {
    pub tenant_id: TenantId,
    pub tenant_slug: String,
    pub challenge_id: Uuid,
    pub action: ProtectedAction,
    pub origin: String,
    pub client_ip: IpAddr,
    pub tls_pqc_negotiated: bool,
    pub proof: DefenseProof,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedAttestation {
    pub attestation_token: String,
    pub verified_tier: String,
    pub single_use: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotAttestationTicket {
    pub jti: Uuid,
    pub tenant_id: TenantId,
    pub action: ProtectedAction,
    pub verified_tier: DefenseTier,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct EnrolledDeviceKey {
    pub tenant_id: TenantId,
    pub key_id: String,
    pub attestation_kind: String,
    pub ed25519_pub_b64u: String,
    pub mldsa65_pub_b64u: String,
    pub thumbprint_sha256: String,
    pub active: bool,
    pub expires_at: Option<DateTime<Utc>>,
}
