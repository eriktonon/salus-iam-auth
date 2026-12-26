use std::net::IpAddr;

use chrono::{DateTime, Utc};
use kernel_types::TenantId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::models::{ClientCapability, DefenseTier, ProtectedAction};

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
