use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const SUITE_TLS_HYBRID: &str = "X25519MLKEM768";
pub const SUITE_KEM_768: &str = "X25519+ML-KEM-768+AES-256-GCM";
pub const SUITE_KEM_1024: &str = "X25519+ML-KEM-1024+AES-256-GCM";
pub const SUITE_SIG_HYBRID: &str = "Ed25519+ML-DSA-65";
pub const SUITE_SIG_EDDSA: &str = "EdDSA-Ed25519";
pub const SUITE_ANCHOR_SLH: &str = "SLH-DSA-SHAKE-128f";
pub const DALEK_VERSION: &str = "3.0.0";

/// Explicit FIPS 204 / 205 domain separation contexts (`AD-02`).
pub const CTX_HYBRID_JWT: &[u8] = b"sovereign-iam-hybrid-jwt-v1";
pub const CTX_WEBHOOK_SIG: &[u8] = b"sovereign-iam-webhook-v1";
pub const CTX_BOT_ATTEST: &[u8] = b"sovereign-iam-bot-attest-v1";
pub const CTX_WORM_ANCHOR: &[u8] = b"sovereign-iam-worm-anchor-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiteStatus {
    Next,
    Active,
    Retiring,
    Revoked,
}

impl SuiteStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Next => "next",
            Self::Active => "active",
            Self::Retiring => "retiring",
            Self::Revoked => "revoked",
        }
    }

    #[must_use]
    pub const fn is_verifiable(self) -> bool {
        matches!(self, Self::Active | Self::Retiring)
    }
}

/// RFC 7517 / RFC 8037 `OKP` (`Ed25519` / `EdDSA`) JWK for standard OIDC Relying Parties (`AD-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardOidcJwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub x: String,
}

/// `/.well-known/jwks.json` response document (`openapi-v1.yaml#/components/schemas/StandardJwksResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardJwksDocument {
    pub keys: Vec<StandardOidcJwk>,
}

/// Composite `Ed25519 + ML-DSA-65` JWK (`openapi-v1.yaml#/components/schemas/PqcJwksResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcCompositeJwk {
    pub kid: String,
    pub kty: String,
    pub alg: String,
    pub suite_id: String,
    pub status: SuiteStatus,
    pub ed25519_pub_b64u: String,
    pub mldsa65_pub_b64u: String,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// `/.well-known/pqc-jwks.json` response document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcJwksDocument {
    pub keys: Vec<PqcCompositeJwk>,
}

/// `GET /api/v1/pqc/posture` response (`openapi-v1.yaml#/components/schemas/PqcPostureResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcPostureResponse {
    pub tls_group: String,
    pub kem_suite: String,
    pub hybrid_sig_suite: String,
    pub worm_anchor_suite: String,
    pub dalek_version: String,
    pub pqc_kat_verified: bool,
}

/// Crypto-agility registry tracking active PQC suites and key identifiers.
#[derive(Debug, Clone)]
pub struct CryptoSuiteRegistry {
    pub active_tls_key_id: String,
    pub active_kem_key_id: String,
    pub active_signing_key_id: String,
    pub active_anchor_key_id: String,
    pub strict_pqc_mode: bool,
}

impl CryptoSuiteRegistry {
    #[must_use]
    pub fn sovereign_default(strict_pqc_mode: bool) -> Self {
        Self {
            active_tls_key_id: "sovereign-iam-tls-2026-01".to_owned(),
            active_kem_key_id: "sovereign-iam-kem-2026-01".to_owned(),
            active_signing_key_id: "sovereign-iam-sig-2026-01".to_owned(),
            active_anchor_key_id: "sovereign-iam-slh-2026-01".to_owned(),
            strict_pqc_mode,
        }
    }

    #[must_use]
    pub fn active_suite_names(&self) -> Vec<String> {
        vec![
            SUITE_TLS_HYBRID.to_owned(),
            "X25519+ML-KEM-768".to_owned(),
            SUITE_SIG_HYBRID.to_owned(),
            SUITE_ANCHOR_SLH.to_owned(),
        ]
    }

    #[must_use]
    pub fn posture(&self, pqc_kat_verified: bool) -> PqcPostureResponse {
        PqcPostureResponse {
            tls_group: SUITE_TLS_HYBRID.to_owned(),
            kem_suite: "X25519+ML-KEM-768".to_owned(),
            hybrid_sig_suite: SUITE_SIG_HYBRID.to_owned(),
            worm_anchor_suite: SUITE_ANCHOR_SLH.to_owned(),
            dalek_version: DALEK_VERSION.to_owned(),
            pqc_kat_verified,
        }
    }
}
