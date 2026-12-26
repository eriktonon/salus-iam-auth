use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::error::PqcError;

pub const SUITE_TLS_HYBRID: &str = "X25519MLKEM768";
pub const SUITE_KEM_768: &str = "X25519+ML-KEM-768+AES-256-GCM";
pub const SUITE_KEM_1024: &str = "X25519+ML-KEM-1024+AES-256-GCM";
pub const SUITE_KEM_XWING: &str = "X-Wing";
pub const SUITE_SIG_HYBRID: &str = "Ed25519+ML-DSA-65";
pub const SUITE_SIG_RFC10073: &str = "MLDSA65-Ed25519-SHA512";
pub const SUITE_SIG_MLDSA65_AKP: &str = "ML-DSA-65";
pub const SUITE_SIG_EDDSA: &str = "EdDSA-Ed25519";
pub const ALG_ED25519_RFC9864: &str = "Ed25519";
pub const OID_MLDSA65_ED25519_SHA512: &str = "1.3.6.1.5.5.7.6.48";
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

/// RFC 7517 / RFC 8037 / RFC 9864 `OKP` (`Ed25519`) JWK for standard OIDC Relying Parties (`AD-04`).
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardJwksDocument {
    pub keys: Vec<StandardOidcJwk>,
}

/// RFC 9964 Algorithm Key Pair (`AKP`) JWK (`ML-DSA-65` and RFC 10073 `MLDSA65-Ed25519-SHA512`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AkpJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    #[serde(rename = "pub")]
    pub pub_b64u: String,
    pub status: SuiteStatus,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite_ed25519_pub_b64u: Option<String>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl PqcCompositeJwk {
    /// Derives RFC 9964 `AKP` JWK entries (`#mldsa65` 1952 B and `#composite` 1984 B) from this composite JWK.
    pub fn to_akp_jwks(&self) -> Result<Vec<AkpJwk>, PqcError> {
        let mldsa = URL_SAFE_NO_PAD
            .decode(&self.mldsa65_pub_b64u)
            .map_err(|e| PqcError::InvalidInput(format!("invalid mldsa65_pub_b64u: {e}")))?;
        let comp_ed_b64u = self
            .composite_ed25519_pub_b64u
            .as_deref()
            .unwrap_or(&self.ed25519_pub_b64u);
        let comp_ed = URL_SAFE_NO_PAD
            .decode(comp_ed_b64u)
            .map_err(|e| PqcError::InvalidInput(format!("invalid composite ed25519 b64u: {e}")))?;
        if mldsa.len() != 1952 || comp_ed.len() != 32 {
            return Err(PqcError::InvalidInput(
                "composite JWK public key sizes must be 1952 B (ML-DSA-65) and 32 B (Ed25519)"
                    .to_owned(),
            ));
        }
        let mut comp_pk = Vec::with_capacity(1984);
        comp_pk.extend_from_slice(&mldsa);
        comp_pk.extend_from_slice(&comp_ed);

        Ok(vec![
            AkpJwk {
                kty: "AKP".to_owned(),
                alg: SUITE_SIG_MLDSA65_AKP.to_owned(),
                key_use: "sig".to_owned(),
                kid: format!("{}#mldsa65", self.kid),
                pub_b64u: self.mldsa65_pub_b64u.clone(),
                status: self.status,
                not_before: self.not_before,
                expires_at: self.expires_at,
            },
            AkpJwk {
                kty: "AKP".to_owned(),
                alg: SUITE_SIG_RFC10073.to_owned(),
                key_use: "sig".to_owned(),
                kid: format!("{}#composite", self.kid),
                pub_b64u: URL_SAFE_NO_PAD.encode(comp_pk),
                status: self.status,
                not_before: self.not_before,
                expires_at: self.expires_at,
            },
        ])
    }
}

/// `/.well-known/pqc-jwks.json` response document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcJwksDocument {
    pub keys: Vec<PqcCompositeJwk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub akp_keys: Vec<AkpJwk>,
}

impl PqcJwksDocument {
    /// Builds a `PqcJwksDocument` while automatically populating RFC 9964 `akp_keys` (`#mldsa65` & `#composite`)
    /// for all active/retiring keys.
    #[must_use]
    pub fn from_composite_jwks(keys: Vec<PqcCompositeJwk>) -> Self {
        let mut akp_keys = Vec::with_capacity(keys.len().saturating_mul(2));
        for k in &keys {
            if k.status.is_verifiable()
                && let Ok(mut entries) = k.to_akp_jwks()
            {
                akp_keys.append(&mut entries);
            }
        }
        Self { keys, akp_keys }
    }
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
            SUITE_KEM_XWING.to_owned(),
            SUITE_SIG_HYBRID.to_owned(),
            SUITE_SIG_RFC10073.to_owned(),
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
