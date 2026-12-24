use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use kernel_pqc::JwtClaims;
use kernel_types::KernelError;
use thiserror::Error;

/// Fail-closed verification error taxonomy for `iam-pqc-sdk` (always maps to `401 UNAUTHORIZED`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SdkVerifyError {
    #[error("malformed token format: {0}")]
    MalformedToken(String),

    #[error("unsupported or mismatched algorithm/type: {0}")]
    AlgorithmMismatch(String),

    #[error("unknown or untrusted key id '{0}'")]
    UnknownKeyId(String),

    #[error("signing key '{0}' is revoked or outside validity window")]
    KeyInactiveOrExpired(String),

    #[error("cryptographic signature invalid: {0}")]
    SignatureInvalid(String),

    #[error("token expired or not yet valid")]
    TokenExpiredOrPremature,

    #[error("issuer mismatch")]
    IssuerMismatch,

    #[error("audience mismatch")]
    AudienceMismatch,

    #[error("token JTI '{0}' has been revoked")]
    RevokedJti(String),
}

impl From<SdkVerifyError> for KernelError {
    fn from(err: SdkVerifyError) -> Self {
        Self::Unauthorized(err.to_string())
    }
}

/// Offline claim & key validation options for Relying Parties and Zero-Trust S2S consumers.
#[derive(Debug, Clone)]
pub struct TokenVerificationOptions {
    pub expected_issuer: String,
    pub expected_audience: String,
    pub now: DateTime<Utc>,
    pub clock_skew_seconds: i64,
    pub revoked_jtis: BTreeSet<String>,
}

impl TokenVerificationOptions {
    #[must_use]
    pub fn new(
        expected_issuer: impl Into<String>,
        expected_audience: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            expected_issuer: expected_issuer.into(),
            expected_audience: expected_audience.into(),
            now,
            clock_skew_seconds: 30,
            revoked_jtis: BTreeSet::new(),
        }
    }

    pub fn validate_claims(&self, claims: &JwtClaims) -> Result<(), SdkVerifyError> {
        if claims.iss != self.expected_issuer {
            return Err(SdkVerifyError::IssuerMismatch);
        }
        if !claims.aud.iter().any(|a| a == &self.expected_audience) {
            return Err(SdkVerifyError::AudienceMismatch);
        }
        if self.revoked_jtis.contains(&claims.jti) {
            return Err(SdkVerifyError::RevokedJti(claims.jti.clone()));
        }

        let now_ts = self.now.timestamp();
        let skew = self.clock_skew_seconds.clamp(0, 300);
        if now_ts.saturating_sub(skew) >= claims.exp {
            return Err(SdkVerifyError::TokenExpiredOrPremature);
        }
        if now_ts.saturating_add(skew) < claims.nbf {
            return Err(SdkVerifyError::TokenExpiredOrPremature);
        }
        Ok(())
    }
}
