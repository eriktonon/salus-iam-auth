use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kernel_types::TenantId;
use serde::{Deserialize, Serialize};

use crate::application::signer::HybridSigner;
use crate::domain::error::PqcError;
use crate::domain::suites::{CTX_HYBRID_JWT, SUITE_SIG_HYBRID};

/// RFC 7519 header for standard 3-part `EdDSA` OIDC tokens (`AD-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdDsaJwtHeader {
    pub alg: String,
    pub typ: String,
    pub kid: String,
}

/// Header for 4-part `Ed25519 + ML-DSA-65` composite PQC tokens (`AD-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridJwtHeader {
    pub alg: String,
    pub typ: String,
    pub kid: String,
    pub suite_id: String,
}

/// Canonical JWT claims shared across 3-part `EdDSA` OIDC and 4-part `SovereignHybridPQC` tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub exp: i64,
    pub nbf: i64,
    pub iat: i64,
    pub jti: String,
    pub tenant_id: TenantId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
}

/// Issues a standard 3-part RFC 7519 `EdDSA` JWT (`b64u(hdr).b64u(claims).b64u(ed25519)`).
pub fn sign_eddsa_jwt(signer: &HybridSigner, claims: &JwtClaims) -> Result<String, PqcError> {
    let header = EdDsaJwtHeader {
        alg: "EdDSA".to_owned(),
        typ: "JWT".to_owned(),
        kid: signer.key_id().to_owned(),
    };
    let hdr_json =
        serde_json::to_vec(&header).map_err(|e| PqcError::Signing(format!("hdr json: {e}")))?;
    let claims_json =
        serde_json::to_vec(claims).map_err(|e| PqcError::Signing(format!("claims json: {e}")))?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(hdr_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let sig = signer.sign_classical_ed25519(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Issues a 4-part composite PQC token (`b64u(hdr).b64u(claims).b64u(ed25519).b64u(mldsa65)`).
pub fn sign_hybrid_pqc_token(
    signer: &HybridSigner,
    claims: &JwtClaims,
) -> Result<String, PqcError> {
    let header = HybridJwtHeader {
        alg: SUITE_SIG_HYBRID.to_owned(),
        typ: "SovereignHybridPQC".to_owned(),
        kid: signer.key_id().to_owned(),
        suite_id: signer.suite_id().to_owned(),
    };
    let hdr_json =
        serde_json::to_vec(&header).map_err(|e| PqcError::Signing(format!("hdr json: {e}")))?;
    let claims_json =
        serde_json::to_vec(claims).map_err(|e| PqcError::Signing(format!("claims json: {e}")))?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(hdr_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let sig = signer.sign_with_context(signing_input.as_bytes(), CTX_HYBRID_JWT)?;
    Ok(format!(
        "{signing_input}.{}.{}",
        sig.classical_b64u(),
        sig.pqc_b64u()
    ))
}
