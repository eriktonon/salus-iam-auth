use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kernel_types::TenantId;
use serde::{Deserialize, Serialize};

use crate::application::signer::HybridSigner;
use crate::domain::error::PqcError;
use crate::domain::suites::{
    ALG_ED25519_RFC9864, CTX_HYBRID_JWT, SUITE_SIG_HYBRID, SUITE_SIG_MLDSA65_AKP,
    SUITE_SIG_RFC10073,
};

/// RFC 7519 / RFC 9068 header for standard 3-part JWS tokens (`EdDSA`, `Ed25519`, `ML-DSA-65`, `MLDSA65-Ed25519-SHA512`).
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

/// RFC 7800 / RFC 9449 Proof-of-Possession confirmation claim (`cnf.jkt`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtConfirmationClaim {
    pub jkt: String,
}

/// Canonical JWT claims shared across 3-part `EdDSA`/`Ed25519`, 3-part RFC 9964/10073 `AKP`, and 4-part `SovereignHybridPQC` tokens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_use: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<JwtConfirmationClaim>,
}

/// Issues a standard 3-part RFC 7519 `EdDSA` JWT (`typ: "JWT"`).
pub fn sign_eddsa_jwt(signer: &HybridSigner, claims: &JwtClaims) -> Result<String, PqcError> {
    sign_eddsa_jwt_with_typ(signer, claims, "JWT")
}

/// Issues a standard 3-part `EdDSA` JWT with explicit `typ` (`"JWT"` or `"at+jwt"`).
pub fn sign_eddsa_jwt_with_typ(
    signer: &HybridSigner,
    claims: &JwtClaims,
    typ: &str,
) -> Result<String, PqcError> {
    sign_ed25519_jwt_with_alg_and_typ(signer, claims, "EdDSA", typ)
}

/// Issues a 3-part classical Ed25519 JWT supporting both RFC 8037 `"EdDSA"` and RFC 9864 `"Ed25519"` `alg` values.
pub fn sign_ed25519_jwt_with_alg_and_typ(
    signer: &HybridSigner,
    claims: &JwtClaims,
    alg: &str,
    typ: &str,
) -> Result<String, PqcError> {
    if !matches!(alg, "EdDSA" | ALG_ED25519_RFC9864) {
        return Err(PqcError::InvalidInput(format!(
            "unsupported classical Ed25519 alg '{alg}' (expected EdDSA or Ed25519)"
        )));
    }
    if !matches!(typ, "JWT" | "at+jwt") {
        return Err(PqcError::InvalidInput(format!(
            "unsupported JWT typ '{typ}' (expected JWT or at+jwt)"
        )));
    }
    let header = EdDsaJwtHeader {
        alg: alg.to_owned(),
        typ: typ.to_owned(),
        kid: signer.key_id().to_owned(),
    };
    let signing_input = encode_jws_signing_input(&header, claims)?;
    let sig = signer.sign_classical_ed25519(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Issues a standard 3-part RFC 10073 non-separable composite JWS (`alg: "MLDSA65-Ed25519-SHA512"`, `typ: "at+jwt"`, `3373` B sig).
pub fn sign_rfc10073_composite_jws(
    signer: &HybridSigner,
    claims: &JwtClaims,
) -> Result<String, PqcError> {
    let header = EdDsaJwtHeader {
        alg: SUITE_SIG_RFC10073.to_owned(),
        typ: "at+jwt".to_owned(),
        kid: format!("{}#composite", signer.key_id()),
    };
    let signing_input = encode_jws_signing_input(&header, claims)?;
    let sig = signer.sign_rfc10073_composite(signing_input.as_bytes(), b"")?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Issues a standard 3-part RFC 9964 `AKP` JWS (`alg: "ML-DSA-65"`, `typ: "at+jwt"`, `ctx = b""`, `3309` B sig).
pub fn sign_mldsa65_akp_jws(signer: &HybridSigner, claims: &JwtClaims) -> Result<String, PqcError> {
    let header = EdDsaJwtHeader {
        alg: SUITE_SIG_MLDSA65_AKP.to_owned(),
        typ: "at+jwt".to_owned(),
        kid: format!("{}#mldsa65", signer.key_id()),
    };
    let signing_input = encode_jws_signing_input(&header, claims)?;
    let sig = signer.sign_mldsa65_akp(signing_input.as_bytes())?;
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
    let signing_input = encode_jws_signing_input(&header, claims)?;
    let sig = signer.sign_with_context(signing_input.as_bytes(), CTX_HYBRID_JWT)?;
    Ok(format!(
        "{signing_input}.{}.{}",
        sig.classical_b64u(),
        sig.pqc_b64u()
    ))
}

fn encode_jws_signing_input<H: Serialize>(
    header: &H,
    claims: &JwtClaims,
) -> Result<String, PqcError> {
    let hdr_json =
        serde_json::to_vec(header).map_err(|e| PqcError::Signing(format!("hdr json: {e}")))?;
    let claims_json =
        serde_json::to_vec(claims).map_err(|e| PqcError::Signing(format!("claims json: {e}")))?;
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(hdr_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    ))
}
