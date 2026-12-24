use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kernel_pqc::{
    CTX_HYBRID_JWT, HybridJwtHeader, HybridSignature, HybridVerifyingKey, JwtClaims,
    MLDSA65_SIG_LEN, PqcJwksDocument, SUITE_SIG_HYBRID,
};

use crate::domain::options::{SdkVerifyError, TokenVerificationOptions};

/// Offline zero-DB dual-signature verifier for 4-part `Ed25519 + ML-DSA-65` composite tokens (`AD-04`, `AC-3`).
/// Fails closed if EITHER `Ed25519` strict OR `ML-DSA-65` fails, or if key is revoked/expired.
pub fn verify_hybrid_pqc_token(
    token: &str,
    pqc_jwks: &PqcJwksDocument,
    opts: &TokenVerificationOptions,
) -> Result<JwtClaims, SdkVerifyError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 {
        return Err(SdkVerifyError::MalformedToken(
            "SovereignHybridPQC token must contain exactly 4 dot-separated segments".to_owned(),
        ));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header b64u decode: {e}")))?;
    let header: HybridJwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header json parse: {e}")))?;

    if header.alg != SUITE_SIG_HYBRID || header.typ != "SovereignHybridPQC" {
        return Err(SdkVerifyError::AlgorithmMismatch(format!(
            "expected alg={SUITE_SIG_HYBRID} typ=SovereignHybridPQC, found alg={} typ={}",
            header.alg, header.typ
        )));
    }

    let jwk = pqc_jwks
        .keys
        .iter()
        .find(|k| k.kid == header.kid)
        .ok_or_else(|| SdkVerifyError::UnknownKeyId(header.kid.clone()))?;

    if !jwk.status.is_verifiable() || opts.now < jwk.not_before || opts.now >= jwk.expires_at {
        return Err(SdkVerifyError::KeyInactiveOrExpired(header.kid));
    }

    let vk = HybridVerifyingKey::from_composite_jwk(jwk)
        .map_err(|e| SdkVerifyError::MalformedToken(e.to_string()))?;

    let ed_sig_vec = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("ed25519 sig decode: {e}")))?;
    let classical_ed25519: [u8; 64] = ed_sig_vec
        .try_into()
        .map_err(|_| SdkVerifyError::SignatureInvalid("Ed25519 sig must be 64 B".to_owned()))?;

    let pqc_mldsa65 = URL_SAFE_NO_PAD
        .decode(parts[3])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("ML-DSA-65 sig decode: {e}")))?;
    if pqc_mldsa65.len() != MLDSA65_SIG_LEN {
        return Err(SdkVerifyError::SignatureInvalid(format!(
            "ML-DSA-65 sig must be {MLDSA65_SIG_LEN} B"
        )));
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let hybrid_sig = HybridSignature {
        classical_ed25519,
        pqc_mldsa65,
    };
    vk.verify_with_context(signing_input.as_bytes(), CTX_HYBRID_JWT, &hybrid_sig)
        .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("claims b64u decode: {e}")))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("claims json parse: {e}")))?;

    opts.validate_claims(&claims)?;
    Ok(claims)
}
