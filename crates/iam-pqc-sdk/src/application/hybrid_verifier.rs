use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kernel_pqc::{
    CTX_HYBRID_JWT, EdDsaJwtHeader, HybridJwtHeader, HybridSignature, HybridVerifyingKey,
    JwtClaims, MLDSA65_SIG_LEN, PqcJwksDocument, SUITE_SIG_HYBRID, SUITE_SIG_MLDSA65_AKP,
    SUITE_SIG_RFC10073, rfc10073_verify, verify_mldsa65_raw,
};

use crate::domain::options::{SdkVerifyError, TokenVerificationOptions};

/// Offline zero-DB PQC access token verifier supporting BOTH:
/// - **3-part** RFC 10073 `"MLDSA65-Ed25519-SHA512"` and RFC 9964 `"ML-DSA-65"` JWS (`pqc_jwks.akp_keys`), and
/// - **4-part** legacy `"Ed25519+ML-DSA-65"` composite tokens (`pqc_jwks.keys`).
pub fn verify_pqc_access_token(
    token: &str,
    pqc_jwks: &PqcJwksDocument,
    opts: &TokenVerificationOptions,
) -> Result<JwtClaims, SdkVerifyError> {
    verify_hybrid_pqc_token(token, pqc_jwks, opts)
}

/// Offline zero-DB verifier for 3-part RFC 10073 / RFC 9964 `AKP` JWS and 4-part `SovereignHybridPQC` tokens.
pub fn verify_hybrid_pqc_token(
    token: &str,
    pqc_jwks: &PqcJwksDocument,
    opts: &TokenVerificationOptions,
) -> Result<JwtClaims, SdkVerifyError> {
    let parts: Vec<&str> = token.split('.').collect();
    match parts.len() {
        3 => verify_3_part_akp_jws(&parts, pqc_jwks, opts),
        4 => verify_4_part_legacy_hybrid(&parts, pqc_jwks, opts),
        _ => Err(SdkVerifyError::MalformedToken(
            "PQC token must contain 3 (RFC 9964/10073 JWS) or 4 (SovereignHybridPQC) segments"
                .to_owned(),
        )),
    }
}

fn verify_3_part_akp_jws(
    parts: &[&str],
    pqc_jwks: &PqcJwksDocument,
    opts: &TokenVerificationOptions,
) -> Result<JwtClaims, SdkVerifyError> {
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header b64u decode: {e}")))?;
    let header: EdDsaJwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header json parse: {e}")))?;

    if !matches!(
        header.alg.as_str(),
        SUITE_SIG_RFC10073 | SUITE_SIG_MLDSA65_AKP
    ) || !matches!(header.typ.as_str(), "at+jwt" | "JWT")
    {
        return Err(SdkVerifyError::AlgorithmMismatch(format!(
            "unsupported 3-part PQC JWS header alg={} typ={}",
            header.alg, header.typ
        )));
    }

    let suffix = if header.alg == SUITE_SIG_RFC10073 {
        "#composite"
    } else {
        "#mldsa65"
    };
    let suffixed_kid = format!("{}{suffix}", header.kid);
    let akp = pqc_jwks
        .akp_keys
        .iter()
        .find(|k| k.alg == header.alg && (k.kid == header.kid || k.kid == suffixed_kid))
        .ok_or_else(|| SdkVerifyError::UnknownKeyId(header.kid.clone()))?;

    if akp.kty != "AKP" || akp.alg != header.alg || akp.key_use != "sig" {
        return Err(SdkVerifyError::AlgorithmMismatch(
            "AKP JWK kty/alg/use mismatch".to_owned(),
        ));
    }
    if !akp.status.is_verifiable() || opts.now < akp.not_before || opts.now >= akp.expires_at {
        return Err(SdkVerifyError::KeyInactiveOrExpired(akp.kid.clone()));
    }

    let pk_bytes = URL_SAFE_NO_PAD
        .decode(&akp.pub_b64u)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("AKP pub b64u decode: {e}")))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("AKP sig b64u decode: {e}")))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    if header.alg == SUITE_SIG_RFC10073 {
        rfc10073_verify(&pk_bytes, signing_input.as_bytes(), b"", &sig_bytes)
            .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))?;
    } else {
        verify_mldsa65_raw(&pk_bytes, signing_input.as_bytes(), b"", &sig_bytes)
            .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))?;
    }

    decode_and_validate_claims(parts[1], opts)
}

fn verify_4_part_legacy_hybrid(
    parts: &[&str],
    pqc_jwks: &PqcJwksDocument,
    opts: &TokenVerificationOptions,
) -> Result<JwtClaims, SdkVerifyError> {
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header b64u decode: {e}")))?;
    let header: HybridJwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header json parse: {e}")))?;

    if header.alg != SUITE_SIG_HYBRID
        || header.typ != "SovereignHybridPQC"
        || header.suite_id != SUITE_SIG_HYBRID
    {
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

    if jwk.kty != "PQC-COMPOSITE" || jwk.alg != SUITE_SIG_HYBRID || jwk.suite_id != header.suite_id
    {
        return Err(SdkVerifyError::AlgorithmMismatch(
            "PqcCompositeJwk kty/alg/suite_id mismatch".to_owned(),
        ));
    }
    if !jwk.status.is_verifiable() || opts.now < jwk.not_before || opts.now >= jwk.expires_at {
        return Err(SdkVerifyError::KeyInactiveOrExpired(header.kid));
    }

    let vk = HybridVerifyingKey::from_composite_jwk(jwk)
        .map_err(|e| SdkVerifyError::MalformedToken(e.to_string()))?;

    let classical_ed25519: [u8; 64] = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("ed25519 sig decode: {e}")))?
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

    decode_and_validate_claims(parts[1], opts)
}

fn decode_and_validate_claims(
    claims_b64u: &str,
    opts: &TokenVerificationOptions,
) -> Result<JwtClaims, SdkVerifyError> {
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64u)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("claims b64u decode: {e}")))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("claims json parse: {e}")))?;
    opts.validate_claims(&claims)?;
    Ok(claims)
}
