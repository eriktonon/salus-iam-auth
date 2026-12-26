use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use kernel_pqc::{ALG_ED25519_RFC9864, EdDsaJwtHeader, JwtClaims, StandardJwksDocument};

use crate::domain::options::{SdkVerifyError, TokenVerificationOptions};

/// Offline zero-DB verifier for 3-part RFC 7519 / RFC 8037 `EdDSA` and RFC 9864 `Ed25519` OIDC JWTs (`JWT` or `at+jwt`).
pub fn verify_eddsa_oidc_jwt(
    token: &str,
    jwks: &StandardJwksDocument,
    opts: &TokenVerificationOptions,
) -> Result<JwtClaims, SdkVerifyError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SdkVerifyError::MalformedToken(
            "RFC 7519 EdDSA/Ed25519 JWT must contain exactly 3 dot-separated segments".to_owned(),
        ));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header b64u decode: {e}")))?;
    let header: EdDsaJwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("header json parse: {e}")))?;

    if !matches!(header.alg.as_str(), "EdDSA" | ALG_ED25519_RFC9864)
        || !matches!(header.typ.as_str(), "JWT" | "at+jwt")
    {
        return Err(SdkVerifyError::AlgorithmMismatch(format!(
            "expected alg in [EdDSA, Ed25519] and typ in [JWT, at+jwt], found alg={} typ={}",
            header.alg, header.typ
        )));
    }

    let jwk = jwks
        .keys
        .iter()
        .find(|k| k.kid == header.kid)
        .ok_or_else(|| SdkVerifyError::UnknownKeyId(header.kid.clone()))?;

    if jwk.kty != "OKP"
        || jwk.crv != "Ed25519"
        || !matches!(jwk.alg.as_str(), "EdDSA" | ALG_ED25519_RFC9864)
        || jwk.key_use != "sig"
    {
        return Err(SdkVerifyError::AlgorithmMismatch(
            "JWK must be OKP Ed25519 with use=sig and alg in [EdDSA, Ed25519]".to_owned(),
        ));
    }

    let pub_vec = URL_SAFE_NO_PAD
        .decode(&jwk.x)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("jwk.x decode: {e}")))?;
    let pub_arr: [u8; 32] = pub_vec
        .try_into()
        .map_err(|_| SdkVerifyError::MalformedToken("Ed25519 pubkey must be 32 B".to_owned()))?;
    let vk = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| SdkVerifyError::SignatureInvalid(format!("Ed25519 vk parse: {e}")))?;

    let sig_vec = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("Ed25519 sig decode: {e}")))?;
    let sig_arr: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| SdkVerifyError::SignatureInvalid("Ed25519 sig must be 64 B".to_owned()))?;
    let sig = EdSignature::from_bytes(&sig_arr);

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify_strict(signing_input.as_bytes(), &sig)
        .map_err(|_| SdkVerifyError::SignatureInvalid("Ed25519 strict verify failed".to_owned()))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("claims b64u decode: {e}")))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("claims json parse: {e}")))?;

    opts.validate_claims(&claims)?;
    Ok(claims)
}
