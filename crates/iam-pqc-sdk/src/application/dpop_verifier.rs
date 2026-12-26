use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use kernel_pqc::{
    ALG_ED25519_RFC9864, DpopJwk, DpopProofClaims, DpopProofHeader, SUITE_SIG_MLDSA65_AKP,
    SUITE_SIG_RFC10073, compute_access_token_hash_s256, compute_jwk_thumbprint_s256,
    rfc10073_verify, verify_mldsa65_raw,
};
use subtle::ConstantTimeEq;

use crate::domain::options::SdkVerifyError;

/// Validated RFC 9449 DPoP proof output returned by `verify_dpop_proof`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDpopProof {
    pub jkt: String,
    pub jti: String,
    pub alg: String,
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub ath: Option<String>,
    pub nonce: Option<String>,
    pub jwk: DpopJwk,
}

/// Canonicalizes an RFC 9449 §4.3 `htu` URI by stripping query (`?...`) and fragment (`#...`),
/// lowercasing scheme and host, and eliding default `:80`/`:443` ports.
pub fn canonicalize_dpop_htu(raw: &str) -> Result<String, SdkVerifyError> {
    let trimmed = raw.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let Some((raw_scheme, rest)) = without_query.split_once("://") else {
        return Err(SdkVerifyError::MalformedToken(
            "DPoP htu must be an absolute HTTP/HTTPS URI".to_owned(),
        ));
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "https" | "http") {
        return Err(SdkVerifyError::MalformedToken(format!(
            "unsupported DPoP htu scheme '{scheme}'"
        )));
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(SdkVerifyError::MalformedToken(
            "invalid DPoP htu authority".to_owned(),
        ));
    }
    let norm_authority = normalize_authority(&scheme, authority);
    Ok(format!("{scheme}://{norm_authority}{path}"))
}

fn normalize_authority(scheme: &str, authority: &str) -> String {
    let lower = authority.to_ascii_lowercase();
    if scheme == "https"
        && let Some(host) = lower.strip_suffix(":443")
    {
        return host.to_owned();
    }
    if scheme == "http"
        && let Some(host) = lower.strip_suffix(":80")
    {
        return host.to_owned();
    }
    lower
}

/// Verifies offline an RFC 9449 Classical (`EdDSA`/`Ed25519`) or Post-Quantum (`ML-DSA-65` / `MLDSA65-Ed25519-SHA512`) DPoP proof.
pub fn verify_dpop_proof(
    raw_dpop_jwt: &str,
    expected_htm: &str,
    expected_htu: &str,
    expected_access_token: Option<&str>,
    expected_cnf_jkt: Option<&str>,
    now: DateTime<Utc>,
    max_skew_secs: i64,
) -> Result<VerifiedDpopProof, SdkVerifyError> {
    let parts: Vec<&str> = raw_dpop_jwt.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(SdkVerifyError::MalformedToken(
            "RFC 9449 DPoP proof must contain 3 non-empty dot-separated segments".to_owned(),
        ));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP header b64u decode: {e}")))?;
    let header: DpopProofHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP header json parse: {e}")))?;
    header
        .jwk
        .validate()
        .map_err(|e| SdkVerifyError::MalformedToken(e.to_string()))?;

    if !header.typ.eq_ignore_ascii_case("dpop+jwt") {
        return Err(SdkVerifyError::AlgorithmMismatch(format!(
            "expected typ=dpop+jwt, found {}",
            header.typ
        )));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP sig b64u decode: {e}")))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verify_dpop_signature(
        &header.alg,
        &header.jwk,
        signing_input.as_bytes(),
        &sig_bytes,
    )?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP claims b64u decode: {e}")))?;
    let claims: DpopProofClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP claims json parse: {e}")))?;

    if claims.jti.trim().is_empty() || claims.jti.len() > 256 {
        return Err(SdkVerifyError::MalformedToken(
            "DPoP jti must be 1..=256 characters".to_owned(),
        ));
    }
    if claims.htm != expected_htm {
        return Err(SdkVerifyError::MalformedToken(format!(
            "DPoP htm mismatch: expected {expected_htm}, found {}",
            claims.htm
        )));
    }

    let canon_claim_htu = canonicalize_dpop_htu(&claims.htu)?;
    let canon_expected_htu = canonicalize_dpop_htu(expected_htu)?;
    if canon_claim_htu != canon_expected_htu {
        return Err(SdkVerifyError::MalformedToken(format!(
            "DPoP htu mismatch: expected {canon_expected_htu}, found {canon_claim_htu}"
        )));
    }

    let skew = max_skew_secs.clamp(1, 300);
    let now_ts = now.timestamp();
    if claims.iat < now_ts.saturating_sub(skew) || claims.iat > now_ts.saturating_add(skew) {
        return Err(SdkVerifyError::TokenExpiredOrPremature);
    }

    if let Some(access_token) = expected_access_token {
        let Some(ref ath_claim) = claims.ath else {
            return Err(SdkVerifyError::SignatureInvalid(
                "missing mandatory DPoP ath claim for access token verification".to_owned(),
            ));
        };
        let expected_ath = compute_access_token_hash_s256(access_token);
        if !bool::from(ath_claim.as_bytes().ct_eq(expected_ath.as_bytes())) {
            return Err(SdkVerifyError::SignatureInvalid(
                "DPoP ath access token hash mismatch".to_owned(),
            ));
        }
    }

    let jkt = compute_jwk_thumbprint_s256(&header.jwk);
    if let Some(exp_jkt) = expected_cnf_jkt
        && !bool::from(jkt.as_bytes().ct_eq(exp_jkt.as_bytes()))
    {
        return Err(SdkVerifyError::SignatureInvalid(
            "DPoP JWK thumbprint mismatches token cnf.jkt".to_owned(),
        ));
    }

    Ok(VerifiedDpopProof {
        jkt,
        jti: claims.jti,
        alg: header.alg,
        htm: claims.htm,
        htu: canon_claim_htu,
        iat: claims.iat,
        ath: claims.ath,
        nonce: claims.nonce,
        jwk: header.jwk,
    })
}

fn verify_dpop_signature(
    header_alg: &str,
    jwk: &DpopJwk,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), SdkVerifyError> {
    match (header_alg, jwk) {
        ("EdDSA" | ALG_ED25519_RFC9864, DpopJwk::Okp { crv, x }) if crv == "Ed25519" => {
            let pub_arr: [u8; 32] = URL_SAFE_NO_PAD
                .decode(x)
                .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP OKP x decode: {e}")))?
                .try_into()
                .map_err(|_| {
                    SdkVerifyError::MalformedToken("DPoP Ed25519 pubkey must be 32 B".to_owned())
                })?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                SdkVerifyError::SignatureInvalid("DPoP Ed25519 sig must be 64 B".to_owned())
            })?;
            let vk = VerifyingKey::from_bytes(&pub_arr)
                .map_err(|e| SdkVerifyError::SignatureInvalid(format!("Ed25519 vk parse: {e}")))?;
            vk.verify_strict(signing_input, &EdSignature::from_bytes(&sig_arr))
                .map_err(|_| {
                    SdkVerifyError::SignatureInvalid("DPoP Ed25519 strict verify failed".to_owned())
                })
        }
        (SUITE_SIG_MLDSA65_AKP, DpopJwk::Akp { alg, pub_b64u }) if alg == SUITE_SIG_MLDSA65_AKP => {
            let pk = URL_SAFE_NO_PAD
                .decode(pub_b64u)
                .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP AKP pub decode: {e}")))?;
            verify_mldsa65_raw(&pk, signing_input, b"", sig_bytes)
                .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))
        }
        (SUITE_SIG_RFC10073, DpopJwk::Akp { alg, pub_b64u }) if alg == SUITE_SIG_RFC10073 => {
            let pk = URL_SAFE_NO_PAD
                .decode(pub_b64u)
                .map_err(|e| SdkVerifyError::MalformedToken(format!("DPoP AKP pub decode: {e}")))?;
            rfc10073_verify(&pk, signing_input, b"", sig_bytes)
                .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))
        }
        _ => Err(SdkVerifyError::AlgorithmMismatch(format!(
            "unsupported or mismatched DPoP header alg '{header_alg}' vs JWK"
        ))),
    }
}
