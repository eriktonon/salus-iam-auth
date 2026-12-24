use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderValue};
use kernel_pqc::HybridSigner;
use sha2::Sha512;
use subtle::ConstantTimeEq;

use crate::domain::error::HttpGuardError;

pub const SOVEREIGN_HMAC_HEADER: &str = "x-sovereign-signature-256";
pub const SOVEREIGN_PQC_SIG_HEADER: &str = "x-sovereign-pqc-sig";

type HmacSha512 = Hmac<Sha512>;

/// Computes hex-encoded `HMAC-SHA-512` over outbound webhook/SCIM payloads (`AD-09`).
pub fn compute_outbound_hmac_sha512(
    secret: &[u8],
    raw_body: &[u8],
) -> Result<String, HttpGuardError> {
    if secret.len() < 16 {
        return Err(HttpGuardError::ClientBuild(
            "outbound HMAC secret must be >= 16 bytes".to_owned(),
        ));
    }
    let mut mac = HmacSha512::new_from_slice(secret)
        .map_err(|e| HttpGuardError::ClientBuild(format!("HMAC init failed: {e}")))?;
    mac.update(raw_body);
    let tag = mac.finalize().into_bytes();
    Ok(format!("sha512={}", hex::encode(tag)))
}

#[must_use]
pub fn verify_outbound_hmac_sha512(secret: &[u8], raw_body: &[u8], header_val: &str) -> bool {
    let Ok(expected) = compute_outbound_hmac_sha512(secret, raw_body) else {
        return false;
    };
    expected.as_bytes().ct_eq(header_val.as_bytes()).into()
}

/// Attaches `HMAC-SHA-512` and optional `X-Sovereign-PQC-Sig` (`ML-DSA-65`) headers (`AD-09`).
pub fn sign_outbound_headers(
    headers: &mut HeaderMap,
    hmac_secret: &[u8],
    pqc_signer: Option<&HybridSigner>,
    raw_body: &[u8],
) -> Result<(), HttpGuardError> {
    let hmac_val = compute_outbound_hmac_sha512(hmac_secret, raw_body)?;
    let hv = HeaderValue::from_str(&hmac_val)
        .map_err(|e| HttpGuardError::ClientBuild(format!("invalid HMAC header: {e}")))?;
    headers.insert(SOVEREIGN_HMAC_HEADER, hv);

    if let Some(signer) = pqc_signer {
        let pqc_b64u = signer
            .sign_webhook_mldsa65(raw_body)
            .map_err(|e| HttpGuardError::ClientBuild(format!("ML-DSA-65 outbound sign: {e}")))?;
        let pv = HeaderValue::from_str(&pqc_b64u)
            .map_err(|e| HttpGuardError::ClientBuild(format!("invalid PQC sig header: {e}")))?;
        headers.insert(SOVEREIGN_PQC_SIG_HEADER, pv);
    }
    Ok(())
}
