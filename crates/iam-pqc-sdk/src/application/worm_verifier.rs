use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kernel_pqc::{
    CTX_WORM_ANCHOR, HybridSignature, HybridVerifyingKey, PqcCompositeJwk, SUITE_ANCHOR_SLH,
    WormAnchorReceipt, WormAnchorSigner,
};
use kernel_types::TenantId;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::domain::options::SdkVerifyError;

/// Portable WORM Merkle batch anchor proof dual-signed with `Ed25519+ML-DSA-65` and `SLH-DSA-SHAKE-128f`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WormBatchAnchorProof {
    pub tenant_id: TenantId,
    pub first_seq: i64,
    pub last_seq: i64,
    pub event_count: i32,
    pub first_event_sha3_256: String,
    pub last_event_sha3_256: String,
    pub prev_anchor_merkle_root: String,
    pub merkle_root_sha3_256: String,
    pub hybrid_sig_key_id: String,
    pub ed25519_sig_b64u: String,
    pub mldsa65_sig_b64u: String,
    pub slh_dsa_key_id: String,
    pub slh_dsa_pub_b64u: String,
    pub slh_dsa_sig_b64u: String,
}

/// Builds the canonical deterministic transcript signed by both `HybridSigner` and `WormAnchorSigner` (`AD-10`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_canonical_worm_batch_transcript(
    tenant_id: TenantId,
    first_seq: i64,
    last_seq: i64,
    event_count: i32,
    first_event_sha3_256: &str,
    last_event_sha3_256: &str,
    prev_anchor_merkle_root: &str,
    merkle_root_sha3_256: &str,
) -> Vec<u8> {
    format!(
        "sovereign-iam-worm-batch-v1|{tenant_id}|{first_seq}|{last_seq}|{event_count}|\
         {first_event_sha3_256}|{last_event_sha3_256}|{prev_anchor_merkle_root}|{merkle_root_sha3_256}"
    )
    .into_bytes()
}

/// Verifies offline a `WormAnchorReceipt` pinned against a trusted `expected_slh_dsa_pub_b64u` (`CWE-347` / `F-05` fix).
pub fn verify_worm_payload_receipt_pinned(
    payload: &[u8],
    receipt: &WormAnchorReceipt,
    expected_slh_dsa_pub_b64u: &str,
) -> Result<(), SdkVerifyError> {
    if receipt.suite_id != SUITE_ANCHOR_SLH {
        return Err(SdkVerifyError::AlgorithmMismatch(format!(
            "expected WORM receipt suite_id={SUITE_ANCHOR_SLH}, found {}",
            receipt.suite_id
        )));
    }
    if !bool::from(
        receipt
            .slh_dsa_pub_b64u
            .as_bytes()
            .ct_eq(expected_slh_dsa_pub_b64u.as_bytes()),
    ) {
        return Err(SdkVerifyError::UnknownKeyId(receipt.key_id.clone()));
    }
    let pub_bytes = URL_SAFE_NO_PAD
        .decode(expected_slh_dsa_pub_b64u)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("slh-dsa pub decode: {e}")))?;
    WormAnchorSigner::verify_receipt(&pub_bytes, payload, receipt)
        .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))
}

/// Verifies offline a standalone `WormAnchorReceipt` (`BLAKE3 + SHA3-256 + SLH-DSA-SHAKE-128f`).
/// Prefer `verify_worm_payload_receipt_pinned` whenever an out-of-band pinned root public key is available.
#[deprecated(
    since = "1.1.0",
    note = "Use verify_worm_payload_receipt_pinned to enforce SLH-DSA key pinning (CWE-347)"
)]
pub fn verify_worm_payload_receipt(
    payload: &[u8],
    receipt: &WormAnchorReceipt,
) -> Result<(), SdkVerifyError> {
    verify_worm_payload_receipt_pinned(payload, receipt, &receipt.slh_dsa_pub_b64u)
}

/// Verifies offline BOTH `Ed25519 + ML-DSA-65` AND `SLH-DSA-SHAKE-128f` signatures on a WORM Merkle batch.
pub fn verify_worm_batch_anchor_proof(
    proof: &WormBatchAnchorProof,
    hybrid_jwk: &PqcCompositeJwk,
    expected_slh_dsa_pub_b64u: &str,
) -> Result<(), SdkVerifyError> {
    if proof.hybrid_sig_key_id != hybrid_jwk.kid {
        return Err(SdkVerifyError::UnknownKeyId(
            proof.hybrid_sig_key_id.clone(),
        ));
    }
    if !hybrid_jwk.status.is_verifiable() {
        return Err(SdkVerifyError::KeyInactiveOrExpired(hybrid_jwk.kid.clone()));
    }
    if !bool::from(
        proof
            .slh_dsa_pub_b64u
            .as_bytes()
            .ct_eq(expected_slh_dsa_pub_b64u.as_bytes()),
    ) {
        return Err(SdkVerifyError::UnknownKeyId(proof.slh_dsa_key_id.clone()));
    }

    let transcript = build_canonical_worm_batch_transcript(
        proof.tenant_id,
        proof.first_seq,
        proof.last_seq,
        proof.event_count,
        &proof.first_event_sha3_256,
        &proof.last_event_sha3_256,
        &proof.prev_anchor_merkle_root,
        &proof.merkle_root_sha3_256,
    );

    let ed_vec = URL_SAFE_NO_PAD
        .decode(&proof.ed25519_sig_b64u)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("ed25519 sig decode: {e}")))?;
    let classical_ed25519: [u8; 64] = ed_vec
        .try_into()
        .map_err(|_| SdkVerifyError::SignatureInvalid("Ed25519 sig must be 64 B".to_owned()))?;
    let pqc_mldsa65 = URL_SAFE_NO_PAD
        .decode(&proof.mldsa65_sig_b64u)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("ML-DSA-65 sig decode: {e}")))?;

    let hybrid_vk = HybridVerifyingKey::from_composite_jwk(hybrid_jwk)
        .map_err(|e| SdkVerifyError::MalformedToken(e.to_string()))?;
    hybrid_vk
        .verify_with_context(
            &transcript,
            CTX_WORM_ANCHOR,
            &HybridSignature {
                classical_ed25519,
                pqc_mldsa65,
            },
        )
        .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))?;

    let slh_pub = URL_SAFE_NO_PAD
        .decode(expected_slh_dsa_pub_b64u)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("SLH-DSA pub decode: {e}")))?;
    let slh_sig = URL_SAFE_NO_PAD
        .decode(&proof.slh_dsa_sig_b64u)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("SLH-DSA sig decode: {e}")))?;

    WormAnchorSigner::verify_raw_transcript(&slh_pub, &transcript, &slh_sig)
        .map_err(|e| SdkVerifyError::SignatureInvalid(e.to_string()))
}
