use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use kernel_pqc::{
    CTX_BOT_ATTEST, HybridSignature, HybridSigner, HybridVerifyingKey, MLDSA65_PUBKEY_LEN,
    MLDSA65_SIG_LEN, SUITE_SIG_HYBRID, SuiteStatus,
};
use kernel_types::{KernelError, TenantId};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::domain::models::{EnrolledDeviceKey, ProtectedAction};

/// Computes `SHA-256` hex thumbprint of a composite `(ed25519_pub_b64u, mldsa65_pub_b64u)` keypair.
#[must_use]
pub fn compute_composite_key_thumbprint(ed25519_pub_b64u: &str, mldsa65_pub_b64u: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sovereign-iam-device-thumbprint-v1|");
    hasher.update(ed25519_pub_b64u.as_bytes());
    hasher.update(b"|");
    hasher.update(mldsa65_pub_b64u.as_bytes());
    hex::encode(hasher.finalize())
}

/// Canonical transcript signed by Tier 1 PQC workstation/client attestation (`AD-05`).
#[must_use]
pub fn build_device_attestation_transcript(
    tenant_id: TenantId,
    challenge_id: Uuid,
    action: ProtectedAction,
    origin: &str,
    nonce_b64u: &str,
    timestamp_unix: i64,
) -> Vec<u8> {
    format!(
        "sovereign-iam-tier1-device-v1|{tenant_id}|{challenge_id}|{}|{origin}|{nonce_b64u}|{timestamp_unix}",
        action.as_str()
    )
    .into_bytes()
}

/// Canonical transcript signed by an enrolled Sovereign Privacy Pass issuer (`Ed25519 + ML-DSA-65`).
#[must_use]
pub fn build_privacy_pass_transcript(
    tenant_id: TenantId,
    issuer_key_id: &str,
    challenge_id: Uuid,
    nonce_b64u: &str,
) -> Vec<u8> {
    format!(
        "sovereign-iam-tier1-privacypass-v1|{tenant_id}|{issuer_key_id}|{challenge_id}|{nonce_b64u}"
    )
    .into_bytes()
}

/// Server/Issuer helper minting an offline Sovereign Privacy Pass signature pair (`(ed25519_b64u, mldsa65_b64u)`).
pub fn issue_privacy_pass_token(
    issuer_signer: &HybridSigner,
    tenant_id: TenantId,
    challenge_id: Uuid,
    nonce_b64u: &str,
) -> Result<(String, String), KernelError> {
    let transcript =
        build_privacy_pass_transcript(tenant_id, issuer_signer.key_id(), challenge_id, nonce_b64u);
    let sig = issuer_signer.sign_with_context(&transcript, CTX_BOT_ATTEST)?;
    Ok((sig.classical_b64u(), sig.pqc_b64u()))
}

/// Verifies Tier 1 Sovereign Offline Device Attestation (`Ed25519 + ML-DSA-65`) in `O(1)` (`< 0.25 ms`, WCAG 2.1 AA).
#[allow(clippy::too_many_arguments)]
pub fn verify_tier1_device_attestation(
    enrolled: &EnrolledDeviceKey,
    tenant_id: TenantId,
    challenge_id: Uuid,
    action: ProtectedAction,
    origin: &str,
    nonce_b64u: &str,
    timestamp_unix: i64,
    ed25519_sig_b64u: &str,
    mldsa65_sig_b64u: &str,
    now: DateTime<Utc>,
) -> Result<(), KernelError> {
    validate_enrolled_key(enrolled, tenant_id, now)?;
    if !matches!(
        enrolled.attestation_kind.as_str(),
        "pqc_device_ed25519_mldsa65" | "pqc_device"
    ) {
        return Err(KernelError::Unauthorized(
            "enrolled key attestation_kind does not match pqc_device proof".to_owned(),
        ));
    }
    if (now.timestamp() - timestamp_unix).abs() > 120 {
        return Err(KernelError::Unauthorized(
            "device attestation timestamp skew exceeded 120s".to_owned(),
        ));
    }

    let transcript = build_device_attestation_transcript(
        tenant_id,
        challenge_id,
        action,
        origin,
        nonce_b64u,
        timestamp_unix,
    );
    verify_enrolled_dual_signature(
        enrolled,
        &transcript,
        ed25519_sig_b64u,
        mldsa65_sig_b64u,
        now,
    )
}

/// Verifies a pre-issued Tier 1 Privacy Pass token against an enrolled composite issuer key in `O(1)`.
pub fn verify_tier1_privacy_pass(
    issuer_key: &EnrolledDeviceKey,
    tenant_id: TenantId,
    challenge_id: Uuid,
    nonce_b64u: &str,
    ed25519_sig_b64u: &str,
    mldsa65_sig_b64u: &str,
    now: DateTime<Utc>,
) -> Result<(), KernelError> {
    validate_enrolled_key(issuer_key, tenant_id, now)?;
    if !matches!(
        issuer_key.attestation_kind.as_str(),
        "privacy_pass_rfc9578_issuer" | "privacy_pass_issuer"
    ) {
        return Err(KernelError::Unauthorized(
            "enrolled key attestation_kind does not match privacy_pass_issuer proof".to_owned(),
        ));
    }
    let transcript =
        build_privacy_pass_transcript(tenant_id, &issuer_key.key_id, challenge_id, nonce_b64u);
    verify_enrolled_dual_signature(
        issuer_key,
        &transcript,
        ed25519_sig_b64u,
        mldsa65_sig_b64u,
        now,
    )
}

fn validate_enrolled_key(
    key: &EnrolledDeviceKey,
    tenant_id: TenantId,
    now: DateTime<Utc>,
) -> Result<(), KernelError> {
    if !key.active || key.tenant_id != tenant_id {
        return Err(KernelError::Unauthorized(
            "device/issuer key inactive or cross-tenant".to_owned(),
        ));
    }
    if let Some(exp) = key.expires_at
        && now >= exp
    {
        return Err(KernelError::Unauthorized(
            "device/issuer key expired".to_owned(),
        ));
    }
    Ok(())
}

fn verify_enrolled_dual_signature(
    enrolled: &EnrolledDeviceKey,
    transcript: &[u8],
    ed_sig_b64u: &str,
    pqc_sig_b64u: &str,
    now: DateTime<Utc>,
) -> Result<(), KernelError> {
    let ed_pub_vec = URL_SAFE_NO_PAD
        .decode(&enrolled.ed25519_pub_b64u)
        .map_err(|_| KernelError::Unauthorized("invalid enrolled Ed25519 pubkey".to_owned()))?;
    let ed25519_pub: [u8; 32] = ed_pub_vec
        .try_into()
        .map_err(|_| KernelError::Unauthorized("Ed25519 pubkey must be 32 B".to_owned()))?;

    let mldsa65_pub = URL_SAFE_NO_PAD
        .decode(&enrolled.mldsa65_pub_b64u)
        .map_err(|_| KernelError::Unauthorized("invalid enrolled ML-DSA-65 pubkey".to_owned()))?;
    if mldsa65_pub.len() != MLDSA65_PUBKEY_LEN {
        return Err(KernelError::Unauthorized(
            "ML-DSA-65 pubkey size invalid".to_owned(),
        ));
    }

    let ed_sig_vec = URL_SAFE_NO_PAD
        .decode(ed_sig_b64u)
        .map_err(|_| KernelError::Unauthorized("invalid Ed25519 sig b64u".to_owned()))?;
    let classical_ed25519: [u8; 64] = ed_sig_vec
        .try_into()
        .map_err(|_| KernelError::Unauthorized("Ed25519 sig must be 64 B".to_owned()))?;

    let pqc_mldsa65 = URL_SAFE_NO_PAD
        .decode(pqc_sig_b64u)
        .map_err(|_| KernelError::Unauthorized("invalid ML-DSA-65 sig b64u".to_owned()))?;
    if pqc_mldsa65.len() != MLDSA65_SIG_LEN {
        return Err(KernelError::Unauthorized(
            "ML-DSA-65 sig size invalid".to_owned(),
        ));
    }

    let vk = HybridVerifyingKey {
        key_id: enrolled.key_id.clone(),
        suite_id: SUITE_SIG_HYBRID.to_owned(),
        ed25519_pub,
        composite_ed25519_pub: ed25519_pub,
        mldsa65_pub,
        status: SuiteStatus::Active,
        not_before: now,
        expires_at: now,
    };
    vk.verify_with_context(
        transcript,
        CTX_BOT_ATTEST,
        &HybridSignature {
            classical_ed25519,
            pqc_mldsa65,
        },
    )
    .map_err(KernelError::from)
}
