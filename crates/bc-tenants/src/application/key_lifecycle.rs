use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::Utc;
use kernel_pqc::{
    HybridSigner, PqcJwksDocument, RawSealedParts, SUITE_KEM_768, StandardJwksDocument,
    SuiteStatus, fill_os_random,
};
use kernel_types::{KernelError, TenantId};
use kernel_vault::PqcEnvelopeVault;
use uuid::Uuid;

use crate::domain::models::{SealedSigningKeyRecord, SigningKeyMeta};

/// Seals a `HybridSigner` private seed pair via `X25519 + ML-KEM-768 -> HKDF-SHA3-256 -> AES-256-GCM`
/// bound strictly to `canonical_envelope_aad(tenant_id, key_purpose, kid)` (`AD-02`, `AC-2`).
pub fn seal_tenant_hybrid_signer(
    vault: &PqcEnvelopeVault,
    tenant_id: TenantId,
    key_purpose: &str,
    signer: &HybridSigner,
    status: SuiteStatus,
) -> Result<SealedSigningKeyRecord, KernelError> {
    let mut vk = signer.verifying_key();
    vk.status = status;
    let std_jwk = vk.to_standard_oidc_jwk();
    let pqc_jwk = vk.to_composite_jwk();

    let seed_pair = signer.export_secret_seed_pair();
    let sealed_parts = vault.seal_tenant_record_raw(
        tenant_id,
        key_purpose,
        signer.key_id(),
        seed_pair.as_ref(),
    )?;

    Ok(SealedSigningKeyRecord {
        id: Uuid::now_v7(),
        tenant_id,
        kid: signer.key_id().to_owned(),
        key_purpose: key_purpose.to_owned(),
        suite_id: signer.suite_id().to_owned(),
        kem_envelope_suite: SUITE_KEM_768.to_owned(),
        status,
        ed25519_pub_b64u: Some(pqc_jwk.ed25519_pub_b64u.clone()),
        mldsa65_pub_b64u: Some(pqc_jwk.mldsa65_pub_b64u.clone()),
        slh_dsa_pub_b64u: None,
        public_jwk_classical: Some(std_jwk),
        public_jwk_pqc: pqc_jwk,
        vault_kek_ref: vault.vault_kek_ref().to_owned(),
        kem_encapsulated_key: sealed_parts.kem_encapsulated_key,
        aes_gcm_nonce: sealed_parts.aes_gcm_nonce,
        encrypted_private_material: sealed_parts.encrypted_private_material,
        aad_fingerprint_sha256: sealed_parts.aad_fingerprint_sha256,
        not_before: vk.not_before,
        expires_at: vk.expires_at,
    })
}

/// Unseals a tenant `HybridSigner`, failing closed (`401 UNAUTHORIZED`) if `expected_tenant_id` mismatches AAD.
pub fn unseal_tenant_hybrid_signer(
    vault: &PqcEnvelopeVault,
    expected_tenant_id: TenantId,
    record: &SealedSigningKeyRecord,
) -> Result<HybridSigner, KernelError> {
    let parts = RawSealedParts {
        kem_encapsulated_key: record.kem_encapsulated_key.clone(),
        aes_gcm_nonce: record.aes_gcm_nonce,
        encrypted_private_material: record.encrypted_private_material.clone(),
        aad_fingerprint_sha256: record.aad_fingerprint_sha256.clone(),
    };
    let seed_bytes = vault.unseal_tenant_record_raw(
        expected_tenant_id,
        &record.key_purpose,
        &record.kid,
        &parts,
    )?;
    HybridSigner::from_secret_seed_pair(
        &record.kid,
        seed_bytes.as_slice(),
        record.not_before,
        record.expires_at,
    )
    .map_err(KernelError::from)
}

/// Exports `/.well-known/jwks.json` (`active` + `retiring` keys inside grace window).
#[must_use]
pub fn build_standard_jwks(keys: &[SigningKeyMeta]) -> StandardJwksDocument {
    let now = Utc::now();
    let jwks = keys
        .iter()
        .filter(|k| k.status.is_verifiable() && k.expires_at > now)
        .filter_map(|k| k.public_jwk_classical.clone())
        .collect();
    StandardJwksDocument { keys: jwks }
}

/// Exports `/.well-known/pqc-jwks.json` (`active` + `retiring` composite keys inside grace window).
#[must_use]
pub fn build_pqc_jwks(keys: &[SigningKeyMeta]) -> PqcJwksDocument {
    let now = Utc::now();
    let jwks = keys
        .iter()
        .filter(|k| k.status.is_verifiable() && k.expires_at > now)
        .map(|k| {
            let mut jwk = k.public_jwk_pqc.clone();
            jwk.status = k.status;
            jwk
        })
        .collect();
    PqcJwksDocument::from_composite_jwks(jwks)
}

/// Hashes confidential OAuth 2.1 client secrets via Argon2id PHC string (`19 MiB` fast S2S params).
pub fn hash_client_secret_argon2id(raw_secret: &str) -> Result<String, KernelError> {
    let mut salt_bytes = [0u8; 16];
    fill_os_random(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| KernelError::Internal(format!("argon2 salt encode: {e}")))?;
    let params = Params::new(19_456, 2, 1, None)
        .map_err(|e| KernelError::Internal(format!("argon2 params: {e}")))?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let phc = hasher
        .hash_password(raw_secret.as_bytes(), &salt)
        .map_err(|e| KernelError::Internal(format!("argon2 hash: {e}")))?;
    Ok(phc.to_string())
}

#[must_use]
pub fn verify_client_secret_argon2id(raw_secret: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(raw_secret.as_bytes(), &parsed)
        .is_ok()
}
