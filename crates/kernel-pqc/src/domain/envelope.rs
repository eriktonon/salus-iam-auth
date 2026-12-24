use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kernel_types::TenantId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::application::kem::{HybridKem, HybridKemKeyPair, HybridKemPublicKey};
use crate::application::seed::fill_os_random;
use crate::domain::error::PqcError;

pub const ENVELOPE_VERSION_V1: u8 = 1;
pub const AES_GCM_NONCE_LEN: usize = 12;
pub const X25519_PUB_LEN: usize = 32;

/// Canonical length-prefixed AAD binding `tenant_id || purpose || record_id` (`AD-02`).
#[must_use]
pub fn canonical_envelope_aad(tenant_id: TenantId, purpose: &str, record_id: &str) -> Vec<u8> {
    let tid = tenant_id.to_string();
    let mut aad = Vec::with_capacity(32 + tid.len() + purpose.len() + record_id.len());
    aad.extend_from_slice(b"sovereign-iam-aad-v1|");
    aad.extend_from_slice(&(tid.len() as u16).to_be_bytes());
    aad.extend_from_slice(tid.as_bytes());
    aad.extend_from_slice(&(purpose.len() as u16).to_be_bytes());
    aad.extend_from_slice(purpose.as_bytes());
    aad.extend_from_slice(&(record_id.len() as u16).to_be_bytes());
    aad.extend_from_slice(record_id.as_bytes());
    aad
}

/// Raw binary components matching `tenants.signing_keys` BYTEA columns (`V2__tenants_and_signing_keys.sql`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSealedParts {
    pub kem_encapsulated_key: Vec<u8>,
    pub aes_gcm_nonce: [u8; AES_GCM_NONCE_LEN],
    pub encrypted_private_material: Vec<u8>,
    pub aad_fingerprint_sha256: String,
}

/// Self-describing hybrid PQC sealed envelope (`X25519 + ML-KEM-768/1024 -> HKDF-SHA3-256 -> AES-256-GCM`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcSealedEnvelope {
    pub version: u8,
    pub suite_id: String,
    pub key_id: String,
    pub x25519_ephemeral_pub_b64: String,
    pub ml_kem_ciphertext_b64: String,
    pub nonce_b64: String,
    pub aad_sha256: String,
    pub ciphertext_b64: String,
}

impl PqcSealedEnvelope {
    pub fn seal_raw_parts(
        recipient: &HybridKemPublicKey,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<RawSealedParts, PqcError> {
        if aad.is_empty() {
            return Err(PqcError::InvalidInput(
                "AAD must be non-empty for PQC envelope sealing".to_owned(),
            ));
        }

        let encaps = HybridKem::encapsulate(recipient)?;
        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        fill_os_random(&mut nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(encaps.shared_key.as_ref())
            .map_err(|e| PqcError::DecryptionFailed(e.to_string()))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let encrypted_private_material = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| PqcError::DecryptionFailed(format!("AES-256-GCM seal failed: {e}")))?;

        let mut kem_encapsulated_key =
            Vec::with_capacity(X25519_PUB_LEN + encaps.ml_kem_ciphertext.len());
        kem_encapsulated_key.extend_from_slice(&encaps.x25519_ephemeral_pub);
        kem_encapsulated_key.extend_from_slice(&encaps.ml_kem_ciphertext);

        Ok(RawSealedParts {
            kem_encapsulated_key,
            aes_gcm_nonce: nonce_bytes,
            encrypted_private_material,
            aad_fingerprint_sha256: hex::encode(Sha256::digest(aad)),
        })
    }

    pub fn unseal_raw_parts(
        keypair: &HybridKemKeyPair,
        parts: &RawSealedParts,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        if aad.is_empty() {
            return Err(PqcError::InvalidInput(
                "AAD must be non-empty for PQC envelope unseal".to_owned(),
            ));
        }
        let expected_aad_hash = hex::encode(Sha256::digest(aad));
        if parts.aad_fingerprint_sha256 != expected_aad_hash {
            return Err(PqcError::DecryptionFailed(
                "AAD fingerprint mismatch (cross-tenant or cross-purpose rejection)".to_owned(),
            ));
        }
        if parts.kem_encapsulated_key.len() <= X25519_PUB_LEN {
            return Err(PqcError::InvalidInput(
                "encapsulated key payload too short".to_owned(),
            ));
        }
        let (x25519_slice, ml_kem_ct) = parts.kem_encapsulated_key.split_at(X25519_PUB_LEN);
        let x25519_arr: [u8; X25519_PUB_LEN] = x25519_slice
            .try_into()
            .map_err(|_| PqcError::InvalidInput("invalid x25519 ephemeral slice".to_owned()))?;

        let shared_key = HybridKem::decapsulate(keypair, &x25519_arr, ml_kem_ct)?;
        let cipher = Aes256Gcm::new_from_slice(shared_key.as_ref())
            .map_err(|e| PqcError::DecryptionFailed(e.to_string()))?;
        let nonce = Nonce::from_slice(&parts.aes_gcm_nonce);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &parts.encrypted_private_material,
                    aad,
                },
            )
            .map_err(|_| {
                PqcError::DecryptionFailed(
                    "AES-256-GCM authentication or AAD verification failed".to_owned(),
                )
            })?;
        Ok(Zeroizing::new(plaintext))
    }

    pub fn seal(
        recipient: &HybridKemPublicKey,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self, PqcError> {
        let parts = Self::seal_raw_parts(recipient, plaintext, aad)?;
        let (x25519_slice, ml_kem_ct) = parts.kem_encapsulated_key.split_at(X25519_PUB_LEN);
        Ok(Self {
            version: ENVELOPE_VERSION_V1,
            suite_id: recipient.variant.suite_id().to_owned(),
            key_id: recipient.key_id.clone(),
            x25519_ephemeral_pub_b64: STANDARD.encode(x25519_slice),
            ml_kem_ciphertext_b64: STANDARD.encode(ml_kem_ct),
            nonce_b64: STANDARD.encode(parts.aes_gcm_nonce),
            aad_sha256: parts.aad_fingerprint_sha256,
            ciphertext_b64: STANDARD.encode(parts.encrypted_private_material),
        })
    }

    pub fn unseal(
        &self,
        keypair: &HybridKemKeyPair,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        if self.version != ENVELOPE_VERSION_V1 {
            return Err(PqcError::InvalidInput(format!(
                "unsupported envelope version: {}",
                self.version
            )));
        }
        if self.key_id != keypair.key_id() || self.suite_id != keypair.variant().suite_id() {
            return Err(PqcError::Decapsulation(
                "envelope key_id or suite_id mismatch".to_owned(),
            ));
        }

        let x25519_bytes = STANDARD
            .decode(&self.x25519_ephemeral_pub_b64)
            .map_err(|e| PqcError::InvalidInput(format!("invalid x25519 pub b64: {e}")))?;
        if x25519_bytes.len() != X25519_PUB_LEN {
            return Err(PqcError::InvalidInput(
                "x25519 ephemeral public key must be 32 bytes".to_owned(),
            ));
        }
        let ml_kem_ct = STANDARD
            .decode(&self.ml_kem_ciphertext_b64)
            .map_err(|e| PqcError::InvalidInput(format!("invalid ml-kem ct b64: {e}")))?;
        let nonce_vec = STANDARD
            .decode(&self.nonce_b64)
            .map_err(|e| PqcError::InvalidInput(format!("invalid nonce b64: {e}")))?;
        let aes_gcm_nonce: [u8; AES_GCM_NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| PqcError::InvalidInput("AES-GCM nonce must be 12 bytes".to_owned()))?;
        let encrypted_private_material = STANDARD
            .decode(&self.ciphertext_b64)
            .map_err(|e| PqcError::InvalidInput(format!("invalid ciphertext b64: {e}")))?;

        let mut kem_encapsulated_key = Vec::with_capacity(X25519_PUB_LEN + ml_kem_ct.len());
        kem_encapsulated_key.extend_from_slice(&x25519_bytes);
        kem_encapsulated_key.extend_from_slice(&ml_kem_ct);

        let parts = RawSealedParts {
            kem_encapsulated_key,
            aes_gcm_nonce,
            encrypted_private_material,
            aad_fingerprint_sha256: self.aad_sha256.clone(),
        };
        Self::unseal_raw_parts(keypair, &parts, aad)
    }
}
