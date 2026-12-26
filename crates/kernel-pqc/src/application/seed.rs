use fips203::traits::{KeyGen, SerDes};
use fips203::{ml_kem_768, ml_kem_1024};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::application::kem::MlKemVariant;
use crate::domain::error::PqcError;

/// Minimum raw master seed length (64 bytes) required for deterministic PQC key derivation.
pub const MIN_PQC_MASTER_SEED_BYTES: usize = 64;
/// Minimum raw input entropy accepted for hex/Vault seed expansion (32 bytes = 256 bits).
pub const MIN_SEED_INPUT_ENTROPY_BYTES: usize = 32;

/// Fills a buffer using the OS CSPRNG (`rand_core::OsRng`).
pub fn fill_os_random(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

/// Parses a hex-encoded PQC master seed (`>= 32` bytes / `>= 64` hex chars) into a 64-byte `Zeroizing` buffer.
pub fn parse_pqc_master_seed_hex(raw_hex: &str) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let cleaned = Zeroizing::new(
        raw_hex
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    let decoded = Zeroizing::new(
        hex::decode(cleaned.as_str())
            .map_err(|e| PqcError::InvalidInput(format!("invalid hex in PQC master seed: {e}")))?,
    );
    if decoded.len() < MIN_SEED_INPUT_ENTROPY_BYTES {
        return Err(PqcError::InvalidInput(format!(
            "PQC master seed hex must decode to at least {MIN_SEED_INPUT_ENTROPY_BYTES} bytes, got {}",
            decoded.len()
        )));
    }
    if decoded.len() >= MIN_PQC_MASTER_SEED_BYTES {
        return Ok(decoded);
    }
    let hkdf = Hkdf::<Sha3_256>::new(Some(b"sovereign-iam-master-expand-v1"), &decoded);
    let mut expanded = Zeroizing::new(vec![0u8; MIN_PQC_MASTER_SEED_BYTES]);
    hkdf.expand(b"master-seed-64b", expanded.as_mut_slice())
        .map_err(|_| PqcError::KeyGeneration("HKDF-SHA3-256 seed expansion failed".to_owned()))?;
    Ok(expanded)
}

/// Derives a deterministic 64-byte PQC master seed from an HTTP KV Vault mount & token (`>= 16` chars).
pub fn derive_master_seed_from_vault_token(
    vault_mount: &str,
    vault_token: &str,
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let trimmed = vault_token.trim();
    if trimmed.len() < 16 {
        return Err(PqcError::InvalidInput(
            "Vault token must be at least 16 characters for KEK derivation".to_owned(),
        ));
    }
    let hkdf = Hkdf::<Sha3_256>::new(Some(vault_mount.trim().as_bytes()), trimmed.as_bytes());
    let mut expanded = Zeroizing::new(vec![0u8; MIN_PQC_MASTER_SEED_BYTES]);
    hkdf.expand(
        b"sovereign-iam-vault-kek-master-v1",
        expanded.as_mut_slice(),
    )
    .map_err(|_| PqcError::KeyGeneration("HKDF-SHA3-256 Vault KEK derivation failed".to_owned()))?;
    Ok(expanded)
}

/// Loads a hex-encoded PQC master seed (`>= 64` bytes) from disk into a `Zeroizing` buffer.
pub fn load_pqc_master_seed(path: &str) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let raw_text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| PqcError::InvalidInput(format!("failed to read PQC seed file: {e}")))?,
    );
    let cleaned = Zeroizing::new(
        raw_text
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    let decoded = Zeroizing::new(
        hex::decode(cleaned.as_str())
            .map_err(|e| PqcError::InvalidInput(format!("invalid hex in PQC seed file: {e}")))?,
    );
    if decoded.len() < MIN_PQC_MASTER_SEED_BYTES {
        return Err(PqcError::InvalidInput(format!(
            "PQC master seed must be at least {MIN_PQC_MASTER_SEED_BYTES} bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

/// Derives a domain-separated 32-byte seed using HKDF-SHA3-256 into `Zeroizing<[u8; 32]>`.
pub fn derive_seed_32(
    salt: &[u8],
    master_seed: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    if master_seed.len() < MIN_SEED_INPUT_ENTROPY_BYTES {
        return Err(PqcError::InvalidInput(format!(
            "PQC seed input must be at least {MIN_SEED_INPUT_ENTROPY_BYTES} bytes, got {}",
            master_seed.len()
        )));
    }
    let hkdf = Hkdf::<Sha3_256>::new(Some(salt), master_seed);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, out.as_mut())
        .map_err(|_| PqcError::KeyGeneration("HKDF-SHA3-256 seed derivation failed".to_owned()))?;
    Ok(out)
}

pub(crate) fn ml_kem_keygen_random(
    variant: MlKemVariant,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), PqcError> {
    match variant {
        MlKemVariant::MlKem768 => {
            let (ek, dk) = ml_kem_768::KG::try_keygen()
                .map_err(|e| PqcError::KeyGeneration(format!("ML-KEM-768 keygen: {e}")))?;
            let dk_bytes = Zeroizing::new(dk.into_bytes());
            Ok((
                ek.into_bytes().to_vec(),
                Zeroizing::new(dk_bytes.as_slice().to_vec()),
            ))
        }
        MlKemVariant::MlKem1024 => {
            let (ek, dk) = ml_kem_1024::KG::try_keygen()
                .map_err(|e| PqcError::KeyGeneration(format!("ML-KEM-1024 keygen: {e}")))?;
            let dk_bytes = Zeroizing::new(dk.into_bytes());
            Ok((
                ek.into_bytes().to_vec(),
                Zeroizing::new(dk_bytes.as_slice().to_vec()),
            ))
        }
    }
}

pub(crate) fn ml_kem_keygen_seeded(
    variant: MlKemVariant,
    d: [u8; 32],
    z: [u8; 32],
) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    match variant {
        MlKemVariant::MlKem768 => {
            let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
            let dk_bytes = Zeroizing::new(dk.into_bytes());
            (
                ek.into_bytes().to_vec(),
                Zeroizing::new(dk_bytes.as_slice().to_vec()),
            )
        }
        MlKemVariant::MlKem1024 => {
            let (ek, dk) = ml_kem_1024::KG::keygen_from_seed(d, z);
            let dk_bytes = Zeroizing::new(dk.into_bytes());
            (
                ek.into_bytes().to_vec(),
                Zeroizing::new(dk_bytes.as_slice().to_vec()),
            )
        }
    }
}
