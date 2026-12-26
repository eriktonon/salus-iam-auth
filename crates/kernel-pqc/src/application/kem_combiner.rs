use fips203::traits::{Decaps, Encaps, SerDes};
use fips203::{ml_kem_768, ml_kem_1024};
use hkdf::Hkdf;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::application::kem::{
    MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM1024_CT_LEN, MLKEM1024_DK_LEN,
    MLKEM1024_EK_LEN, MlKemVariant,
};
use crate::domain::error::PqcError;

/// Legacy `V1` Hybrid KEM KDF combiner (`HKDF-SHA3-256` with `info = b"sovereign-iam-hkem-v1" || eph_pub || recipient_pub`).
pub fn derive_hybrid_key_v1(
    suite_id: &[u8],
    x25519_ss: &[u8; 32],
    ml_kem_ss: &[u8; 32],
    eph_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(ml_kem_ss);

    let hkdf = Hkdf::<Sha3_256>::new(Some(suite_id), ikm.as_ref());
    let mut info = Vec::with_capacity(21 + 64);
    info.extend_from_slice(b"sovereign-iam-hkem-v1");
    info.extend_from_slice(eph_pub);
    info.extend_from_slice(recipient_pub);

    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, out.as_mut())
        .map_err(|_| PqcError::Encapsulation("HKDF-SHA3-256 v1 expand failed".to_owned()))?;
    Ok(out)
}

/// Computes the NIST SP 800-227 `MAL-BIND` transcript digest:
/// `SHA3-256(len_u16(key_id) || key_id || eph_pub || recipient_x25519_pub || SHA3-256(ml_kem_ek) || SHA3-256(ml_kem_ct))`.
pub fn compute_mal_bind_transcript(
    key_id: &str,
    eph_pub: &[u8; 32],
    recipient_x25519_pub: &[u8; 32],
    ml_kem_ek: &[u8],
    ml_kem_ct: &[u8],
) -> Result<[u8; 32], PqcError> {
    let kid_bytes = key_id.as_bytes();
    let kid_len = u16::try_from(kid_bytes.len())
        .map_err(|_| PqcError::InvalidInput("KEM key_id exceeds u16 length limit".to_owned()))?;

    let mut hasher = Sha3_256::new();
    hasher.update(kid_len.to_be_bytes());
    hasher.update(kid_bytes);
    hasher.update(eph_pub);
    hasher.update(recipient_x25519_pub);
    hasher.update(Sha3_256::digest(ml_kem_ek));
    hasher.update(Sha3_256::digest(ml_kem_ct));
    Ok(hasher.finalize().into())
}

/// NIST SP 800-227 `MAL-BIND` `V2` Hybrid KEM KDF combiner (`info = b"sovereign-iam-hkem-v2|" || transcript_hash`).
#[allow(clippy::too_many_arguments)]
pub fn derive_hybrid_key_v2(
    suite_id: &[u8],
    key_id: &str,
    x25519_ss: &[u8; 32],
    ml_kem_ss: &[u8; 32],
    eph_pub: &[u8; 32],
    recipient_x25519_pub: &[u8; 32],
    ml_kem_ek: &[u8],
    ml_kem_ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let transcript_hash =
        compute_mal_bind_transcript(key_id, eph_pub, recipient_x25519_pub, ml_kem_ek, ml_kem_ct)?;

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(ml_kem_ss);

    let hkdf = Hkdf::<Sha3_256>::new(Some(suite_id), ikm.as_ref());
    let mut info = [0u8; 22 + 32];
    info[..22].copy_from_slice(b"sovereign-iam-hkem-v2|");
    info[22..].copy_from_slice(&transcript_hash);

    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, out.as_mut())
        .map_err(|_| PqcError::Encapsulation("HKDF-SHA3-256 v2 expand failed".to_owned()))?;
    Ok(out)
}

pub(crate) fn encaps_ml_kem(
    variant: MlKemVariant,
    ek_bytes: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), PqcError> {
    match variant {
        MlKemVariant::MlKem768 => {
            let ek_arr: [u8; MLKEM768_EK_LEN] = ek_bytes
                .try_into()
                .map_err(|_| PqcError::InvalidInput("ML-KEM-768 ek must be 1184 B".to_owned()))?;
            let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
                .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-768 ek parse: {e}")))?;
            let (ssk, ct) = ek
                .try_encaps()
                .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-768 encaps: {e}")))?;
            Ok((Zeroizing::new(ssk.into_bytes()), ct.into_bytes().to_vec()))
        }
        MlKemVariant::MlKem1024 => {
            let ek_arr: [u8; MLKEM1024_EK_LEN] = ek_bytes
                .try_into()
                .map_err(|_| PqcError::InvalidInput("ML-KEM-1024 ek must be 1568 B".to_owned()))?;
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
                .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-1024 ek parse: {e}")))?;
            let (ssk, ct) = ek
                .try_encaps()
                .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-1024 encaps: {e}")))?;
            Ok((Zeroizing::new(ssk.into_bytes()), ct.into_bytes().to_vec()))
        }
    }
}

pub(crate) fn decaps_ml_kem(
    variant: MlKemVariant,
    dk_bytes: &[u8],
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    match variant {
        MlKemVariant::MlKem768 => {
            let dk_arr =
                Zeroizing::new(<[u8; MLKEM768_DK_LEN]>::try_from(dk_bytes).map_err(|_| {
                    PqcError::Decapsulation("invalid ML-KEM-768 dk length".to_owned())
                })?);
            let ct_arr: [u8; MLKEM768_CT_LEN] = ct_bytes
                .try_into()
                .map_err(|_| PqcError::InvalidInput("ML-KEM-768 ct must be 1088 B".to_owned()))?;
            let dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_arr)
                .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-768 dk parse: {e}")))?;
            let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
                .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-768 ct parse: {e}")))?;
            let ssk = dk
                .try_decaps(&ct)
                .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-768 decaps: {e}")))?;
            Ok(Zeroizing::new(ssk.into_bytes()))
        }
        MlKemVariant::MlKem1024 => {
            let dk_arr =
                Zeroizing::new(<[u8; MLKEM1024_DK_LEN]>::try_from(dk_bytes).map_err(|_| {
                    PqcError::Decapsulation("invalid ML-KEM-1024 dk length".to_owned())
                })?);
            let ct_arr: [u8; MLKEM1024_CT_LEN] = ct_bytes
                .try_into()
                .map_err(|_| PqcError::InvalidInput("ML-KEM-1024 ct must be 1568 B".to_owned()))?;
            let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr)
                .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-1024 dk parse: {e}")))?;
            let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
                .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-1024 ct parse: {e}")))?;
            let ssk = dk
                .try_decaps(&ct)
                .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-1024 decaps: {e}")))?;
            Ok(Zeroizing::new(ssk.into_bytes()))
        }
    }
}
