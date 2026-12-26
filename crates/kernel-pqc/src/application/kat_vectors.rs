use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips203::{ml_kem_768, ml_kem_1024};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

use crate::application::kem::{
    MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN,
};
use crate::application::xwing::{XWING_CT_LEN, XWING_PK_LEN, XWingKeyPair};
use crate::domain::error::PqcError;

/// Pinned SHA3-256 Known-Answer Test (KAT) digests for deterministic NIST FIPS 203/204/205,
/// CFRG X-Wing (`draft-connolly-cfrg-xwing-kem-11`), and RFC 10073 (`id-MLDSA65-Ed25519-SHA512`) self-tests.
pub const KAT_MLKEM768_EK_SHA3_256: [u8; 32] = [
    0x44, 0x32, 0xc6, 0x06, 0xc4, 0x48, 0x68, 0x0d, 0xcb, 0x06, 0xef, 0x66, 0xd6, 0x89, 0x4b, 0x01,
    0x1a, 0x65, 0xfd, 0xc1, 0x50, 0x9e, 0x95, 0x92, 0xcd, 0x3c, 0xa6, 0x6d, 0x4f, 0x69, 0xf9, 0xa1,
];

pub const KAT_MLKEM768_CT_SS_SHA3_256: [u8; 32] = [
    0x95, 0xd9, 0x78, 0x3f, 0x12, 0xa1, 0xb2, 0xa6, 0x16, 0xea, 0x50, 0xb0, 0x83, 0x4c, 0x78, 0x4d,
    0xe9, 0xbc, 0xae, 0xb0, 0xe7, 0x1c, 0x07, 0x21, 0xaa, 0x2c, 0x6b, 0xf1, 0x32, 0x40, 0xcc, 0xe4,
];

pub const KAT_MLKEM768_IMPLICIT_REJECT_SS_SHA3_256: [u8; 32] = [
    0x99, 0x58, 0x6d, 0x1b, 0x49, 0x88, 0x38, 0x68, 0x10, 0x02, 0xd6, 0xce, 0x80, 0x97, 0xc6, 0x93,
    0x78, 0x64, 0xb5, 0x5e, 0x9a, 0x54, 0xf8, 0x97, 0x53, 0xda, 0xe5, 0x67, 0x95, 0x78, 0x25, 0xd5,
];

pub const KAT_MLKEM1024_EK_SHA3_256: [u8; 32] = [
    0x72, 0x3a, 0x17, 0xd3, 0x14, 0xc8, 0xfb, 0xae, 0x88, 0xba, 0x58, 0xb4, 0x04, 0x6a, 0xac, 0xfb,
    0x38, 0x19, 0x6d, 0x8a, 0x79, 0xd4, 0xb0, 0x22, 0x96, 0x21, 0x1b, 0xeb, 0x15, 0x0a, 0x97, 0xb8,
];

pub const KAT_MLKEM1024_CT_SS_SHA3_256: [u8; 32] = [
    0xac, 0xb6, 0xac, 0xfe, 0x5d, 0xa3, 0x1b, 0xf2, 0x0b, 0xff, 0x4b, 0x43, 0xa5, 0x49, 0xc9, 0xef,
    0xcf, 0x6f, 0x0b, 0x89, 0x13, 0x44, 0xee, 0xd8, 0x8a, 0x4b, 0x0c, 0xb8, 0x4e, 0xd5, 0x2a, 0x60,
];

pub const KAT_MLDSA65_PK_SHA3_256: [u8; 32] = [
    0x8d, 0xad, 0x35, 0x37, 0x88, 0xc5, 0x79, 0xde, 0xfc, 0xbd, 0x3c, 0x9c, 0x1c, 0x45, 0x72, 0x83,
    0x5f, 0x79, 0x20, 0x93, 0xfd, 0x45, 0x3c, 0x85, 0x61, 0xcf, 0x02, 0xfb, 0xe2, 0x91, 0x52, 0x59,
];

pub const KAT_MLDSA65_SIG_SHA3_256: [u8; 32] = [
    0x69, 0xf1, 0x2d, 0xe4, 0x20, 0xfc, 0x29, 0xda, 0x99, 0xe0, 0x63, 0x5e, 0x35, 0x93, 0xfd, 0xb0,
    0x6c, 0xd9, 0x3a, 0xe3, 0x1b, 0x8e, 0x90, 0x6c, 0xa3, 0x9a, 0x82, 0xa8, 0xe4, 0x1b, 0xd7, 0x94,
];

pub const KAT_SLHDSA_SHAKE128F_PK_SHA3_256: [u8; 32] = [
    0x0a, 0x8d, 0xd0, 0xd5, 0x45, 0x38, 0xcb, 0xb5, 0x3d, 0xf9, 0x59, 0x0e, 0xa9, 0x6b, 0x20, 0x67,
    0xfe, 0x59, 0xdf, 0x9c, 0x22, 0x74, 0x32, 0x44, 0x03, 0xcc, 0x22, 0xaf, 0xaa, 0xbb, 0xf4, 0x16,
];

pub const KAT_SLHDSA_SHAKE128F_SIG_SHA3_256: [u8; 32] = [
    0x95, 0x11, 0x38, 0xe3, 0xf6, 0x8e, 0x35, 0x90, 0xe4, 0xdb, 0x71, 0x0f, 0x3d, 0x2f, 0x12, 0x3b,
    0xbd, 0x8c, 0xeb, 0x3c, 0x5a, 0x1d, 0x0a, 0x02, 0xb2, 0x6a, 0xb5, 0xb0, 0x9f, 0x14, 0xa0, 0x0e,
];

pub const KAT_XWING_PK_SHA3_256: [u8; 32] = [
    0x92, 0xda, 0x95, 0xa8, 0x4c, 0xb1, 0x6c, 0x30, 0xd0, 0x41, 0xbb, 0x83, 0x4a, 0xcf, 0x12, 0xc4,
    0x40, 0x55, 0xf6, 0xb5, 0x79, 0xf2, 0xe2, 0xa5, 0x39, 0x9f, 0x31, 0xdf, 0xef, 0xec, 0x84, 0x84,
];

pub const KAT_XWING_CT_SS_SHA3_256: [u8; 32] = [
    0xe5, 0x74, 0x9b, 0xe3, 0xb3, 0xb1, 0xd4, 0x80, 0xba, 0x15, 0x54, 0x01, 0x44, 0xe0, 0x12, 0xe6,
    0x81, 0xc7, 0xae, 0x7a, 0xa3, 0xeb, 0x32, 0xad, 0xcf, 0xfb, 0xec, 0x5b, 0xb0, 0x1c, 0xb4, 0xd3,
];

pub const KAT_RFC10073_PK_SHA3_256: [u8; 32] = [
    0xfe, 0xf0, 0xa5, 0x55, 0x45, 0x6c, 0x1a, 0xb1, 0xf1, 0xdb, 0xa1, 0x03, 0xe2, 0x06, 0x1d, 0xa2,
    0x43, 0x90, 0xa1, 0x6a, 0x4e, 0x50, 0x57, 0x07, 0x57, 0xb7, 0x14, 0xe6, 0x47, 0xa1, 0xc1, 0x8c,
];

pub const KAT_RFC10073_SIG_SHA3_256: [u8; 32] = [
    0xff, 0x28, 0xa3, 0x50, 0xba, 0x76, 0x76, 0xb2, 0xbd, 0x73, 0x5d, 0x02, 0xdb, 0x82, 0x74, 0x26,
    0xca, 0x74, 0x85, 0x5e, 0xc7, 0x44, 0x07, 0x62, 0x8b, 0x4e, 0xec, 0xf2, 0x7f, 0x68, 0x54, 0x9c,
];

pub(crate) fn assert_kat_sha3(
    label: &str,
    data: &[u8],
    expected: &[u8; 32],
) -> Result<(), PqcError> {
    let digest: [u8; 32] = Sha3_256::digest(data).into();
    if !bool::from(digest.ct_eq(expected)) {
        return Err(PqcError::KatFailure(format!("{label} KAT digest mismatch")));
    }
    Ok(())
}

pub(crate) fn verify_fips203_ml_kem_768_kat(corrupt_ct: bool) -> Result<(), PqcError> {
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x42u8; 32], [0x24u8; 32]);
    let ek_bytes = ek.into_bytes();
    let dk_bytes = dk.into_bytes();
    if ek_bytes.len() != MLKEM768_EK_LEN || dk_bytes.len() != MLKEM768_DK_LEN {
        return Err(PqcError::KatFailure("ML-KEM-768 key size mismatch".into()));
    }
    assert_kat_sha3("ML-KEM-768 ek", &ek_bytes, &KAT_MLKEM768_EK_SHA3_256)?;

    let ek_parsed = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 ek parse: {e}")))?;
    let dk_parsed = ml_kem_768::DecapsKey::try_from_bytes(dk_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 dk parse: {e}")))?;

    let (ss_enc, ct) = ek_parsed.encaps_from_seed(&[0xA5u8; 32]);
    let mut ct_bytes = ct.into_bytes();
    if ct_bytes.len() != MLKEM768_CT_LEN {
        return Err(PqcError::KatFailure("ML-KEM-768 ct size mismatch".into()));
    }
    let ss_enc_bytes = ss_enc.into_bytes();
    let mut ct_ss = Vec::with_capacity(MLKEM768_CT_LEN + 32);
    ct_ss.extend_from_slice(&ct_bytes);
    ct_ss.extend_from_slice(&ss_enc_bytes);
    assert_kat_sha3("ML-KEM-768 ct||ss", &ct_ss, &KAT_MLKEM768_CT_SS_SHA3_256)?;

    if corrupt_ct {
        ct_bytes[0] ^= 0x01;
    }
    let ct_parsed = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 ct parse: {e}")))?;
    let ss_dec_bytes = dk_parsed
        .try_decaps(&ct_parsed)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 decaps: {e}")))?
        .into_bytes();
    if !bool::from(ss_enc_bytes.ct_eq(&ss_dec_bytes)) {
        return Err(PqcError::KatFailure(
            "ML-KEM-768 shared secret mismatch".into(),
        ));
    }

    let mut bad_ct_bytes = ct_bytes;
    bad_ct_bytes[0] ^= 0xFF;
    let bad_ct = ml_kem_768::CipherText::try_from_bytes(bad_ct_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 bad ct parse: {e}")))?;
    let ss_bad_bytes = dk_parsed
        .try_decaps(&bad_ct)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 bad decaps: {e}")))?
        .into_bytes();
    if bool::from(ss_bad_bytes.ct_eq(&ss_dec_bytes)) {
        return Err(PqcError::KatFailure(
            "ML-KEM-768 implicit rejection failed".into(),
        ));
    }
    assert_kat_sha3(
        "ML-KEM-768 implicit rejection ss",
        &ss_bad_bytes,
        &KAT_MLKEM768_IMPLICIT_REJECT_SS_SHA3_256,
    )
}

pub(crate) fn verify_fips203_ml_kem_1024_kat() -> Result<(), PqcError> {
    let (ek, dk) = ml_kem_1024::KG::keygen_from_seed([0x11u8; 32], [0x22u8; 32]);
    let ek_bytes = ek.into_bytes();
    if ek_bytes.len() != MLKEM1024_EK_LEN {
        return Err(PqcError::KatFailure("ML-KEM-1024 ek size mismatch".into()));
    }
    assert_kat_sha3("ML-KEM-1024 ek", &ek_bytes, &KAT_MLKEM1024_EK_SHA3_256)?;
    let ek_parsed = ml_kem_1024::EncapsKey::try_from_bytes(ek_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-1024 ek parse: {e}")))?;
    let (ss_enc, ct) = ek_parsed.encaps_from_seed(&[0x33u8; 32]);
    let ct_bytes = ct.clone().into_bytes();
    if ct_bytes.len() != MLKEM1024_CT_LEN {
        return Err(PqcError::KatFailure("ML-KEM-1024 ct size mismatch".into()));
    }
    let ss_enc_bytes = ss_enc.into_bytes();
    let mut ct_ss = Vec::with_capacity(MLKEM1024_CT_LEN + 32);
    ct_ss.extend_from_slice(&ct_bytes);
    ct_ss.extend_from_slice(&ss_enc_bytes);
    assert_kat_sha3("ML-KEM-1024 ct||ss", &ct_ss, &KAT_MLKEM1024_CT_SS_SHA3_256)?;

    let ss_dec = dk
        .try_decaps(&ct)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-1024 decaps: {e}")))?
        .into_bytes();
    if !bool::from(ss_enc_bytes.ct_eq(&ss_dec)) {
        return Err(PqcError::KatFailure(
            "ML-KEM-1024 shared secret mismatch".into(),
        ));
    }
    Ok(())
}

pub(crate) fn verify_xwing_kat(corrupt_ct: bool) -> Result<(), PqcError> {
    let kp = XWingKeyPair::from_seed("kat-xwing-01", &[0x61u8; 32]);
    let pk_bytes = kp.public_key_bytes();
    if pk_bytes.len() != XWING_PK_LEN {
        return Err(PqcError::KatFailure("X-Wing pk size mismatch".into()));
    }
    assert_kat_sha3("X-Wing pk", &pk_bytes, &KAT_XWING_PK_SHA3_256)?;

    let (ss_enc, mut ct_bytes) = XWingKeyPair::encapsulate_deterministic(&pk_bytes, &[0x62u8; 64])?;
    if ct_bytes.len() != XWING_CT_LEN {
        return Err(PqcError::KatFailure("X-Wing ct size mismatch".into()));
    }
    if corrupt_ct {
        ct_bytes[0] ^= 0x01;
    }
    let mut ct_ss = Vec::with_capacity(XWING_CT_LEN + 32);
    ct_ss.extend_from_slice(&ct_bytes);
    ct_ss.extend_from_slice(ss_enc.as_ref());
    assert_kat_sha3("X-Wing ct||ss", &ct_ss, &KAT_XWING_CT_SS_SHA3_256)?;

    let ss_dec = kp
        .decapsulate(&ct_bytes)
        .map_err(|e| PqcError::KatFailure(format!("X-Wing decaps: {e}")))?;
    if !bool::from(ss_enc.as_ref().ct_eq(ss_dec.as_ref())) {
        return Err(PqcError::KatFailure("X-Wing shared secret mismatch".into()));
    }
    Ok(())
}
