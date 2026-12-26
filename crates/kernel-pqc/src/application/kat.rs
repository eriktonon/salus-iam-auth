use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::{DateTime, Utc};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier,
};
use kernel_types::TenantId;
use rustls::NamedGroup;
use serde::{Deserialize, Serialize};
use slh_dsa::{Shake128f, SigningKey as SlhSigningKey};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::adapters::tls::build_pqc_crypto_provider;
use crate::application::anchor::{SLH_DSA_SHAKE_128F_PK_LEN, SLH_DSA_SHAKE_128F_SIG_LEN};
use crate::application::kat_vectors::{
    KAT_MLDSA65_PK_SHA3_256, KAT_MLDSA65_SIG_SHA3_256, KAT_RFC10073_PK_SHA3_256,
    KAT_RFC10073_SIG_SHA3_256, KAT_SLHDSA_SHAKE128F_PK_SHA3_256, KAT_SLHDSA_SHAKE128F_SIG_SHA3_256,
    assert_kat_sha3, verify_fips203_ml_kem_768_kat, verify_fips203_ml_kem_1024_kat,
    verify_xwing_kat,
};
use crate::application::kem::{HybridKemKeyPair, MlKemVariant};
use crate::application::kem_combiner::derive_hybrid_key_v2;
use crate::application::rfc10073::{
    RFC10073_COMPOSITE_PK_LEN, RFC10073_COMPOSITE_SIG_LEN, rfc10073_verify,
};
use crate::application::signer::{HybridSigner, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN};
use crate::domain::envelope::canonical_envelope_aad;
use crate::domain::error::PqcError;
use crate::domain::suites::SUITE_KEM_768;

/// Optional fault-injection probe used exclusively in test suites to verify fail-closed KAT abort (`AC-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KatFaultInjection {
    CorruptMlKem768Ciphertext,
    CorruptMlDsa65Signature,
    CorruptSlhDsaSignature,
    CorruptXWingCiphertext,
    CorruptRfc10073Signature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KatReport {
    pub verified: bool,
    pub verified_at: DateTime<Utc>,
    pub fips203_ml_kem_768_ok: bool,
    pub fips203_ml_kem_1024_ok: bool,
    pub fips204_ml_dsa_65_ok: bool,
    pub fips205_slh_dsa_shake_128f_ok: bool,
    pub xwing_kem_ok: bool,
    pub rfc10073_composite_sig_ok: bool,
    pub hybrid_envelope_ok: bool,
    pub tls_x25519mlkem768_ok: bool,
}

/// Executes mandatory fail-closed deterministic NIST ACVP / KAT self-tests with zero OS-random calls.
pub fn verify_nist_kats() -> Result<KatReport, PqcError> {
    verify_nist_kats_with_probe(None)
}

pub fn verify_nist_kats_with_probe(
    fault: Option<KatFaultInjection>,
) -> Result<KatReport, PqcError> {
    verify_fips203_ml_kem_768_kat(fault == Some(KatFaultInjection::CorruptMlKem768Ciphertext))?;
    verify_fips203_ml_kem_1024_kat()?;
    verify_fips204_ml_dsa_65_kat(fault == Some(KatFaultInjection::CorruptMlDsa65Signature))?;
    verify_fips205_slh_dsa_kat(fault == Some(KatFaultInjection::CorruptSlhDsaSignature))?;
    verify_xwing_kat(fault == Some(KatFaultInjection::CorruptXWingCiphertext))?;
    verify_rfc10073_kat(fault == Some(KatFaultInjection::CorruptRfc10073Signature))?;
    verify_hybrid_envelope_kat()?;
    verify_tls_pqc_provider_kat()?;

    Ok(KatReport {
        verified: true,
        verified_at: Utc::now(),
        fips203_ml_kem_768_ok: true,
        fips203_ml_kem_1024_ok: true,
        fips204_ml_dsa_65_ok: true,
        fips205_slh_dsa_shake_128f_ok: true,
        xwing_kem_ok: true,
        rfc10073_composite_sig_ok: true,
        hybrid_envelope_ok: true,
        tls_x25519mlkem768_ok: true,
    })
}

fn verify_fips204_ml_dsa_65_kat(corrupt_sig: bool) -> Result<(), PqcError> {
    let msg = b"sovereign-iam-fips204-ml-dsa-65-kat-v1";
    let ctx = b"sovereign-iam-kat";

    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x5Au8; 32]);
    let pk_bytes = pk.into_bytes();
    if pk_bytes.len() != MLDSA65_PUBKEY_LEN {
        return Err(PqcError::KatFailure("ML-DSA-65 pk size mismatch".into()));
    }
    assert_kat_sha3("ML-DSA-65 pk", &pk_bytes, &KAT_MLDSA65_PK_SHA3_256)?;
    let pk_parsed = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-DSA-65 pk parse: {e}")))?;
    let mut sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, ctx)
        .map_err(|e| PqcError::KatFailure(format!("ML-DSA-65 sign: {e}")))?;
    if sig.len() != MLDSA65_SIG_LEN {
        return Err(PqcError::KatFailure("ML-DSA-65 sig size mismatch".into()));
    }
    if corrupt_sig {
        sig[0] ^= 0x01;
    }
    assert_kat_sha3("ML-DSA-65 sig", &sig, &KAT_MLDSA65_SIG_SHA3_256)?;
    if !pk_parsed.verify(msg, &sig, ctx) {
        return Err(PqcError::KatFailure("ML-DSA-65 verify failed".into()));
    }
    if pk_parsed.verify(b"tampered-message", &sig, ctx) {
        return Err(PqcError::KatFailure(
            "ML-DSA-65 accepted tampered message".into(),
        ));
    }
    Ok(())
}

fn verify_fips205_slh_dsa_kat(corrupt_sig: bool) -> Result<(), PqcError> {
    let msg = b"sovereign-iam-fips205-slh-dsa-shake-128f-kat";
    let ctx = b"sovereign-iam-worm-kat";

    let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
        &[0x10u8; 16],
        &[0x20u8; 16],
        &[0x30u8; 16],
    );
    let vk = slh_dsa::signature::Keypair::verifying_key(&sk);
    let vk_bytes = vk.to_vec();
    if vk_bytes.len() != SLH_DSA_SHAKE_128F_PK_LEN {
        return Err(PqcError::KatFailure(
            "SLH-DSA-SHAKE-128f pk size mismatch".into(),
        ));
    }
    assert_kat_sha3("SLH-DSA pk", &vk_bytes, &KAT_SLHDSA_SHAKE128F_PK_SHA3_256)?;
    let sig = sk
        .try_sign_with_context(msg, ctx, Some(&[0x40u8; 16]))
        .map_err(|e| PqcError::KatFailure(format!("SLH-DSA sign: {e}")))?;
    let mut sig_vec = sig.to_vec();
    if sig_vec.len() != SLH_DSA_SHAKE_128F_SIG_LEN {
        return Err(PqcError::KatFailure(
            "SLH-DSA-SHAKE-128f sig size mismatch".into(),
        ));
    }
    if corrupt_sig {
        sig_vec[0] ^= 0x01;
    }
    assert_kat_sha3("SLH-DSA sig", &sig_vec, &KAT_SLHDSA_SHAKE128F_SIG_SHA3_256)?;
    let sig_parsed = slh_dsa::Signature::<Shake128f>::try_from(sig_vec.as_slice())
        .map_err(|_| PqcError::KatFailure("SLH-DSA sig parse failed".into()))?;
    vk.try_verify_with_context(msg, ctx, &sig_parsed)
        .map_err(|_| PqcError::KatFailure("SLH-DSA-SHAKE-128f verify failed".into()))?;
    if vk
        .try_verify_with_context(b"tampered", ctx, &sig_parsed)
        .is_ok()
    {
        return Err(PqcError::KatFailure(
            "SLH-DSA-SHAKE-128f accepted tampered payload".into(),
        ));
    }
    Ok(())
}

fn verify_rfc10073_kat(corrupt_sig: bool) -> Result<(), PqcError> {
    let msg = b"sovereign-iam-rfc10073-kat-v1";
    let signer = HybridSigner::from_secret_seed_pair(
        "kat-rfc10073-01",
        &[0x73u8; 64],
        DateTime::UNIX_EPOCH,
        DateTime::UNIX_EPOCH,
    )?;
    let vk = signer.verifying_key();
    if bool::from(vk.ed25519_pub.ct_eq(&vk.composite_ed25519_pub)) {
        return Err(PqcError::KatFailure(
            "RFC 10073 subkey isolation failed".into(),
        ));
    }
    let comp_pk = signer.composite_public_key_bytes();
    if comp_pk.len() != RFC10073_COMPOSITE_PK_LEN {
        return Err(PqcError::KatFailure("RFC 10073 pk size mismatch".into()));
    }
    assert_kat_sha3("RFC 10073 pk", &comp_pk, &KAT_RFC10073_PK_SHA3_256)?;

    let mut sig = signer.sign_rfc10073_composite_deterministic(&[0u8; 32], msg, b"")?;
    if sig.len() != RFC10073_COMPOSITE_SIG_LEN {
        return Err(PqcError::KatFailure("RFC 10073 sig size mismatch".into()));
    }
    if corrupt_sig {
        sig[RFC10073_COMPOSITE_SIG_LEN - 1] ^= 0x01;
    }
    assert_kat_sha3("RFC 10073 sig", &sig, &KAT_RFC10073_SIG_SHA3_256)?;
    rfc10073_verify(&comp_pk, msg, b"", &sig)
        .map_err(|e| PqcError::KatFailure(format!("RFC 10073 verify: {e}")))?;
    if rfc10073_verify(&comp_pk, b"tampered", b"", &sig).is_ok() {
        return Err(PqcError::KatFailure(
            "RFC 10073 accepted tampered message".into(),
        ));
    }
    Ok(())
}

fn verify_hybrid_envelope_kat() -> Result<(), PqcError> {
    let kp =
        HybridKemKeyPair::from_master_seed("kat-kem-01", MlKemVariant::MlKem768, &[0x88u8; 64])?;
    let aad_a = canonical_envelope_aad(
        TenantId::from_uuid(Uuid::from_u128(1)),
        "token_signing",
        "k",
    );
    let aad_b = canonical_envelope_aad(
        TenantId::from_uuid(Uuid::from_u128(2)),
        "token_signing",
        "k",
    );
    let key = derive_hybrid_key_v2(
        SUITE_KEM_768.as_bytes(),
        kp.key_id(),
        &[0x92u8; 32],
        &[0x93u8; 32],
        &[0x91u8; 32],
        kp.x25519_pub(),
        kp.ml_kem_ek(),
        &[0x94u8; 64],
    )?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|e| PqcError::KatFailure(e.to_string()))?;
    let nonce = Nonce::from_slice(&[0x95u8; 12]);
    let pt = b"sovereign-iam-pqc-secret-payload";
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: pt,
                aad: &aad_a,
            },
        )
        .map_err(|e| PqcError::KatFailure(e.to_string()))?;
    let opened = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ct,
                aad: &aad_a,
            },
        )
        .map_err(|e| PqcError::KatFailure(e.to_string()))?;
    if !bool::from(opened.as_slice().ct_eq(pt)) {
        return Err(PqcError::KatFailure(
            "Hybrid envelope plaintext mismatch".into(),
        ));
    }
    if cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ct,
                aad: &aad_b,
            },
        )
        .is_ok()
    {
        return Err(PqcError::KatFailure(
            "Hybrid envelope accepted cross-tenant AAD".into(),
        ));
    }
    Ok(())
}

fn verify_tls_pqc_provider_kat() -> Result<(), PqcError> {
    let provider = build_pqc_crypto_provider(true);
    let first = provider
        .kx_groups
        .first()
        .ok_or_else(|| PqcError::KatFailure("rustls provider has no kx_groups".into()))?;
    if first.name() != NamedGroup::X25519MLKEM768 {
        return Err(PqcError::KatFailure(format!(
            "expected X25519MLKEM768 as primary TLS kx group, found {:?}",
            first.name()
        )));
    }
    Ok(())
}
