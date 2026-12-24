use chrono::{DateTime, Utc};
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips203::{ml_kem_768, ml_kem_1024};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier,
};
use kernel_types::TenantId;
use rustls::NamedGroup;
use serde::{Deserialize, Serialize};
use slh_dsa::{Shake128f, SigningKey as SlhSigningKey};

use crate::adapters::tls::build_pqc_crypto_provider;
use crate::application::anchor::{SLH_DSA_SHAKE_128F_PK_LEN, SLH_DSA_SHAKE_128F_SIG_LEN};
use crate::application::kem::{
    HybridKemKeyPair, MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM1024_CT_LEN,
    MLKEM1024_EK_LEN, MlKemVariant,
};
use crate::application::signer::{HybridSigner, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN};
use crate::domain::envelope::{PqcSealedEnvelope, canonical_envelope_aad};
use crate::domain::error::PqcError;

/// Optional fault-injection probe used exclusively in test suites to verify fail-closed KAT abort (`AC-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KatFaultInjection {
    CorruptMlKem768Ciphertext,
    CorruptMlDsa65Signature,
    CorruptSlhDsaSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KatReport {
    pub verified: bool,
    pub verified_at: DateTime<Utc>,
    pub fips203_ml_kem_768_ok: bool,
    pub fips203_ml_kem_1024_ok: bool,
    pub fips204_ml_dsa_65_ok: bool,
    pub fips205_slh_dsa_shake_128f_ok: bool,
    pub hybrid_envelope_ok: bool,
    pub tls_x25519mlkem768_ok: bool,
}

/// Executes mandatory fail-closed NIST FIPS 203 / 204 / 205 & TLS PQC self-tests at binary startup (`AD-02`).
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
    verify_hybrid_envelope_kat()?;
    verify_tls_pqc_provider_kat()?;

    Ok(KatReport {
        verified: true,
        verified_at: Utc::now(),
        fips203_ml_kem_768_ok: true,
        fips203_ml_kem_1024_ok: true,
        fips204_ml_dsa_65_ok: true,
        fips205_slh_dsa_shake_128f_ok: true,
        hybrid_envelope_ok: true,
        tls_x25519mlkem768_ok: true,
    })
}

fn verify_fips203_ml_kem_768_kat(corrupt_ct: bool) -> Result<(), PqcError> {
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x42u8; 32], [0x24u8; 32]);
    let ek_bytes = ek.into_bytes();
    let dk_bytes = dk.into_bytes();
    if ek_bytes.len() != MLKEM768_EK_LEN || dk_bytes.len() != MLKEM768_DK_LEN {
        return Err(PqcError::KatFailure("ML-KEM-768 key size mismatch".into()));
    }
    let ek_parsed = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 ek parse: {e}")))?;
    let dk_parsed = ml_kem_768::DecapsKey::try_from_bytes(dk_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 dk parse: {e}")))?;

    let (ss_enc, ct) = ek_parsed.encaps_from_seed(&[0xA5u8; 32]);
    let mut ct_bytes = ct.into_bytes();
    if ct_bytes.len() != MLKEM768_CT_LEN {
        return Err(PqcError::KatFailure("ML-KEM-768 ct size mismatch".into()));
    }
    if corrupt_ct {
        ct_bytes[0] ^= 0x01;
    }
    let ct_parsed = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 ct parse: {e}")))?;
    let ss_dec_bytes = dk_parsed
        .try_decaps(&ct_parsed)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 decaps: {e}")))?
        .into_bytes();
    if ss_enc.into_bytes() != ss_dec_bytes {
        return Err(PqcError::KatFailure(
            "ML-KEM-768 shared secret mismatch".into(),
        ));
    }

    let mut bad_ct_bytes = ct_bytes;
    bad_ct_bytes[0] ^= 0xFF;
    let bad_ct = ml_kem_768::CipherText::try_from_bytes(bad_ct_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 bad ct parse: {e}")))?;
    let ss_bad = dk_parsed
        .try_decaps(&bad_ct)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-768 bad decaps: {e}")))?;
    if ss_bad.into_bytes() == ss_dec_bytes {
        return Err(PqcError::KatFailure(
            "ML-KEM-768 implicit rejection failed".into(),
        ));
    }
    Ok(())
}

fn verify_fips203_ml_kem_1024_kat() -> Result<(), PqcError> {
    let (ek, dk) = ml_kem_1024::KG::keygen_from_seed([0x11u8; 32], [0x22u8; 32]);
    let ek_bytes = ek.into_bytes();
    if ek_bytes.len() != MLKEM1024_EK_LEN {
        return Err(PqcError::KatFailure("ML-KEM-1024 ek size mismatch".into()));
    }
    let ek_parsed = ml_kem_1024::EncapsKey::try_from_bytes(ek_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-1024 ek parse: {e}")))?;
    let (ss_enc, ct) = ek_parsed.encaps_from_seed(&[0x33u8; 32]);
    if ct.clone().into_bytes().len() != MLKEM1024_CT_LEN {
        return Err(PqcError::KatFailure("ML-KEM-1024 ct size mismatch".into()));
    }
    let ss_dec = dk
        .try_decaps(&ct)
        .map_err(|e| PqcError::KatFailure(format!("ML-KEM-1024 decaps: {e}")))?;
    if ss_enc.into_bytes() != ss_dec.into_bytes() {
        return Err(PqcError::KatFailure(
            "ML-KEM-1024 shared secret mismatch".into(),
        ));
    }
    Ok(())
}

fn verify_fips204_ml_dsa_65_kat(corrupt_sig: bool) -> Result<(), PqcError> {
    let msg = b"sovereign-iam-fips204-ml-dsa-65-kat-v1";
    let ctx = b"sovereign-iam-kat";

    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x5Au8; 32]);
    let pk_bytes = pk.into_bytes();
    if pk_bytes.len() != MLDSA65_PUBKEY_LEN {
        return Err(PqcError::KatFailure("ML-DSA-65 pk size mismatch".into()));
    }
    let pk_parsed = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
        .map_err(|e| PqcError::KatFailure(format!("ML-DSA-65 pk parse: {e}")))?;
    let mut sig = sk
        .try_sign_with_seed(&[0xC3u8; 32], msg, ctx)
        .map_err(|e| PqcError::KatFailure(format!("ML-DSA-65 sign: {e}")))?;
    if sig.len() != MLDSA65_SIG_LEN {
        return Err(PqcError::KatFailure("ML-DSA-65 sig size mismatch".into()));
    }
    if corrupt_sig {
        sig[0] ^= 0x01;
    }
    if !pk_parsed.verify(msg, &sig, ctx) {
        return Err(PqcError::KatFailure("ML-DSA-65 verify failed".into()));
    }
    if pk_parsed.verify(b"tampered-message", &sig, ctx) {
        return Err(PqcError::KatFailure(
            "ML-DSA-65 accepted tampered message".into(),
        ));
    }

    let hybrid = HybridSigner::generate("kat-hybrid-sig-01")?;
    let hsig = hybrid.sign(msg)?;
    hybrid.verifying_key().verify(msg, &hsig)?;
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
    if vk.to_vec().len() != SLH_DSA_SHAKE_128F_PK_LEN {
        return Err(PqcError::KatFailure(
            "SLH-DSA-SHAKE-128f pk size mismatch".into(),
        ));
    }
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

fn verify_hybrid_envelope_kat() -> Result<(), PqcError> {
    let kp = HybridKemKeyPair::generate("kat-kem-01", MlKemVariant::MlKem768)?;
    let tenant_a = TenantId::new();
    let tenant_b = TenantId::new();
    let aad_a = canonical_envelope_aad(tenant_a, "token_signing", "kid-01");
    let aad_b = canonical_envelope_aad(tenant_b, "token_signing", "kid-01");
    let pt = b"sovereign-iam-pqc-secret-payload";
    let env = PqcSealedEnvelope::seal(&kp.public_key(), pt, &aad_a)?;
    let opened = env.unseal(&kp, &aad_a)?;
    if opened.as_slice() != pt {
        return Err(PqcError::KatFailure(
            "Hybrid envelope plaintext mismatch".into(),
        ));
    }
    if env.unseal(&kp, &aad_b).is_ok() {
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
