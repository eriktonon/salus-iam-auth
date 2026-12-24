#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::Utc;
use kernel_pqc::{
    CbomKeyAsset, CryptoSuiteRegistry, HybridKemKeyPair, HybridSigner, KatFaultInjection,
    MlKemVariant, PqcError, PqcSealedEnvelope, SLH_DSA_SHAKE_128F_SIG_LEN, SuiteStatus,
    WormAnchorSigner, canonical_envelope_aad, generate_cyclonedx_cbom, verify_nist_kats,
    verify_nist_kats_with_probe,
};
use kernel_types::TenantId;

#[test]
fn nist_kats_pass_and_fail_closed_on_fault_injection() {
    let report = verify_nist_kats().unwrap();
    assert!(report.verified);
    assert!(report.fips203_ml_kem_768_ok);
    assert!(report.fips203_ml_kem_1024_ok);
    assert!(report.fips204_ml_dsa_65_ok);
    assert!(report.fips205_slh_dsa_shake_128f_ok);
    assert!(report.tls_x25519mlkem768_ok);

    assert!(matches!(
        verify_nist_kats_with_probe(Some(KatFaultInjection::CorruptMlKem768Ciphertext)),
        Err(PqcError::KatFailure(_))
    ));
    assert!(matches!(
        verify_nist_kats_with_probe(Some(KatFaultInjection::CorruptMlDsa65Signature)),
        Err(PqcError::KatFailure(_))
    ));
    assert!(matches!(
        verify_nist_kats_with_probe(Some(KatFaultInjection::CorruptSlhDsaSignature)),
        Err(PqcError::KatFailure(_))
    ));
}

#[test]
fn hybrid_envelope_rejects_cross_tenant_and_purpose_aad() {
    let kp = HybridKemKeyPair::generate("kek-01", MlKemVariant::MlKem1024).unwrap();
    let tenant_1 = TenantId::new();
    let tenant_2 = TenantId::new();
    let aad_1 = canonical_envelope_aad(tenant_1, "token_signing", "kid-01");
    let aad_2 = canonical_envelope_aad(tenant_2, "token_signing", "kid-01");
    let aad_wrong_purpose = canonical_envelope_aad(tenant_1, "worm_anchor", "kid-01");

    let env = PqcSealedEnvelope::seal(&kp.public_key(), b"private-seed-64", &aad_1).unwrap();
    assert_eq!(
        env.unseal(&kp, &aad_1).unwrap().as_slice(),
        b"private-seed-64"
    );
    assert!(matches!(
        env.unseal(&kp, &aad_2),
        Err(PqcError::DecryptionFailed(_))
    ));
    assert!(matches!(
        env.unseal(&kp, &aad_wrong_purpose),
        Err(PqcError::DecryptionFailed(_))
    ));
}

#[test]
fn hybrid_signer_and_slh_dsa_shake_128f_reject_unilateral_tamper() {
    let signer = HybridSigner::generate("sig-01").unwrap();
    let vk = signer.verifying_key();
    let msg = b"sovereign-iam-critical-payload";
    let sig = signer.sign(msg).unwrap();
    vk.verify(msg, &sig).unwrap();

    let mut bad_ed = sig.clone();
    bad_ed.classical_ed25519[0] ^= 0x80;
    assert!(vk.verify(msg, &bad_ed).is_err());

    let mut bad_pqc = sig;
    bad_pqc.pqc_mldsa65[42] ^= 0x01;
    assert!(vk.verify(msg, &bad_pqc).is_err());

    let worm = WormAnchorSigner::generate("slh-01");
    let raw_sig = worm.sign_raw_transcript(msg).unwrap();
    assert_eq!(raw_sig.len(), SLH_DSA_SHAKE_128F_SIG_LEN);
    WormAnchorSigner::verify_raw_transcript(&worm.public_key_bytes(), msg, &raw_sig).unwrap();

    let mut bad_slh = raw_sig;
    bad_slh[100] ^= 0x01;
    assert!(
        WormAnchorSigner::verify_raw_transcript(&worm.public_key_bytes(), msg, &bad_slh).is_err()
    );
}

#[test]
fn cyclonedx_1_6_cbom_exports_complete_inventory() {
    let reg = CryptoSuiteRegistry::sovereign_default(true);
    let kat = verify_nist_kats().unwrap();
    let now = Utc::now();
    let cbom = generate_cyclonedx_cbom(
        &reg,
        &kat,
        &[CbomKeyAsset {
            bom_ref: "tenant-acme-kid-01".to_owned(),
            key_id: "kid-01".to_owned(),
            algorithm: "Ed25519+ML-DSA-65".to_owned(),
            status: SuiteStatus::Active,
            not_before: now,
            expires_at: now,
        }],
    );
    assert_eq!(cbom.bom_format, "CycloneDX");
    assert_eq!(cbom.spec_version, "1.6");
    assert_eq!(cbom.metadata.dalek_version, "3.0.0");
    assert!(cbom.components.len() >= 7);
}
