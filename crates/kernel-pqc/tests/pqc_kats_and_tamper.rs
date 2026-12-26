#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use kernel_pqc::{
    CbomKeyAsset, CryptoSuiteRegistry, ENVELOPE_VERSION_V1, ENVELOPE_VERSION_V2, HybridKemKeyPair,
    HybridSigner, KatFaultInjection, MlKemVariant, PqcError, PqcJwksDocument, PqcSealedEnvelope,
    RFC10073_COMPOSITE_PK_LEN, RFC10073_COMPOSITE_SIG_LEN, SLH_DSA_SHAKE_128F_SIG_LEN,
    SUITE_TLS_HYBRID, SuiteStatus, WormAnchorSigner, XWING_CT_LEN, XWING_PK_LEN, XWingKeyPair,
    canonical_envelope_aad, generate_cyclonedx_cbom, generate_cyclonedx_cbom_with_tls,
    verify_nist_kats, verify_nist_kats_with_probe,
};
use kernel_types::TenantId;

#[test]
fn nist_kats_pass_deterministically_and_fail_closed_on_all_fault_probes() {
    let report = verify_nist_kats().unwrap();
    assert!(report.verified);
    assert!(report.fips203_ml_kem_768_ok);
    assert!(report.fips203_ml_kem_1024_ok);
    assert!(report.fips204_ml_dsa_65_ok);
    assert!(report.fips205_slh_dsa_shake_128f_ok);
    assert!(report.xwing_kem_ok);
    assert!(report.rfc10073_composite_sig_ok);
    assert!(report.tls_x25519mlkem768_ok);

    for probe in [
        KatFaultInjection::CorruptMlKem768Ciphertext,
        KatFaultInjection::CorruptMlDsa65Signature,
        KatFaultInjection::CorruptSlhDsaSignature,
        KatFaultInjection::CorruptXWingCiphertext,
        KatFaultInjection::CorruptRfc10073Signature,
    ] {
        assert!(matches!(
            verify_nist_kats_with_probe(Some(probe)),
            Err(PqcError::KatFailure(_))
        ));
    }
}

#[test]
fn hybrid_envelope_v2_mal_bind_and_v1_backward_compat_roundtrip_and_reject_tamper() {
    let kp = HybridKemKeyPair::generate("kek-01", MlKemVariant::MlKem1024).unwrap();
    let tenant_1 = TenantId::new();
    let tenant_2 = TenantId::new();
    let aad_1 = canonical_envelope_aad(tenant_1, "token_signing", "kid-01");
    let aad_2 = canonical_envelope_aad(tenant_2, "token_signing", "kid-01");
    let aad_wrong_purpose = canonical_envelope_aad(tenant_1, "worm_anchor", "kid-01");

    let env_v2 = PqcSealedEnvelope::seal(&kp.public_key(), b"private-seed-64", &aad_1).unwrap();
    assert_eq!(env_v2.version, ENVELOPE_VERSION_V2);
    assert_eq!(
        env_v2.unseal(&kp, &aad_1).unwrap().as_slice(),
        b"private-seed-64"
    );
    assert!(matches!(
        env_v2.unseal(&kp, &aad_2),
        Err(PqcError::DecryptionFailed(_))
    ));
    assert!(matches!(
        env_v2.unseal(&kp, &aad_wrong_purpose),
        Err(PqcError::DecryptionFailed(_))
    ));

    // V1 envelope unseal remains 100% supported for backward compatibility
    let env_v1 = PqcSealedEnvelope::seal_v1(&kp.public_key(), b"legacy-v1-secret", &aad_1).unwrap();
    assert_eq!(env_v1.version, ENVELOPE_VERSION_V1);
    assert_eq!(
        env_v1.unseal(&kp, &aad_1).unwrap().as_slice(),
        b"legacy-v1-secret"
    );

    // Version confusion downgrade (marking V1 envelope as V2) must fail closed via MAL-BIND
    let mut downgraded = env_v1;
    downgraded.version = ENVELOPE_VERSION_V2;
    assert!(downgraded.unseal(&kp, &aad_1).is_err());
}

#[test]
fn xwing_cfrg_kem_and_rfc10073_composite_subkey_isolation_and_akp_jwks() {
    let xw = XWingKeyPair::generate("xwing-01");
    let xw_pk = xw.public_key_bytes();
    assert_eq!(xw_pk.len(), XWING_PK_LEN);
    let (ss_enc, mut xw_ct) = XWingKeyPair::encapsulate(&xw_pk).unwrap();
    assert_eq!(xw_ct.len(), XWING_CT_LEN);
    let ss_dec = xw.decapsulate(&xw_ct).unwrap();
    assert_eq!(ss_enc.as_ref(), ss_dec.as_ref());
    xw_ct[10] ^= 0x55;
    let ss_corrupt = xw.decapsulate(&xw_ct).unwrap();
    assert_ne!(ss_enc.as_ref(), ss_corrupt.as_ref());

    let signer = HybridSigner::generate("sig-01").unwrap();
    let vk = signer.verifying_key();
    // Subkey isolation: classical Ed25519 and RFC 10073 composite Ed25519 must never share keys
    assert_ne!(vk.ed25519_pub, vk.composite_ed25519_pub);

    let msg = b"sovereign-iam-critical-payload";
    let comp_sig = signer.sign_rfc10073_composite(msg, b"").unwrap();
    assert_eq!(comp_sig.len(), RFC10073_COMPOSITE_SIG_LEN);
    vk.verify_rfc10073_composite(msg, b"", &comp_sig).unwrap();

    // Reject ctx > 255 B
    assert!(signer.sign_rfc10073_composite(msg, &[0xAAu8; 256]).is_err());

    // Unilateral tamper on ML-DSA-65 half OR Ed25519 half fails closed
    let mut bad_mldsa = comp_sig.clone();
    bad_mldsa[17] ^= 0x01;
    assert!(vk.verify_rfc10073_composite(msg, b"", &bad_mldsa).is_err());

    let mut bad_ed = comp_sig;
    bad_ed[RFC10073_COMPOSITE_SIG_LEN - 3] ^= 0x01;
    assert!(vk.verify_rfc10073_composite(msg, b"", &bad_ed).is_err());

    // RFC 9964 AKP JWKs populate #mldsa65 (1952 B) and #composite (1984 B)
    let doc = PqcJwksDocument::from_verifying_keys(std::slice::from_ref(&vk));
    assert_eq!(doc.akp_keys.len(), 2);
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(&doc.akp_keys[0].pub_b64u)
            .unwrap()
            .len(),
        1952
    );
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(&doc.akp_keys[1].pub_b64u)
            .unwrap()
            .len(),
        RFC10073_COMPOSITE_PK_LEN
    );

    // Legacy 4-part HybridSignature + SLH-DSA WORM anchor tamper checks
    let sig = signer.sign(msg).unwrap();
    vk.verify(msg, &sig).unwrap();
    let worm = WormAnchorSigner::generate("slh-01");
    let raw_sig = worm.sign_raw_transcript(msg).unwrap();
    assert_eq!(raw_sig.len(), SLH_DSA_SHAKE_128F_SIG_LEN);
    WormAnchorSigner::verify_raw_transcript(&worm.public_key_bytes(), msg, &raw_sig).unwrap();
}

#[test]
fn cyclonedx_1_6_cbom_reflects_fips204_052_and_tls_enabled_flag() {
    let reg = CryptoSuiteRegistry::sovereign_default(true);
    let kat = verify_nist_kats().unwrap();
    let now = Utc::now();
    let assets = [CbomKeyAsset {
        bom_ref: "tenant-acme-kid-01".to_owned(),
        key_id: "kid-01".to_owned(),
        algorithm: "Ed25519+ML-DSA-65".to_owned(),
        status: SuiteStatus::Active,
        not_before: now,
        expires_at: now,
    }];
    let cbom_tls = generate_cyclonedx_cbom(&reg, &kat, &assets);
    assert_eq!(cbom_tls.bom_format, "CycloneDX");
    assert_eq!(cbom_tls.spec_version, "1.6");
    assert!(
        cbom_tls
            .components
            .iter()
            .any(|c| c.name == SUITE_TLS_HYBRID)
    );
    assert!(cbom_tls.components.iter().any(|c| {
        c.version
            .as_deref()
            .is_some_and(|v| v.contains("fips204-0.5.2"))
    }));

    let cbom_no_tls = generate_cyclonedx_cbom_with_tls(&reg, &kat, &assets, false);
    assert!(
        !cbom_no_tls
            .components
            .iter()
            .any(|c| c.name == SUITE_TLS_HYBRID)
    );
}
