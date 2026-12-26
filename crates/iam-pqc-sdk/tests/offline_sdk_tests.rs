#![allow(clippy::unwrap_used, clippy::expect_used, deprecated)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use iam_pqc_sdk::{
    CausalReadRoute, SdkVerifyError, TokenVerificationOptions, WormBatchAnchorProof,
    ZookieConsistencyHelper, build_canonical_worm_batch_transcript, verify_dpop_proof,
    verify_eddsa_oidc_jwt, verify_hybrid_pqc_token, verify_pqc_access_token,
    verify_worm_batch_anchor_proof, verify_worm_payload_receipt,
    verify_worm_payload_receipt_pinned,
};
use kernel_pqc::{
    ALG_ED25519_RFC9864, CTX_WORM_ANCHOR, DpopProofClaims, HybridSigner, JwtClaims,
    JwtConfirmationClaim, PqcJwksDocument, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073,
    StandardJwksDocument, SuiteStatus, WormAnchorSigner, compute_access_token_hash_s256,
    compute_jwk_thumbprint_s256, dpop_jwk_for_signer, sign_dpop_proof,
    sign_ed25519_jwt_with_alg_and_typ, sign_eddsa_jwt, sign_hybrid_pqc_token, sign_mldsa65_akp_jws,
    sign_rfc10073_composite_jws,
};
use kernel_types::{KernelError, TenantId, Zookie};

fn sample_claims(now_ts: i64, tenant_id: TenantId) -> JwtClaims {
    JwtClaims {
        iss: "https://iam.salus.internal:8460/t/acme-prod".to_owned(),
        sub: "0193cf80-0001-7000-8000-000000000001".to_owned(),
        aud: vec!["orders-api".to_owned()],
        exp: now_ts + 300,
        nbf: now_ts - 5,
        iat: now_ts,
        jti: "0193cf92-4400-7000-8c22-112233445566".to_owned(),
        tenant_id,
        scope: Some("orders:read orders:approve".to_owned()),
        amr: vec!["passkey".to_owned()],
        ..JwtClaims::default()
    }
}

#[test]
fn sdk_verifies_eddsa_rfc9864_rfc10073_akp_and_4_part_hybrid_tokens() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let signer = HybridSigner::generate("kid-2026-01").unwrap();
    let vk = signer.verifying_key();
    let mut claims = sample_claims(now.timestamp(), tenant_id);
    claims.email = Some("alice@acme.internal".to_owned());
    claims.roles = vec!["platform_admin".to_owned()];

    let std_jwks = StandardJwksDocument {
        keys: vec![vk.to_standard_oidc_jwk()],
    };
    let pqc_jwks = PqcJwksDocument::from_verifying_keys(std::slice::from_ref(&vk));
    let opts = TokenVerificationOptions::new(
        "https://iam.salus.internal:8460/t/acme-prod",
        "orders-api",
        now,
    );

    // 1. 3-part EdDSA (typ=JWT) & RFC 9864 Ed25519 (typ=at+jwt)
    let eddsa_jwt = sign_eddsa_jwt(&signer, &claims).unwrap();
    assert_eq!(
        verify_eddsa_oidc_jwt(&eddsa_jwt, &std_jwks, &opts)
            .unwrap()
            .sub,
        claims.sub
    );
    let rfc9864_jwt =
        sign_ed25519_jwt_with_alg_and_typ(&signer, &claims, ALG_ED25519_RFC9864, "at+jwt").unwrap();
    assert_eq!(
        verify_eddsa_oidc_jwt(&rfc9864_jwt, &std_jwks, &opts)
            .unwrap()
            .email
            .as_deref(),
        Some("alice@acme.internal")
    );

    // 2. 3-part RFC 10073 non-separable composite JWS & RFC 9964 ML-DSA-65 AKP JWS
    let rfc10073_jws = sign_rfc10073_composite_jws(&signer, &claims).unwrap();
    assert_eq!(rfc10073_jws.split('.').count(), 3);
    assert_eq!(
        verify_pqc_access_token(&rfc10073_jws, &pqc_jwks, &opts)
            .unwrap()
            .roles,
        vec!["platform_admin"]
    );

    let mldsa_jws = sign_mldsa65_akp_jws(&signer, &claims).unwrap();
    assert_eq!(
        verify_pqc_access_token(&mldsa_jws, &pqc_jwks, &opts)
            .unwrap()
            .jti,
        claims.jti
    );

    // 3. 4-part legacy Hybrid Ed25519 + ML-DSA-65 + unilateral bit flip rejection
    let hybrid_jwt = sign_hybrid_pqc_token(&signer, &claims).unwrap();
    assert_eq!(
        verify_hybrid_pqc_token(&hybrid_jwt, &pqc_jwks, &opts)
            .unwrap()
            .jti,
        claims.jti
    );

    let segs: Vec<&str> = hybrid_jwt.split('.').collect();
    let mut ed_bytes = URL_SAFE_NO_PAD.decode(segs[2]).unwrap();
    ed_bytes[7] ^= 0x01;
    let tampered_ed = format!(
        "{}.{}.{}.{}",
        segs[0],
        segs[1],
        URL_SAFE_NO_PAD.encode(ed_bytes),
        segs[3]
    );
    let err_ed = verify_hybrid_pqc_token(&tampered_ed, &pqc_jwks, &opts).unwrap_err();
    assert_eq!(KernelError::from(err_ed).status_code(), 401);

    // 4. Retiring succeeds; Revoked & expired rejected
    let mut retiring_vk = vk.clone();
    retiring_vk.status = SuiteStatus::Retiring;
    let retiring_jwks = PqcJwksDocument::from_verifying_keys(&[retiring_vk]);
    assert!(verify_pqc_access_token(&rfc10073_jws, &retiring_jwks, &opts).is_ok());

    let mut revoked_jwk = vk.to_composite_jwk();
    revoked_jwk.status = SuiteStatus::Revoked;
    assert!(matches!(
        verify_hybrid_pqc_token(
            &hybrid_jwt,
            &PqcJwksDocument {
                keys: vec![revoked_jwk],
                akp_keys: Vec::new(),
            },
            &opts
        ),
        Err(SdkVerifyError::KeyInactiveOrExpired(_))
    ));

    let expired_opts = TokenVerificationOptions::new(
        "https://iam.salus.internal:8460/t/acme-prod",
        "orders-api",
        now + Duration::minutes(20),
    );
    assert!(matches!(
        verify_pqc_access_token(&rfc10073_jws, &pqc_jwks, &expired_opts),
        Err(SdkVerifyError::TokenExpiredOrPremature)
    ));
}

#[test]
fn sdk_verifies_rfc9449_pqc_dpop_proofs_and_rejects_private_jwk_fields() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let issuer_signer = HybridSigner::generate("issuer-01").unwrap();
    let client_dpop_signer = HybridSigner::generate("client-dpop-01").unwrap();

    for alg in [
        "EdDSA",
        ALG_ED25519_RFC9864,
        SUITE_SIG_MLDSA65_AKP,
        SUITE_SIG_RFC10073,
    ] {
        let jwk = dpop_jwk_for_signer(&client_dpop_signer, alg).unwrap();
        let jkt = compute_jwk_thumbprint_s256(&jwk);

        let mut at_claims = sample_claims(now.timestamp(), tenant_id);
        at_claims.cnf = Some(JwtConfirmationClaim { jkt: jkt.clone() });
        let access_token = sign_rfc10073_composite_jws(&issuer_signer, &at_claims).unwrap();

        let dpop_claims = DpopProofClaims {
            jti: format!("dpop-jti-{alg}"),
            htm: "POST".to_owned(),
            htu: "https://API.Salus.Internal:443/v1/orders?filter=open#frag".to_owned(),
            iat: now.timestamp(),
            ath: Some(compute_access_token_hash_s256(&access_token)),
            nonce: Some("srv-nonce-01".to_owned()),
        };
        let raw_dpop = sign_dpop_proof(&client_dpop_signer, alg, &dpop_claims).unwrap();
        let verified = verify_dpop_proof(
            &raw_dpop,
            "POST",
            "https://api.salus.internal/v1/orders",
            Some(&access_token),
            Some(&jkt),
            now,
            60,
        )
        .unwrap();
        assert_eq!(verified.jkt, jkt);
        assert_eq!(verified.htu, "https://api.salus.internal/v1/orders");

        // Wrong cnf.jkt or wrong access_token fails closed
        assert!(
            verify_dpop_proof(
                &raw_dpop,
                "POST",
                "https://api.salus.internal/v1/orders",
                Some("tampered.access.token"),
                Some(&jkt),
                now,
                60,
            )
            .is_err()
        );
    }

    // DPoP header JWK containing private key field (`d`, `priv`, `seed`) MUST fail closed
    let bad_hdr = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode([0x11u8; 32]),
                "d": URL_SAFE_NO_PAD.encode([0x22u8; 32])
            }
        }))
        .unwrap(),
    );
    let forged = format!("{bad_hdr}.e30.e30");
    assert!(matches!(
        verify_dpop_proof(
            &forged,
            "GET",
            "https://api.salus.internal/v1",
            None,
            None,
            now,
            60
        ),
        Err(SdkVerifyError::MalformedToken(_))
    ));
}

#[test]
fn sdk_enforces_pinned_worm_slh_dsa_receipts_cwe347_and_zookie_routes() {
    let tenant_id = TenantId::new();
    let hybrid_signer = HybridSigner::generate("worm-hyb-01").unwrap();
    let trusted_worm = WormAnchorSigner::generate("worm-slh-trusted");
    let attacker_worm = WormAnchorSigner::generate("worm-slh-attacker");

    let payload = b"audit-worm-export-bundle";
    let receipt = trusted_worm.anchor_payload(payload).unwrap();
    verify_worm_payload_receipt(payload, &receipt).unwrap();
    verify_worm_payload_receipt_pinned(payload, &receipt, &trusted_worm.public_key_b64u()).unwrap();

    // CWE-347 (F-05): self-signed receipt from unpinned attacker key MUST be rejected!
    let forged_receipt = attacker_worm.anchor_payload(payload).unwrap();
    assert!(matches!(
        verify_worm_payload_receipt_pinned(
            payload,
            &forged_receipt,
            &trusted_worm.public_key_b64u()
        ),
        Err(SdkVerifyError::UnknownKeyId(_))
    ));

    let h0 = "0".repeat(64);
    let h1 = "a".repeat(64);
    let root = "b".repeat(64);
    let transcript =
        build_canonical_worm_batch_transcript(tenant_id, 1, 2, 2, &h1, &h1, &h0, &root);
    let hsig = hybrid_signer
        .sign_with_context(&transcript, CTX_WORM_ANCHOR)
        .unwrap();
    let slh_sig = trusted_worm.sign_raw_transcript(&transcript).unwrap();

    let proof = WormBatchAnchorProof {
        tenant_id,
        first_seq: 1,
        last_seq: 2,
        event_count: 2,
        first_event_sha3_256: h1.clone(),
        last_event_sha3_256: h1,
        prev_anchor_merkle_root: h0,
        merkle_root_sha3_256: root,
        hybrid_sig_key_id: hybrid_signer.key_id().to_owned(),
        ed25519_sig_b64u: hsig.classical_b64u(),
        mldsa65_sig_b64u: hsig.pqc_b64u(),
        slh_dsa_key_id: trusted_worm.key_id().to_owned(),
        slh_dsa_pub_b64u: trusted_worm.public_key_b64u(),
        slh_dsa_sig_b64u: URL_SAFE_NO_PAD.encode(slh_sig),
    };
    let jwk = hybrid_signer.verifying_key().to_composite_jwk();
    verify_worm_batch_anchor_proof(&proof, &jwk, &trusted_worm.public_key_b64u()).unwrap();

    assert_eq!(
        ZookieConsistencyHelper::decide_read_route(
            Zookie::from_u64(100),
            Some(Zookie::from_u64(105))
        ),
        CausalReadRoute::BypassCacheReadPrimary
    );
}
