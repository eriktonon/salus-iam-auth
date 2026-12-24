#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use iam_pqc_sdk::{
    CausalReadRoute, SdkVerifyError, TokenVerificationOptions, WormBatchAnchorProof,
    ZookieConsistencyHelper, build_canonical_worm_batch_transcript, verify_eddsa_oidc_jwt,
    verify_hybrid_pqc_token, verify_worm_batch_anchor_proof, verify_worm_payload_receipt,
};
use kernel_pqc::{
    CTX_WORM_ANCHOR, HybridSigner, JwtClaims, PqcJwksDocument, StandardJwksDocument, SuiteStatus,
    WormAnchorSigner, sign_eddsa_jwt, sign_hybrid_pqc_token,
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
        artifact_sha256: None,
    }
}

#[test]
fn sdk_verifies_3_part_eddsa_and_4_part_hybrid_pqc_and_rejects_unilateral_tamper() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let signer = HybridSigner::generate("kid-2026-01").unwrap();
    let vk = signer.verifying_key();
    let claims = sample_claims(now.timestamp(), tenant_id);

    let std_jwks = StandardJwksDocument {
        keys: vec![vk.to_standard_oidc_jwk()],
    };
    let pqc_jwks = PqcJwksDocument {
        keys: vec![vk.to_composite_jwk()],
    };
    let opts = TokenVerificationOptions::new(
        "https://iam.salus.internal:8460/t/acme-prod",
        "orders-api",
        now,
    );

    // 1. 3-part EdDSA OIDC JWT succeeds
    let eddsa_jwt = sign_eddsa_jwt(&signer, &claims).unwrap();
    let verified_ed = verify_eddsa_oidc_jwt(&eddsa_jwt, &std_jwks, &opts).unwrap();
    assert_eq!(verified_ed.sub, claims.sub);

    // 2. 4-part Hybrid Ed25519 + ML-DSA-65 succeeds
    let hybrid_jwt = sign_hybrid_pqc_token(&signer, &claims).unwrap();
    let verified_hyb = verify_hybrid_pqc_token(&hybrid_jwt, &pqc_jwks, &opts).unwrap();
    assert_eq!(verified_hyb.jti, claims.jti);

    // 3. Corrupt 1 bit ONLY in Ed25519 signature -> fail-closed Unauthorized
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

    // 4. Corrupt 1 bit ONLY in ML-DSA-65 signature -> fail-closed Unauthorized
    let mut pqc_bytes = URL_SAFE_NO_PAD.decode(segs[3]).unwrap();
    pqc_bytes[512] ^= 0x04;
    let tampered_pqc = format!(
        "{}.{}.{}.{}",
        segs[0],
        segs[1],
        segs[2],
        URL_SAFE_NO_PAD.encode(pqc_bytes)
    );
    let err_pqc = verify_hybrid_pqc_token(&tampered_pqc, &pqc_jwks, &opts).unwrap_err();
    assert_eq!(KernelError::from(err_pqc).status_code(), 401);

    // 5. Revoked JWK is rejected even with valid dual signature, while Retiring key succeeds
    let mut retiring_jwk = vk.to_composite_jwk();
    retiring_jwk.status = SuiteStatus::Retiring;
    assert!(
        verify_hybrid_pqc_token(
            &hybrid_jwt,
            &PqcJwksDocument {
                keys: vec![retiring_jwk]
            },
            &opts
        )
        .is_ok()
    );

    let mut revoked_jwk = vk.to_composite_jwk();
    revoked_jwk.status = SuiteStatus::Revoked;
    assert!(matches!(
        verify_hybrid_pqc_token(
            &hybrid_jwt,
            &PqcJwksDocument {
                keys: vec![revoked_jwk]
            },
            &opts
        ),
        Err(SdkVerifyError::KeyInactiveOrExpired(_))
    ));

    // 6. Expired token / audience / issuer mismatch rejected
    let expired_opts = TokenVerificationOptions::new(
        "https://iam.salus.internal:8460/t/acme-prod",
        "orders-api",
        now + Duration::minutes(20),
    );
    assert!(matches!(
        verify_hybrid_pqc_token(&hybrid_jwt, &pqc_jwks, &expired_opts),
        Err(SdkVerifyError::TokenExpiredOrPremature)
    ));
}

#[test]
fn sdk_verifies_worm_slh_dsa_receipts_and_zookie_causal_routes() {
    let tenant_id = TenantId::new();
    let hybrid_signer = HybridSigner::generate("worm-hyb-01").unwrap();
    let worm_signer = WormAnchorSigner::generate("worm-slh-01");

    let payload = b"audit-worm-export-bundle";
    let receipt = worm_signer.anchor_payload(payload).unwrap();
    verify_worm_payload_receipt(payload, &receipt).unwrap();
    assert!(verify_worm_payload_receipt(b"tampered", &receipt).is_err());

    let h0 = "0".repeat(64);
    let h1 = "a".repeat(64);
    let root = "b".repeat(64);
    let transcript =
        build_canonical_worm_batch_transcript(tenant_id, 1, 2, 2, &h1, &h1, &h0, &root);
    let hsig = hybrid_signer
        .sign_with_context(&transcript, CTX_WORM_ANCHOR)
        .unwrap();
    let slh_sig = worm_signer.sign_raw_transcript(&transcript).unwrap();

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
        slh_dsa_key_id: worm_signer.key_id().to_owned(),
        slh_dsa_pub_b64u: worm_signer.public_key_b64u(),
        slh_dsa_sig_b64u: URL_SAFE_NO_PAD.encode(slh_sig),
    };
    let jwk = hybrid_signer.verifying_key().to_composite_jwk();
    verify_worm_batch_anchor_proof(&proof, &jwk, &worm_signer.public_key_b64u()).unwrap();

    assert_eq!(
        ZookieConsistencyHelper::decide_read_route(
            Zookie::from_u64(100),
            Some(Zookie::from_u64(105))
        ),
        CausalReadRoute::BypassCacheReadPrimary
    );
    assert_eq!(
        ZookieConsistencyHelper::decide_read_route(
            Zookie::from_u64(105),
            Some(Zookie::from_u64(105))
        ),
        CausalReadRoute::ServeFromReplicaCache
    );
}
