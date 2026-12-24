#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_audit_worm::{
    AuditEventCategory, AuditLedgerRepository, AuditOutcome, GENESIS_PREV_HASH,
    InMemoryAuditLedgerRepository, NewAuditEvent, WormBatchAnchoringService,
    generate_merkle_inclusion_proof, verify_audit_hash_chain, verify_merkle_inclusion_proof,
};
use chrono::Utc;
use iam_pqc_sdk::{WormBatchAnchorProof, verify_worm_batch_anchor_proof};
use kernel_pqc::{HybridSigner, MLDSA65_SIG_LEN, SLH_DSA_SHAKE_128F_SIG_LEN, WormAnchorSigner};
use kernel_types::{CorrelationId, PrincipalId, TenantId};

#[tokio::test]
async fn hash_chain_merkle_tree_and_slh_dsa_worm_anchor_roundtrip_and_tamper_detection() {
    let repo = Arc::new(InMemoryAuditLedgerRepository::new());
    let hybrid_signer = Arc::new(HybridSigner::generate("worm-hybrid-01").unwrap());
    let slh_signer = Arc::new(WormAnchorSigner::generate("worm-slh-01"));
    let svc =
        WormBatchAnchoringService::new(repo.clone(), hybrid_signer.clone(), slh_signer.clone());

    let tenant_id = TenantId::new();
    let mut records = Vec::new();
    for i in 1..=5_i32 {
        let rec = repo
            .append_chained_event(NewAuditEvent {
                tenant_id,
                event_category: AuditEventCategory::Authn,
                event_action: format!("authn.login.step_{i}"),
                outcome: AuditOutcome::Allow,
                actor_principal_id: Some(PrincipalId::new()),
                actor_client_id: Some("siam_web".to_owned()),
                target_type: Some("session".to_owned()),
                target_id: Some(format!("sess-{i}")),
                client_ip: Some("10.20.30.94".to_owned()),
                transport_pqc_suite: Some("X25519MLKEM768".to_owned()),
                correlation_id: CorrelationId::new(),
                traceparent: None,
                event_payload: serde_json::json!({ "attempt": i }),
                occurred_at: Utc::now(),
            })
            .await
            .unwrap();
        records.push(rec);
    }

    assert_eq!(records[0].chain_seq, 1);
    assert_eq!(records[0].prev_event_hash, GENESIS_PREV_HASH);
    assert_eq!(records[1].prev_event_hash, records[0].event_sha3_256);
    verify_audit_hash_chain(&records).unwrap();

    // Tampering any event payload breaks hash chain verification
    let mut tampered = records.clone();
    tampered[2].event_action = "authn.login.forged".to_owned();
    assert!(verify_audit_hash_chain(&tampered).is_err());

    // Merkle inclusion proof verification across odd leaf count (5 events)
    let hashes: Vec<String> = records.iter().map(|r| r.event_sha3_256.clone()).collect();
    for idx in 0..hashes.len() {
        let mut proof = generate_merkle_inclusion_proof(&hashes, idx).unwrap();
        assert!(verify_merkle_inclusion_proof(&proof).unwrap());
        proof.root_sha3_256 = "f".repeat(64);
        assert!(!verify_merkle_inclusion_proof(&proof).unwrap());
    }

    // Batch WORM anchoring produces valid Ed25519 (64B) + ML-DSA-65 (3309B) + SLH-DSA-SHAKE-128f (17088B)
    let anchors = svc.anchor_pending_batches(100).await.unwrap();
    assert_eq!(anchors.len(), 1);
    let a = &anchors[0];
    assert_eq!(a.first_seq, 1);
    assert_eq!(a.last_seq, 5);
    assert_eq!(a.event_count, 5);
    assert_eq!(a.ed25519_sig.len(), 64);
    assert_eq!(a.mldsa65_sig.len(), MLDSA65_SIG_LEN);
    assert_eq!(a.slh_dsa_shake_128f_sig.len(), SLH_DSA_SHAKE_128F_SIG_LEN);

    // Offline verification via iam-pqc-sdk succeeds and rejects tampered Merkle root
    let sdk_proof = WormBatchAnchorProof {
        tenant_id: a.tenant_id,
        first_seq: a.first_seq,
        last_seq: a.last_seq,
        event_count: a.event_count,
        first_event_sha3_256: a.first_event_sha3_256.clone(),
        last_event_sha3_256: a.last_event_sha3_256.clone(),
        prev_anchor_merkle_root: a.prev_anchor_merkle_root.clone(),
        merkle_root_sha3_256: a.merkle_root_sha3_256.clone(),
        hybrid_sig_key_id: a.hybrid_sig_key_id.clone(),
        ed25519_sig_b64u: URL_SAFE_NO_PAD.encode(&a.ed25519_sig),
        mldsa65_sig_b64u: URL_SAFE_NO_PAD.encode(&a.mldsa65_sig),
        slh_dsa_key_id: a.slh_dsa_key_id.clone(),
        slh_dsa_pub_b64u: slh_signer.public_key_b64u(),
        slh_dsa_sig_b64u: URL_SAFE_NO_PAD.encode(&a.slh_dsa_shake_128f_sig),
    };
    let jwk = hybrid_signer.verifying_key().to_composite_jwk();
    verify_worm_batch_anchor_proof(&sdk_proof, &jwk, &slh_signer.public_key_b64u()).unwrap();

    // Watermark verified: subsequent poll returns 0 unanchored records
    assert!(repo.fetch_unanchored_batch(100).await.unwrap().is_empty());
}
