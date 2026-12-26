use std::collections::BTreeMap;
use std::sync::Arc;

use kernel_pqc::{
    CTX_WORM_ANCHOR, HybridSigner, SUITE_ANCHOR_SLH, SUITE_SIG_HYBRID, WormAnchorSigner,
};
use kernel_types::{KernelError, PaginationQuery, TenantId};
use uuid::Uuid;

use crate::application::hash_chain::{GENESIS_PREV_HASH, verify_audit_hash_chain};
use crate::application::merkle::compute_merkle_root_sha3_256;
use crate::domain::models::{ChainedAuditRecord, NewSlhDsaWormAnchor, WormAnchorRecord};
use crate::domain::ports::AuditLedgerRepository;

/// Canonical deterministic WORM batch transcript matching `iam-pqc-sdk::build_canonical_worm_batch_transcript`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_worm_batch_transcript(
    tenant_id: TenantId,
    first_seq: i64,
    last_seq: i64,
    event_count: i32,
    first_event_sha3_256: &str,
    last_event_sha3_256: &str,
    prev_anchor_merkle_root: &str,
    merkle_root_sha3_256: &str,
) -> Vec<u8> {
    format!(
        "sovereign-iam-worm-batch-v1|{tenant_id}|{first_seq}|{last_seq}|{event_count}|\
         {first_event_sha3_256}|{last_event_sha3_256}|{prev_anchor_merkle_root}|{merkle_root_sha3_256}"
    )
    .into_bytes()
}

/// Computes binary Merkle root and dual-signs with `Ed25519 + ML-DSA-65` AND `SLH-DSA-SHAKE-128f` (`AD-10`).
pub fn seal_tenant_worm_anchor_batch(
    tenant_events: &[ChainedAuditRecord],
    prev_anchor_merkle_root: &str,
    hybrid_signer: &HybridSigner,
    slh_dsa_signer: &WormAnchorSigner,
) -> Result<NewSlhDsaWormAnchor, KernelError> {
    if tenant_events.is_empty() {
        return Err(KernelError::validation(
            "cannot seal empty WORM audit batch",
        ));
    }
    verify_audit_hash_chain(tenant_events)?;

    let first = &tenant_events[0];
    let last = &tenant_events[tenant_events.len() - 1];
    let event_count = i32::try_from(tenant_events.len())
        .map_err(|_| KernelError::validation("audit batch size overflow"))?;

    let leaf_hashes: Vec<String> = tenant_events
        .iter()
        .map(|e| e.event_sha3_256.clone())
        .collect();
    let merkle_root_sha3_256 = compute_merkle_root_sha3_256(&leaf_hashes)?;

    let transcript = build_worm_batch_transcript(
        first.tenant_id,
        first.chain_seq,
        last.chain_seq,
        event_count,
        &first.event_sha3_256,
        &last.event_sha3_256,
        prev_anchor_merkle_root,
        &merkle_root_sha3_256,
    );

    let hybrid_sig = hybrid_signer.sign_with_context(&transcript, CTX_WORM_ANCHOR)?;
    let slh_dsa_sig = slh_dsa_signer.sign_raw_transcript(&transcript)?;

    Ok(NewSlhDsaWormAnchor {
        id: Uuid::now_v7(),
        tenant_id: first.tenant_id,
        first_seq: first.chain_seq,
        last_seq: last.chain_seq,
        event_count,
        first_event_sha3_256: first.event_sha3_256.clone(),
        last_event_sha3_256: last.event_sha3_256.clone(),
        prev_anchor_merkle_root: prev_anchor_merkle_root.to_owned(),
        merkle_root_sha3_256,
        hybrid_sig_key_id: hybrid_signer.key_id().to_owned(),
        hybrid_sig_suite: SUITE_SIG_HYBRID.to_owned(),
        ed25519_sig: hybrid_sig.classical_ed25519.to_vec(),
        mldsa65_sig: hybrid_sig.pqc_mldsa65,
        slh_dsa_key_id: slh_dsa_signer.key_id().to_owned(),
        slh_dsa_pub_b64u: slh_dsa_signer.public_key_b64u(),
        slh_dsa_suite: SUITE_ANCHOR_SLH.to_owned(),
        slh_dsa_shake_128f_sig: slh_dsa_sig,
        external_worm_object_uri: None,
    })
}

/// Async worker orchestrator draining unanchored audit events and committing `SLH-DSA` WORM receipts.
pub struct WormBatchAnchoringService {
    repo: Arc<dyn AuditLedgerRepository>,
    hybrid_signer: Arc<HybridSigner>,
    slh_dsa_signer: Arc<WormAnchorSigner>,
}

impl WormBatchAnchoringService {
    #[must_use]
    pub fn new(
        repo: Arc<dyn AuditLedgerRepository>,
        hybrid_signer: Arc<HybridSigner>,
        slh_dsa_signer: Arc<WormAnchorSigner>,
    ) -> Self {
        Self {
            repo,
            hybrid_signer,
            slh_dsa_signer,
        }
    }

    pub async fn anchor_pending_batches(
        &self,
        batch_limit: u32,
    ) -> Result<Vec<WormAnchorRecord>, KernelError> {
        let unanchored = self.repo.fetch_unanchored_batch(batch_limit).await?;
        if unanchored.is_empty() {
            return Ok(Vec::new());
        }

        let mut by_tenant: BTreeMap<TenantId, Vec<ChainedAuditRecord>> = BTreeMap::new();
        for rec in unanchored {
            by_tenant.entry(rec.tenant_id).or_default().push(rec);
        }

        let mut committed = Vec::with_capacity(by_tenant.len());
        for (tenant_id, mut events) in by_tenant {
            events.sort_by_key(|e| e.chain_seq);
            let (prev_anchors, _) = self
                .repo
                .list_worm_anchors(tenant_id, PaginationQuery { page: 1, limit: 1 })
                .await?;
            let prev_root = prev_anchors.first().map_or_else(
                || GENESIS_PREV_HASH.to_owned(),
                |a| a.merkle_root_sha3_256.clone(),
            );

            let new_anchor = seal_tenant_worm_anchor_batch(
                &events,
                &prev_root,
                &self.hybrid_signer,
                &self.slh_dsa_signer,
            )?;
            let rec = self.repo.commit_slh_dsa_worm_anchor(new_anchor).await?;
            committed.push(rec);
        }

        Ok(committed)
    }
}
