use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::Utc;
use kernel_types::{KernelError, PaginationQuery, TenantId};

use crate::application::hash_chain::{GENESIS_PREV_HASH, build_chained_audit_record};
use crate::domain::models::{
    ChainedAuditRecord, NewAuditEvent, NewSlhDsaWormAnchor, WormAnchorRecord,
};
use crate::domain::ports::AuditLedgerRepository;

#[derive(Default)]
struct AuditStoreState {
    events: HashMap<TenantId, Vec<ChainedAuditRecord>>,
    anchors: HashMap<TenantId, Vec<WormAnchorRecord>>,
}

/// Append-only WORM in-memory `AuditLedgerRepository` (zero mutation/deletion operations).
#[derive(Default)]
pub struct InMemoryAuditLedgerRepository {
    state: RwLock<AuditStoreState>,
}

impl InMemoryAuditLedgerRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AuditLedgerRepository for InMemoryAuditLedgerRepository {
    async fn append_chained_event(
        &self,
        event: NewAuditEvent,
    ) -> Result<ChainedAuditRecord, KernelError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("audit lock poisoned".to_owned()))?;
        let chain = guard.events.entry(event.tenant_id).or_default();
        let (next_seq, prev_hash) = match chain.last() {
            None => (1_i64, GENESIS_PREV_HASH.to_owned()),
            Some(last) => (last.chain_seq + 1, last.event_sha3_256.clone()),
        };
        let record = build_chained_audit_record(next_seq, prev_hash, event)?;
        chain.push(record.clone());
        Ok(record)
    }

    async fn fetch_unanchored_batch(
        &self,
        limit: u32,
    ) -> Result<Vec<ChainedAuditRecord>, KernelError> {
        let guard = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("audit lock poisoned".to_owned()))?;
        let cap = limit.clamp(1, 1000) as usize;
        let mut out = Vec::new();

        for (tenant_id, chain) in &guard.events {
            let max_anchored_seq = guard
                .anchors
                .get(tenant_id)
                .and_then(|list| list.iter().map(|a| a.last_seq).max())
                .unwrap_or(0);
            for rec in chain {
                if rec.chain_seq > max_anchored_seq {
                    out.push(rec.clone());
                    if out.len() >= cap {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    async fn commit_slh_dsa_worm_anchor(
        &self,
        anchor: NewSlhDsaWormAnchor,
    ) -> Result<WormAnchorRecord, KernelError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("audit lock poisoned".to_owned()))?;
        let list = guard.anchors.entry(anchor.tenant_id).or_default();
        if list
            .iter()
            .any(|a| a.first_seq == anchor.first_seq || a.last_seq == anchor.last_seq)
        {
            return Err(KernelError::Conflict(
                "duplicate WORM anchor sequence boundary".to_owned(),
            ));
        }

        let rec = WormAnchorRecord {
            id: anchor.id,
            tenant_id: anchor.tenant_id,
            first_seq: anchor.first_seq,
            last_seq: anchor.last_seq,
            event_count: anchor.event_count,
            first_event_sha3_256: anchor.first_event_sha3_256,
            last_event_sha3_256: anchor.last_event_sha3_256,
            prev_anchor_merkle_root: anchor.prev_anchor_merkle_root,
            merkle_root_sha3_256: anchor.merkle_root_sha3_256,
            hybrid_sig_key_id: anchor.hybrid_sig_key_id,
            hybrid_sig_suite: anchor.hybrid_sig_suite,
            ed25519_sig: anchor.ed25519_sig,
            mldsa65_sig: anchor.mldsa65_sig,
            slh_dsa_key_id: anchor.slh_dsa_key_id,
            slh_dsa_pub_b64u: anchor.slh_dsa_pub_b64u,
            slh_dsa_suite: anchor.slh_dsa_suite,
            slh_dsa_shake_128f_sig: anchor.slh_dsa_shake_128f_sig,
            external_worm_object_uri: anchor.external_worm_object_uri,
            anchored_at: Utc::now(),
        };
        list.push(rec.clone());
        Ok(rec)
    }

    async fn list_worm_anchors(
        &self,
        tenant_id: TenantId,
        page: PaginationQuery,
    ) -> Result<(Vec<WormAnchorRecord>, u64), KernelError> {
        let page = page.validate()?;
        let guard = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("audit lock poisoned".to_owned()))?;
        let mut items = guard.anchors.get(&tenant_id).cloned().unwrap_or_default();
        items.sort_by_key(|a| std::cmp::Reverse(a.last_seq));
        let total = items.len() as u64;
        let start = usize::try_from(page.offset()).unwrap_or(0);
        let sliced = items
            .into_iter()
            .skip(start)
            .take(page.limit as usize)
            .collect();
        Ok((sliced, total))
    }
}
