use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use kernel_types::{KernelError, PaginationQuery, PrincipalId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::adapters::pg_rows::{PgAuditEventRow, PgWormAnchorRow, encode_worm_uri_with_slh_pub};
use crate::application::hash_chain::{GENESIS_PREV_HASH, build_chained_audit_record};
use crate::domain::models::{
    ChainedAuditRecord, NewAuditEvent, NewSlhDsaWormAnchor, WormAnchorRecord,
};
use crate::domain::ports::{AuditLedgerRepository, WormReplicationCheckpoint};

/// Append-only WORM PostgreSQL 16 adapter for `schema: audit` (`V7__audit_worm_hash_chain.sql` & `V11`).
#[derive(Clone)]
pub struct PgAuditLedgerRepository {
    pool: PgPool,
    fallback_cursors: Arc<RwLock<HashMap<(String, TenantId), i64>>>,
}

impl PgAuditLedgerRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            fallback_cursors: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn read_fallback_cursor(&self, sink_kind: &str, tenant_id: TenantId) -> i64 {
        self.fallback_cursors
            .read()
            .ok()
            .and_then(|g| g.get(&(sink_kind.to_owned(), tenant_id)).copied())
            .unwrap_or(0)
    }

    fn store_fallback_cursor(&self, sink_kind: &str, tenant_id: TenantId, seq: i64) {
        if let Ok(mut g) = self.fallback_cursors.write() {
            let entry = g.entry((sink_kind.to_owned(), tenant_id)).or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
        }
    }
}

#[async_trait]
impl AuditLedgerRepository for PgAuditLedgerRepository {
    async fn append_chained_event(
        &self,
        event: NewAuditEvent,
    ) -> Result<ChainedAuditRecord, KernelError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| KernelError::Internal(format!("audit tx begin: {e}")))?;

        let tail: Option<(i64, String)> = sqlx::query_as(
            r#"
            SELECT chain_seq, event_sha3_256
            FROM audit.events
            WHERE tenant_id = $1
            ORDER BY chain_seq DESC
            LIMIT 1
            FOR UPDATE
            "#,
        )
        .bind(event.tenant_id.into_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| KernelError::Internal(format!("audit tail lock: {e}")))?;

        let (next_seq, prev_hash) = match tail {
            None => (1_i64, GENESIS_PREV_HASH.to_owned()),
            Some((seq, hash)) => (seq + 1, hash),
        };
        let rec = build_chained_audit_record(next_seq, prev_hash, event)?;

        sqlx::query(
            r#"
            INSERT INTO audit.events (
                id, tenant_id, chain_seq, event_category, event_action, outcome,
                actor_principal_id, actor_client_id, target_type, target_id,
                client_ip, transport_pqc_suite, correlation_id, traceparent,
                event_payload, prev_event_hash, event_sha3_256, occurred_at
            )
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
            "#,
        )
        .bind(rec.id)
        .bind(rec.tenant_id.into_uuid())
        .bind(rec.chain_seq)
        .bind(rec.event_category.as_str())
        .bind(&rec.event_action)
        .bind(rec.outcome.as_str())
        .bind(rec.actor_principal_id.map(PrincipalId::into_uuid))
        .bind(&rec.actor_client_id)
        .bind(&rec.target_type)
        .bind(&rec.target_id)
        .bind(&rec.client_ip)
        .bind(&rec.transport_pqc_suite)
        .bind(rec.correlation_id.into_uuid())
        .bind(&rec.traceparent)
        .bind(&rec.event_payload)
        .bind(&rec.prev_event_hash)
        .bind(&rec.event_sha3_256)
        .bind(rec.occurred_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| KernelError::Internal(format!("audit insert: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| KernelError::Internal(format!("audit tx commit: {e}")))?;
        Ok(rec)
    }

    async fn fetch_unanchored_batch(
        &self,
        limit: u32,
    ) -> Result<Vec<ChainedAuditRecord>, KernelError> {
        let rows = sqlx::query_as::<_, PgAuditEventRow>(
            r#"
            SELECT e.id, e.tenant_id, e.chain_seq, e.event_category, e.event_action, e.outcome,
                   e.actor_principal_id, e.actor_client_id, e.target_type, e.target_id,
                   e.client_ip, e.transport_pqc_suite, e.correlation_id, e.traceparent,
                   e.event_payload, e.prev_event_hash, e.event_sha3_256, e.occurred_at
            FROM audit.events e
            WHERE e.chain_seq > COALESCE(
                (SELECT MAX(w.last_seq) FROM audit.worm_anchors w WHERE w.tenant_id = e.tenant_id),
                0
            )
            ORDER BY e.tenant_id ASC, e.chain_seq ASC
            LIMIT $1
            "#,
        )
        .bind(i64::from(limit.clamp(1, 1000)))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("fetch_unanchored_batch: {e}")))?;

        rows.into_iter().map(PgAuditEventRow::into_domain).collect()
    }

    async fn commit_slh_dsa_worm_anchor(
        &self,
        anchor: NewSlhDsaWormAnchor,
    ) -> Result<WormAnchorRecord, KernelError> {
        let encoded_uri = encode_worm_uri_with_slh_pub(
            anchor.external_worm_object_uri.as_deref(),
            &anchor.slh_dsa_pub_b64u,
        );
        let row = sqlx::query_as::<_, PgWormAnchorRow>(
            r#"
            INSERT INTO audit.worm_anchors (
                id, tenant_id, first_seq, last_seq, event_count,
                first_event_sha3_256, last_event_sha3_256, prev_anchor_merkle_root,
                merkle_root_sha3_256, hybrid_sig_key_id, hybrid_sig_suite,
                ed25519_sig, mldsa65_sig, slh_dsa_key_id, slh_dsa_suite,
                slh_dsa_shake_128f_sig, external_worm_object_uri
            )
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
            RETURNING id, tenant_id, first_seq, last_seq, event_count,
                      first_event_sha3_256, last_event_sha3_256, prev_anchor_merkle_root,
                      merkle_root_sha3_256, hybrid_sig_key_id, hybrid_sig_suite,
                      ed25519_sig, mldsa65_sig, slh_dsa_key_id, slh_dsa_suite,
                      slh_dsa_shake_128f_sig, external_worm_object_uri, anchored_at
            "#,
        )
        .bind(anchor.id)
        .bind(anchor.tenant_id.into_uuid())
        .bind(anchor.first_seq)
        .bind(anchor.last_seq)
        .bind(anchor.event_count)
        .bind(&anchor.first_event_sha3_256)
        .bind(&anchor.last_event_sha3_256)
        .bind(&anchor.prev_anchor_merkle_root)
        .bind(&anchor.merkle_root_sha3_256)
        .bind(&anchor.hybrid_sig_key_id)
        .bind(&anchor.hybrid_sig_suite)
        .bind(&anchor.ed25519_sig)
        .bind(&anchor.mldsa65_sig)
        .bind(&anchor.slh_dsa_key_id)
        .bind(&anchor.slh_dsa_suite)
        .bind(&anchor.slh_dsa_shake_128f_sig)
        .bind(&encoded_uri)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| KernelError::Conflict(format!("commit_slh_dsa_worm_anchor: {e}")))?;

        Ok(WormAnchorRecord::from(row))
    }

    async fn list_worm_anchors(
        &self,
        tenant_id: TenantId,
        page: PaginationQuery,
    ) -> Result<(Vec<WormAnchorRecord>, u64), KernelError> {
        let page = page.validate()?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit.worm_anchors WHERE tenant_id = $1")
                .bind(tenant_id.into_uuid())
                .fetch_one(&self.pool)
                .await
                .map_err(|e| KernelError::Internal(format!("count worm_anchors: {e}")))?;

        let rows = sqlx::query_as::<_, PgWormAnchorRow>(
            r#"
            SELECT id, tenant_id, first_seq, last_seq, event_count,
                   first_event_sha3_256, last_event_sha3_256, prev_anchor_merkle_root,
                   merkle_root_sha3_256, hybrid_sig_key_id, hybrid_sig_suite,
                   ed25519_sig, mldsa65_sig, slh_dsa_key_id, slh_dsa_suite,
                   slh_dsa_shake_128f_sig, external_worm_object_uri, anchored_at
            FROM audit.worm_anchors
            WHERE tenant_id = $1
            ORDER BY anchored_at DESC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(tenant_id.into_uuid())
        .bind(page.limit_i64())
        .bind(page.offset())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("list_worm_anchors: {e}")))?;

        Ok((
            rows.into_iter().map(WormAnchorRecord::from).collect(),
            u64::try_from(total.max(0)).unwrap_or(0),
        ))
    }

    async fn list_anchored_tenants(&self) -> Result<Vec<TenantId>, KernelError> {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT tenant_id FROM audit.worm_anchors ORDER BY tenant_id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("list_anchored_tenants: {e}")))?;
        Ok(ids.into_iter().map(TenantId::from_uuid).collect())
    }

    async fn list_worm_anchors_after_seq(
        &self,
        tenant_id: TenantId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<WormAnchorRecord>, KernelError> {
        let rows = sqlx::query_as::<_, PgWormAnchorRow>(
            r#"
            SELECT id, tenant_id, first_seq, last_seq, event_count,
                   first_event_sha3_256, last_event_sha3_256, prev_anchor_merkle_root,
                   merkle_root_sha3_256, hybrid_sig_key_id, hybrid_sig_suite,
                   ed25519_sig, mldsa65_sig, slh_dsa_key_id, slh_dsa_suite,
                   slh_dsa_shake_128f_sig, external_worm_object_uri, anchored_at
            FROM audit.worm_anchors
            WHERE tenant_id = $1 AND last_seq > $2
            ORDER BY last_seq ASC
            LIMIT $3
            "#,
        )
        .bind(tenant_id.into_uuid())
        .bind(after_seq)
        .bind(i64::from(limit.clamp(1, 1000)))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("list_worm_anchors_after_seq: {e}")))?;

        Ok(rows.into_iter().map(WormAnchorRecord::from).collect())
    }

    async fn get_replication_cursor(
        &self,
        sink_kind: &str,
        tenant_id: TenantId,
    ) -> Result<i64, KernelError> {
        let mem_cursor = self.read_fallback_cursor(sink_kind, tenant_id);
        let res = sqlx::query_scalar::<_, i64>(
            r#"
            SELECT last_sequence_num
            FROM audit.worm_replication_checkpoints
            WHERE sink_kind = $1 AND tenant_id = $2
            "#,
        )
        .bind(sink_kind)
        .bind(tenant_id.into_uuid())
        .fetch_optional(&self.pool)
        .await;

        match res {
            Ok(Some(seq)) => {
                let best = seq.max(mem_cursor);
                self.store_fallback_cursor(sink_kind, tenant_id, best);
                Ok(best)
            }
            Ok(None) => Ok(mem_cursor),
            Err(e) if is_pg_schema_compat_fallback(&e) => Ok(mem_cursor),
            Err(e) => Err(KernelError::Internal(format!(
                "get_replication_cursor: {e}"
            ))),
        }
    }

    async fn upsert_replication_cursor(
        &self,
        checkpoint: WormReplicationCheckpoint,
    ) -> Result<(), KernelError> {
        self.store_fallback_cursor(
            &checkpoint.sink_kind,
            checkpoint.tenant_id,
            checkpoint.last_sequence_num,
        );
        let res = sqlx::query(
            r#"
            INSERT INTO audit.worm_replication_checkpoints (
                sink_kind, tenant_id, last_sequence_num, last_anchor_id,
                last_payload_sha256, updated_at, retry_count, last_error
            )
            VALUES ($1, $2, $3, $4, $5, NOW(), $6, $7)
            ON CONFLICT (sink_kind, tenant_id) DO UPDATE
            SET last_sequence_num = GREATEST(
                    audit.worm_replication_checkpoints.last_sequence_num,
                    EXCLUDED.last_sequence_num
                ),
                last_anchor_id = COALESCE(EXCLUDED.last_anchor_id, audit.worm_replication_checkpoints.last_anchor_id),
                last_payload_sha256 = COALESCE(EXCLUDED.last_payload_sha256, audit.worm_replication_checkpoints.last_payload_sha256),
                updated_at = NOW(),
                retry_count = EXCLUDED.retry_count,
                last_error = EXCLUDED.last_error
            "#,
        )
        .bind(&checkpoint.sink_kind)
        .bind(checkpoint.tenant_id.into_uuid())
        .bind(checkpoint.last_sequence_num)
        .bind(checkpoint.last_anchor_id)
        .bind(&checkpoint.last_payload_sha256)
        .bind(checkpoint.retry_count.max(0))
        .bind(&checkpoint.last_error)
        .execute(&self.pool)
        .await;

        match res {
            Ok(_) => Ok(()),
            Err(e) if is_pg_schema_compat_fallback(&e) => Ok(()),
            Err(e) => Err(KernelError::Internal(format!(
                "upsert_replication_cursor: {e}"
            ))),
        }
    }
}

fn is_pg_schema_compat_fallback(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|c| matches!(c.as_ref(), "42P01" | "42703" | "42P10"))
}
