use async_trait::async_trait;
use kernel_types::{KernelError, PaginationQuery, PrincipalId, TenantId};
use sqlx::PgPool;

use crate::adapters::pg_rows::{PgAuditEventRow, PgWormAnchorRow, encode_worm_uri_with_slh_pub};
use crate::application::hash_chain::{GENESIS_PREV_HASH, build_chained_audit_record};
use crate::domain::models::{
    ChainedAuditRecord, NewAuditEvent, NewSlhDsaWormAnchor, WormAnchorRecord,
};
use crate::domain::ports::AuditLedgerRepository;

/// Append-only WORM PostgreSQL 16 adapter for `schema: audit` (`V7__audit_worm_hash_chain.sql`).
#[derive(Clone)]
pub struct PgAuditLedgerRepository {
    pool: PgPool,
}

impl PgAuditLedgerRepository {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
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
}
