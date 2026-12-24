use sqlx::PgPool;
use uuid::Uuid;

use crate::domain::error::OutboxError;
use crate::domain::event::InboxDedupEntry;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboxRecordOutcome {
    FirstTimeRecorded,
    DuplicateDetected {
        cached_status: Option<i16>,
        cached_response: Option<serde_json::Value>,
    },
}

/// Idempotent consumer & HTTP `Idempotency-Key` deduplicator (`kernel.inbox_dedup`, `AD-09`).
#[derive(Clone)]
pub struct InboxDeduplicator {
    pool: PgPool,
}

impl InboxDeduplicator {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn try_record(
        &self,
        entry: &InboxDedupEntry,
    ) -> Result<InboxRecordOutcome, OutboxError> {
        let ttl = entry.ttl_seconds.clamp(60, 604_800);
        let inserted: Option<Uuid> = sqlx::query_scalar(
            r#"
            INSERT INTO kernel.inbox_dedup (
                id, tenant_id, consumer_name, idempotency_key,
                request_payload_sha256, response_status_code, response_snapshot,
                correlation_id, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW() + ($9 * INTERVAL '1 second'))
            ON CONFLICT (tenant_id, consumer_name, idempotency_key) DO NOTHING
            RETURNING id
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(entry.tenant_id.into_uuid())
        .bind(&entry.consumer_name)
        .bind(&entry.idempotency_key)
        .bind(&entry.request_payload_sha256)
        .bind(entry.response_status_code)
        .bind(&entry.response_snapshot)
        .bind(entry.correlation_id.into_uuid())
        .bind(ttl)
        .fetch_optional(&self.pool)
        .await?;

        if inserted.is_some() {
            return Ok(InboxRecordOutcome::FirstTimeRecorded);
        }

        let existing: Option<(Option<i16>, Option<serde_json::Value>)> = sqlx::query_as(
            r#"
            SELECT response_status_code, response_snapshot
            FROM kernel.inbox_dedup
            WHERE tenant_id = $1 AND consumer_name = $2 AND idempotency_key = $3
            "#,
        )
        .bind(entry.tenant_id.into_uuid())
        .bind(&entry.consumer_name)
        .bind(&entry.idempotency_key)
        .fetch_optional(&self.pool)
        .await?;

        let (cached_status, cached_response) = existing.unwrap_or((None, None));
        Ok(InboxRecordOutcome::DuplicateDetected {
            cached_status,
            cached_response,
        })
    }

    pub async fn purge_expired(&self, limit: i64) -> Result<u64, OutboxError> {
        let res = sqlx::query(
            r#"
            DELETE FROM kernel.inbox_dedup
            WHERE id IN (
                SELECT id FROM kernel.inbox_dedup
                WHERE expires_at <= NOW()
                ORDER BY expires_at ASC
                LIMIT $1
            )
            "#,
        )
        .bind(limit.clamp(1, 5000))
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }
}
