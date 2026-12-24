use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::application::backoff::compute_backoff_seconds;
use crate::domain::error::OutboxError;
use crate::domain::event::{CloudEventV1, OutboxRow};

/// Enqueues a CloudEvents v1.0 record into `kernel.outbox_events` inside the caller's ACID transaction (`AD-09`).
pub async fn enqueue_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    event: &CloudEventV1,
) -> Result<Uuid, OutboxError> {
    event.validate()?;
    let zookie_i64 = event.zookie.and_then(|z| i64::try_from(z.as_u64()).ok());

    let id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO kernel.outbox_events (
            id, tenant_id, spec_version, event_type, event_source, subject,
            data_content_type, payload, correlation_id, traceparent, zookie,
            status, max_attempts
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', $12)
        RETURNING id
        "#,
    )
    .bind(event.id)
    .bind(event.tenant_id.into_uuid())
    .bind(&event.spec_version)
    .bind(&event.event_type)
    .bind(&event.event_source)
    .bind(&event.subject)
    .bind(&event.data_content_type)
    .bind(&event.payload)
    .bind(event.correlation_id.into_uuid())
    .bind(&event.traceparent)
    .bind(zookie_i64)
    .bind(event.max_attempts)
    .fetch_one(&mut **tx)
    .await?;

    Ok(id)
}

/// Atomically claims pending events via `FOR UPDATE SKIP LOCKED` and immediately releases the PG16 connection.
pub async fn claim_pending_batch(
    pool: &PgPool,
    worker_id: &str,
    batch_size: i64,
) -> Result<Vec<OutboxRow>, OutboxError> {
    let clamped = batch_size.clamp(1, 200);
    let rows = sqlx::query_as::<_, OutboxRow>(
        r#"
        WITH claimed AS (
            SELECT id
            FROM kernel.outbox_events
            WHERE status = 'pending'
              AND next_attempt_at <= NOW()
            ORDER BY next_attempt_at ASC, created_at ASC
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        UPDATE kernel.outbox_events AS o
        SET status        = 'processing',
            locked_by     = $2,
            locked_at     = NOW(),
            attempt_count = o.attempt_count + 1
        FROM claimed
        WHERE o.id = claimed.id
        RETURNING o.id, o.tenant_id, o.spec_version, o.event_type, o.event_source,
                  o.subject, o.data_content_type, o.payload, o.correlation_id,
                  o.traceparent, o.zookie, o.attempt_count, o.max_attempts, o.created_at
        "#,
    )
    .bind(clamped)
    .bind(worker_id)
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

pub async fn mark_published(pool: &PgPool, event_id: Uuid) -> Result<(), OutboxError> {
    sqlx::query(
        r#"
        UPDATE kernel.outbox_events
        SET status       = 'published',
            published_at = NOW(),
            locked_by    = NULL,
            locked_at    = NULL,
            last_error   = NULL
        WHERE id = $1
        "#,
    )
    .bind(event_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Schedules exponential backoff retry or quarantines into `kernel.dlq_events` when `attempt_count >= max_attempts`.
pub async fn mark_retry_or_dlq(
    pool: &PgPool,
    row: &OutboxRow,
    failure_reason: &str,
) -> Result<(), OutboxError> {
    let safe_err: String = failure_reason.chars().take(1024).collect();
    let mut tx = pool.begin().await?;

    if row.attempt_count >= row.max_attempts {
        sqlx::query(
            r#"
            UPDATE kernel.outbox_events
            SET status     = 'dead_letter',
                locked_by  = NULL,
                locked_at  = NULL,
                last_error = $2
            WHERE id = $1
            "#,
        )
        .bind(row.id)
        .bind(&safe_err)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO kernel.dlq_events (
                id, outbox_event_id, tenant_id, event_type, event_source,
                payload, correlation_id, traceparent, failure_reason, total_attempts
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (outbox_event_id) DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(row.id)
        .bind(row.tenant_id)
        .bind(&row.event_type)
        .bind(&row.event_source)
        .bind(&row.payload)
        .bind(row.correlation_id)
        .bind(&row.traceparent)
        .bind(&safe_err)
        .bind(row.attempt_count)
        .execute(&mut *tx)
        .await?;
    } else {
        let backoff = compute_backoff_seconds(row.attempt_count);
        sqlx::query(
            r#"
            UPDATE kernel.outbox_events
            SET status          = 'pending',
                next_attempt_at = NOW() + ($2 * INTERVAL '1 second'),
                locked_by       = NULL,
                locked_at       = NULL,
                last_error      = $3
            WHERE id = $1
            "#,
        )
        .bind(row.id)
        .bind(backoff)
        .bind(&safe_err)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(())
}

pub async fn reclaim_stale_leases(
    pool: &PgPool,
    stale_after_seconds: i64,
) -> Result<u64, OutboxError> {
    let clamped = stale_after_seconds.clamp(10, 3600);
    let res = sqlx::query(
        r#"
        UPDATE kernel.outbox_events
        SET status     = 'pending',
            locked_by  = NULL,
            locked_at  = NULL,
            last_error = COALESCE(last_error, 'reclaimed stale worker lease')
        WHERE status = 'processing'
          AND locked_at IS NOT NULL
          AND locked_at < NOW() - ($1 * INTERVAL '1 second')
        "#,
    )
    .bind(clamped)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

pub async fn count_pending_outbox_lag(pool: &PgPool) -> Result<u64, OutboxError> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM kernel.outbox_events WHERE status = 'pending'")
            .fetch_one(pool)
            .await?;
    Ok(u64::try_from(count.max(0)).unwrap_or(0))
}
