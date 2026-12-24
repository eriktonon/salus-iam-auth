use std::collections::HashSet;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::Utc;
use kernel_types::KernelError;
use sqlx::PgPool;
use uuid::Uuid;

use crate::adapters::pg_outbox::{
    claim_pending_batch, count_pending_outbox_lag, enqueue_in_tx, mark_published,
};
use crate::domain::event::{CloudEventV1, OutboxRow};

/// Hexagonal Transactional Outbox port (`AD-09`).
#[async_trait]
pub trait OutboxPort: Send + Sync {
    async fn enqueue(
        &self,
        event: CloudEventV1,
        idempotency_key: String,
    ) -> Result<Uuid, KernelError>;

    async fn pending_lag(&self) -> Result<u64, KernelError>;

    async fn claim_batch(
        &self,
        worker_id: &str,
        batch_size: i64,
    ) -> Result<Vec<OutboxRow>, KernelError>;

    async fn complete_published(&self, event_id: Uuid) -> Result<(), KernelError>;
}

#[derive(Default)]
struct OutboxMemState {
    seen_keys: HashSet<String>,
    pending: Vec<OutboxRow>,
    published: Vec<Uuid>,
}

/// Deterministic in-memory `OutboxPort` for unit and E2E tests.
#[derive(Default)]
pub struct InMemoryOutboxRepository {
    state: RwLock<OutboxMemState>,
}

impl InMemoryOutboxRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_event_types(&self) -> Result<Vec<String>, KernelError> {
        let g = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("outbox lock poisoned".to_owned()))?;
        Ok(g.pending.iter().map(|e| e.event_type.clone()).collect())
    }
}

#[async_trait]
impl OutboxPort for InMemoryOutboxRepository {
    async fn enqueue(
        &self,
        event: CloudEventV1,
        idempotency_key: String,
    ) -> Result<Uuid, KernelError> {
        event
            .validate()
            .map_err(|e| KernelError::validation(e.to_string()))?;
        let mut g = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("outbox lock poisoned".to_owned()))?;
        if !g.seen_keys.insert(idempotency_key) {
            return Ok(event.id);
        }
        let id = event.id;
        g.pending.push(OutboxRow {
            id,
            tenant_id: event.tenant_id.into_uuid(),
            spec_version: event.spec_version,
            event_type: event.event_type,
            event_source: event.event_source,
            subject: event.subject,
            data_content_type: event.data_content_type,
            payload: event.payload,
            correlation_id: event.correlation_id.into_uuid(),
            traceparent: event.traceparent,
            zookie: event.zookie.and_then(|z| i64::try_from(z.as_u64()).ok()),
            attempt_count: 0,
            max_attempts: event.max_attempts,
            created_at: Utc::now(),
        });
        Ok(id)
    }

    async fn pending_lag(&self) -> Result<u64, KernelError> {
        let g = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("outbox lock poisoned".to_owned()))?;
        let count = g
            .pending
            .iter()
            .filter(|r| !g.published.contains(&r.id))
            .count();
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn claim_batch(
        &self,
        _worker_id: &str,
        batch_size: i64,
    ) -> Result<Vec<OutboxRow>, KernelError> {
        let g = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("outbox lock poisoned".to_owned()))?;
        let take = usize::try_from(batch_size.max(1)).unwrap_or(50);
        Ok(g.pending
            .iter()
            .filter(|r| !g.published.contains(&r.id))
            .take(take)
            .cloned()
            .collect())
    }

    async fn complete_published(&self, event_id: Uuid) -> Result<(), KernelError> {
        let mut g = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("outbox lock poisoned".to_owned()))?;
        if !g.published.contains(&event_id) {
            g.published.push(event_id);
        }
        Ok(())
    }
}

/// PostgreSQL 16 `OutboxPort` backed by `kernel.outbox_events` (`FOR UPDATE SKIP LOCKED`).
#[derive(Clone)]
pub struct PostgresOutboxRepository {
    pool: PgPool,
}

impl PostgresOutboxRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl OutboxPort for PostgresOutboxRepository {
    async fn enqueue(
        &self,
        event: CloudEventV1,
        _idempotency_key: String,
    ) -> Result<Uuid, KernelError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| KernelError::Internal(e.to_string()))?;
        let id = enqueue_in_tx(&mut tx, &event)
            .await
            .map_err(|e| KernelError::Internal(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| KernelError::Internal(e.to_string()))?;
        Ok(id)
    }

    async fn pending_lag(&self) -> Result<u64, KernelError> {
        count_pending_outbox_lag(&self.pool)
            .await
            .map_err(|e| KernelError::Internal(e.to_string()))
    }

    async fn claim_batch(
        &self,
        worker_id: &str,
        batch_size: i64,
    ) -> Result<Vec<OutboxRow>, KernelError> {
        claim_pending_batch(&self.pool, worker_id, batch_size)
            .await
            .map_err(|e| KernelError::Internal(e.to_string()))
    }

    async fn complete_published(&self, event_id: Uuid) -> Result<(), KernelError> {
        mark_published(&self.pool, event_id)
            .await
            .map_err(|e| KernelError::Internal(e.to_string()))
    }
}
