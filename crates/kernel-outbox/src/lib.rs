#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::pg_inbox::{InboxDeduplicator, InboxRecordOutcome};
pub use adapters::pg_outbox::{
    claim_pending_batch, count_pending_outbox_lag, enqueue_in_tx, mark_published,
    mark_retry_or_dlq, reclaim_stale_leases,
};
pub use adapters::port::{InMemoryOutboxRepository, OutboxPort, PostgresOutboxRepository};
pub use application::backoff::compute_backoff_seconds;
pub use domain::error::OutboxError;
pub use domain::event::{CloudEventV1, InboxDedupEntry, OutboxRow};
