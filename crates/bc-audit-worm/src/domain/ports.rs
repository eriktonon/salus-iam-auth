use async_trait::async_trait;
use kernel_types::{KernelError, PaginationQuery, TenantId};
use uuid::Uuid;

use crate::domain::models::{
    ChainedAuditRecord, NewAuditEvent, NewSlhDsaWormAnchor, WormAnchorRecord,
};

pub const WORM_SINK_S3_OBJECT_LOCK: &str = "s3_object_lock";
pub const WORM_SINK_RFC5424_SYSLOG: &str = "rfc5424_syslog";

/// Idempotent replication watermark per `(sink_kind, tenant_id)` (`audit.worm_replication_checkpoints`, `V11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormReplicationCheckpoint {
    pub sink_kind: String,
    pub tenant_id: TenantId,
    pub last_sequence_num: i64,
    pub last_anchor_id: Option<Uuid>,
    pub last_payload_sha256: Option<String>,
    pub retry_count: i32,
    pub last_error: Option<String>,
}

/// Hexagonal WORM Audit Ledger & `SLH-DSA` Anchor Port (`sovereign-iam-api-contract.md` §4, `AD-10`).
#[async_trait]
pub trait AuditLedgerRepository: Send + Sync {
    async fn append_chained_event(
        &self,
        event: NewAuditEvent,
    ) -> Result<ChainedAuditRecord, KernelError>;

    async fn fetch_unanchored_batch(
        &self,
        limit: u32,
    ) -> Result<Vec<ChainedAuditRecord>, KernelError>;

    async fn commit_slh_dsa_worm_anchor(
        &self,
        anchor: NewSlhDsaWormAnchor,
    ) -> Result<WormAnchorRecord, KernelError>;

    async fn list_worm_anchors(
        &self,
        tenant_id: TenantId,
        page: PaginationQuery,
    ) -> Result<(Vec<WormAnchorRecord>, u64), KernelError>;

    async fn list_anchored_tenants(&self) -> Result<Vec<TenantId>, KernelError>;

    async fn list_worm_anchors_after_seq(
        &self,
        tenant_id: TenantId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<WormAnchorRecord>, KernelError>;

    async fn get_replication_cursor(
        &self,
        sink_kind: &str,
        tenant_id: TenantId,
    ) -> Result<i64, KernelError>;

    async fn upsert_replication_cursor(
        &self,
        checkpoint: WormReplicationCheckpoint,
    ) -> Result<(), KernelError>;
}
