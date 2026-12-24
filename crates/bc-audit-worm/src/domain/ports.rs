use async_trait::async_trait;
use kernel_types::{KernelError, PaginationQuery, TenantId};

use crate::domain::models::{
    ChainedAuditRecord, NewAuditEvent, NewSlhDsaWormAnchor, WormAnchorRecord,
};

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
}
