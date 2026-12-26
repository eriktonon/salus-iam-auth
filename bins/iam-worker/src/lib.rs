#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Background Composition Root (`iam-worker`):
//! 1. Fail-closed `verify_nist_kats()` boot check + deterministic PQC WORM signers (`[F-03]`)
//! 2. Transactional Outbox drainer (`FOR UPDATE SKIP LOCKED`)
//! 3. Merkle `SHA3-256` + `SLH-DSA-SHAKE-128f` + `Ed25519+ML-DSA-65` WORM batch anchorer
//! 4. Expired nonces, sessions, OAuth codes & inbox deduplication garbage collector.

pub mod config;
pub mod probes;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bc_audit_worm::{
    AuditLedgerRepository, InMemoryAuditLedgerRepository, PgAuditLedgerRepository,
    WormBatchAnchoringService,
};
use kernel_observability::PrometheusMetricsRegistry;
use kernel_outbox::{
    InMemoryOutboxRepository, OutboxPort, PostgresOutboxRepository, reclaim_stale_leases,
};
use kernel_pqc::{HybridSigner, KatReport, WormAnchorSigner, verify_nist_kats};
use kernel_types::KernelError;
use sqlx::PgPool;

pub use config::IamWorkerConfig;
pub use probes::build_worker_probe_router;

#[derive(Debug, Clone, Default)]
pub struct WorkerTickSummary {
    pub outbox_published: u64,
    pub worm_batches_anchored: u64,
    pub gc_purged_rows: u64,
}

pub struct IamWorkerEngine {
    pub worker_id: String,
    pub outbox_batch_size: u32,
    pub worm_anchor_batch_events: u32,
    pub worm_anchor_interval_secs: u64,
    pub worm_slh_dsa_pub_b64u: String,
    pub kat_report: KatReport,
    pub metrics: Arc<PrometheusMetricsRegistry>,
    pub pg_pool: Option<PgPool>,
    pub outbox: Arc<dyn OutboxPort>,
    pub worm_service: Arc<WormBatchAnchoringService>,
}

impl IamWorkerEngine {
    pub fn new_with_ports(
        worker_id: impl Into<String>,
        outbox: Arc<dyn OutboxPort>,
        audit_repo: Arc<dyn AuditLedgerRepository>,
        pg_pool: Option<PgPool>,
    ) -> Result<Arc<Self>, KernelError> {
        Self::new_with_ports_and_limits(worker_id, outbox, audit_repo, pg_pool, None, 50, 1_000, 60)
    }

    pub fn new_with_ports_and_seed(
        worker_id: impl Into<String>,
        outbox: Arc<dyn OutboxPort>,
        audit_repo: Arc<dyn AuditLedgerRepository>,
        pg_pool: Option<PgPool>,
        master_seed: Option<&[u8]>,
        outbox_batch_size: u32,
    ) -> Result<Arc<Self>, KernelError> {
        Self::new_with_ports_and_limits(
            worker_id,
            outbox,
            audit_repo,
            pg_pool,
            master_seed,
            outbox_batch_size,
            1_000,
            60,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_ports_and_limits(
        worker_id: impl Into<String>,
        outbox: Arc<dyn OutboxPort>,
        audit_repo: Arc<dyn AuditLedgerRepository>,
        pg_pool: Option<PgPool>,
        master_seed: Option<&[u8]>,
        outbox_batch_size: u32,
        worm_anchor_batch_events: u32,
        worm_anchor_interval_secs: u64,
    ) -> Result<Arc<Self>, KernelError> {
        let kat_report =
            verify_nist_kats().map_err(|e| KernelError::ServiceUnavailable(e.to_string()))?;
        let metrics = Arc::new(PrometheusMetricsRegistry::new());
        metrics
            .pqc_kat_verified
            .store(kat_report.verified, Ordering::Relaxed);
        let (hybrid, slh) = match master_seed {
            Some(seed) => (
                Arc::new(
                    HybridSigner::from_master_seed("worker-worm-hybrid-01", seed)
                        .map_err(|e| KernelError::Internal(e.to_string()))?,
                ),
                Arc::new(
                    WormAnchorSigner::from_master_seed("worker-worm-slh-01", seed)
                        .map_err(|e| KernelError::Internal(e.to_string()))?,
                ),
            ),
            None => (
                Arc::new(
                    HybridSigner::generate("worker-worm-hybrid-01")
                        .map_err(|e| KernelError::Internal(e.to_string()))?,
                ),
                Arc::new(WormAnchorSigner::generate("worker-worm-slh-01")),
            ),
        };
        let worm_slh_dsa_pub_b64u = slh.public_key_b64u();
        let worm_service = Arc::new(WormBatchAnchoringService::new(audit_repo, hybrid, slh));
        Ok(Arc::new(Self {
            worker_id: worker_id.into(),
            outbox_batch_size: outbox_batch_size.clamp(1, 500),
            worm_anchor_batch_events: worm_anchor_batch_events.clamp(1, 5_000),
            worm_anchor_interval_secs: worm_anchor_interval_secs.clamp(1, 3_600),
            worm_slh_dsa_pub_b64u,
            kat_report,
            metrics,
            pg_pool,
            outbox,
            worm_service,
        }))
    }

    pub fn new_in_memory() -> Result<Arc<Self>, KernelError> {
        Self::new_with_ports(
            "iam-worker-mem-01",
            Arc::new(InMemoryOutboxRepository::new()),
            Arc::new(InMemoryAuditLedgerRepository::new()),
            None,
        )
    }

    pub fn new_in_memory_with_config(cfg: &IamWorkerConfig) -> Result<Arc<Self>, KernelError> {
        let seed = cfg.resolve_pqc_master_seed()?;
        Self::new_with_ports_and_limits(
            cfg.worker_id.clone(),
            Arc::new(InMemoryOutboxRepository::new()),
            Arc::new(InMemoryAuditLedgerRepository::new()),
            None,
            seed.as_deref().map(Vec::as_slice),
            cfg.outbox_batch_size,
            cfg.worm_anchor_batch_events,
            cfg.worm_anchor_interval_secs,
        )
    }

    pub fn from_postgres_with_config(
        cfg: &IamWorkerConfig,
        pool: PgPool,
    ) -> Result<Arc<Self>, KernelError> {
        let seed = cfg.resolve_pqc_master_seed()?;
        let outbox = Arc::new(PostgresOutboxRepository::new(pool.clone()));
        let audit = Arc::new(PgAuditLedgerRepository::new(pool.clone()));
        Self::new_with_ports_and_limits(
            cfg.worker_id.clone(),
            outbox,
            audit,
            Some(pool),
            seed.as_deref().map(Vec::as_slice),
            cfg.outbox_batch_size,
            cfg.worm_anchor_batch_events,
            cfg.worm_anchor_interval_secs,
        )
    }

    pub async fn drain_outbox_tick(&self) -> Result<u64, KernelError> {
        if let Some(ref pool) = self.pg_pool {
            let _ = reclaim_stale_leases(pool, 60).await;
        }
        let claimed = self
            .outbox
            .claim_batch(&self.worker_id, i64::from(self.outbox_batch_size))
            .await?;
        let mut published = 0u64;
        for row in claimed {
            tracing::debug!(event_id = %row.id, event_type = %row.event_type, "dispatched outbox event");
            self.outbox.complete_published(row.id).await?;
            published = published.saturating_add(1);
        }
        let lag = self.outbox.pending_lag().await.unwrap_or(0);
        self.metrics
            .outbox_pending_events
            .store(lag, Ordering::Relaxed);
        Ok(published)
    }

    pub async fn anchor_worm_and_gc_tick(&self) -> Result<(u64, u64), KernelError> {
        let anchored = self
            .worm_service
            .anchor_pending_batches(self.worm_anchor_batch_events)
            .await?;
        let batches_count = u64::try_from(anchored.len()).unwrap_or(0);
        if batches_count > 0 {
            self.metrics
                .worm_anchors_sealed_total
                .fetch_add(batches_count, Ordering::Relaxed);
        }
        let gc_purged_rows = match self.pg_pool.as_ref() {
            Some(pool) => probes::run_postgres_gc(pool).await,
            None => 0,
        };
        Ok((batches_count, gc_purged_rows))
    }

    pub async fn run_single_tick(&self) -> Result<WorkerTickSummary, KernelError> {
        let outbox_published = self.drain_outbox_tick().await?;
        let (worm_batches_anchored, gc_purged_rows) = self.anchor_worm_and_gc_tick().await?;
        Ok(WorkerTickSummary {
            outbox_published,
            worm_batches_anchored,
            gc_purged_rows,
        })
    }
}
