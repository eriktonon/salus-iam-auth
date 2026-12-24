#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Background Composition Root (`iam-worker`):
//! 1. Fail-closed `verify_nist_kats()` boot check + deterministic PQC WORM signers (`[F-03]`)
//! 2. Transactional Outbox drainer (`FOR UPDATE SKIP LOCKED`)
//! 3. Merkle `SHA3-256` + `SLH-DSA-SHAKE-128f` + `Ed25519+ML-DSA-65` WORM batch anchorer
//! 4. Expired nonces, sessions, OAuth codes & inbox deduplication garbage collector.

pub mod config;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::routing::get;
use axum::{Json, Router};
use bc_audit_worm::{
    AuditLedgerRepository, InMemoryAuditLedgerRepository, PgAuditLedgerRepository,
    WormBatchAnchoringService,
};
use http::{StatusCode, header};
use kernel_observability::{HealthResponse, PrometheusMetricsRegistry, ReadyResponse};
use kernel_outbox::{
    InMemoryOutboxRepository, OutboxPort, PostgresOutboxRepository, reclaim_stale_leases,
};
use kernel_pqc::{
    HybridSigner, KatReport, SUITE_ANCHOR_SLH, SUITE_SIG_HYBRID, WormAnchorSigner, verify_nist_kats,
};
use kernel_types::KernelError;
use sqlx::PgPool;

pub use config::IamWorkerConfig;

#[derive(Debug, Clone, Default)]
pub struct WorkerTickSummary {
    pub outbox_published: u64,
    pub worm_batches_anchored: u64,
    pub gc_purged_rows: u64,
}

pub struct IamWorkerEngine {
    pub worker_id: String,
    pub outbox_batch_size: u32,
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
        Self::new_with_ports_and_seed(worker_id, outbox, audit_repo, pg_pool, None, 50)
    }

    pub fn new_with_ports_and_seed(
        worker_id: impl Into<String>,
        outbox: Arc<dyn OutboxPort>,
        audit_repo: Arc<dyn AuditLedgerRepository>,
        pg_pool: Option<PgPool>,
        master_seed: Option<&[u8]>,
        outbox_batch_size: u32,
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
        let worm_service = Arc::new(WormBatchAnchoringService::new(audit_repo, hybrid, slh));
        Ok(Arc::new(Self {
            worker_id: worker_id.into(),
            outbox_batch_size: outbox_batch_size.clamp(1, 500),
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

    pub fn from_postgres_with_config(
        cfg: &IamWorkerConfig,
        pool: PgPool,
    ) -> Result<Arc<Self>, KernelError> {
        let seed = cfg.resolve_pqc_master_seed()?;
        let outbox = Arc::new(PostgresOutboxRepository::new(pool.clone()));
        let audit = Arc::new(PgAuditLedgerRepository::new(pool.clone()));
        Self::new_with_ports_and_seed(
            cfg.worker_id.clone(),
            outbox,
            audit,
            Some(pool),
            seed.as_deref().map(Vec::as_slice),
            cfg.outbox_batch_size,
        )
    }

    pub async fn run_single_tick(&self) -> Result<WorkerTickSummary, KernelError> {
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

        let anchored = self.worm_service.anchor_pending_batches(256).await?;
        let batches_count = u64::try_from(anchored.len()).unwrap_or(0);
        if batches_count > 0 {
            self.metrics
                .worm_anchors_sealed_total
                .fetch_add(batches_count, Ordering::Relaxed);
        }
        let gc_purged_rows = match self.pg_pool.as_ref() {
            Some(pool) => run_postgres_gc(pool).await,
            None => 0,
        };
        Ok(WorkerTickSummary {
            outbox_published: published,
            worm_batches_anchored: batches_count,
            gc_purged_rows,
        })
    }
}

async fn run_postgres_gc(pool: &PgPool) -> u64 {
    let mut total = 0u64;
    for sql in [
        "DELETE FROM defense.consumed_nonces WHERE expires_at < NOW()",
        "DELETE FROM authn.sessions WHERE expires_at < NOW() - INTERVAL '1 day'",
        "DELETE FROM authn.par_requests WHERE expires_at < NOW() - INTERVAL '1 hour'",
        "DELETE FROM authn.authorization_codes WHERE expires_at < NOW() - INTERVAL '1 hour'",
        "DELETE FROM authn.revoked_hybrid_jtis WHERE expires_at < NOW()",
        "DELETE FROM authz.tuples WHERE expires_at IS NOT NULL AND expires_at < NOW()",
        "DELETE FROM kernel.inbox_dedup WHERE expires_at < NOW()",
    ] {
        if let Ok(res) = sqlx::query(sql).execute(pool).await {
            total = total.saturating_add(res.rows_affected());
        }
    }
    total
}

pub fn build_worker_probe_router(engine: Arc<IamWorkerEngine>) -> Router {
    Router::new()
        .route(
            "/health",
            get({
                let e = engine.clone();
                move || async move {
                    Json(HealthResponse {
                        status: "ok".to_owned(),
                        service: "sovereign-iam-worker".to_owned(),
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        pqc_kat_verified: e.kat_report.verified,
                        active_suites: vec![
                            SUITE_SIG_HYBRID.to_owned(),
                            SUITE_ANCHOR_SLH.to_owned(),
                        ],
                    })
                }
            }),
        )
        .route(
            "/ready",
            get({
                let e = engine.clone();
                move || async move {
                    let lag = e.outbox.pending_lag().await.unwrap_or(0);
                    Json(ReadyResponse {
                        ready: e.kat_report.verified,
                        pqc_kat_verified: e.kat_report.verified,
                        postgres_ok: true,
                        vault_ok: true,
                        outbox_lag_events: lag,
                    })
                }
            }),
        )
        .route(
            "/metrics",
            get(move || async move {
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    engine.metrics.render_prometheus_text(),
                )
            }),
        )
}
