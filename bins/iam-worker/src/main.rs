#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use iam_worker::{IamWorkerConfig, IamWorkerEngine, build_worker_probe_router};
use kernel_observability::init_json_tracing;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_json_tracing("iam-worker");
    let cfg = IamWorkerConfig::from_env();

    let engine = if let Some(ref db_url) = cfg.database_url {
        let connect_opts = cfg.build_pg_connect_options(db_url)?;
        let pool = PgPoolOptions::new()
            .max_connections(cfg.db_max_conns)
            .min_connections(cfg.db_min_conns)
            .acquire_timeout(Duration::from_millis(cfg.db_acquire_timeout_ms))
            .idle_timeout(Duration::from_secs(cfg.db_idle_timeout_secs))
            .connect_with(connect_opts)
            .await?;
        IamWorkerEngine::from_postgres_with_config(&cfg, pool)?
    } else if cfg.is_production() {
        return Err("DATABASE_URL is required when IAM_ENV=production".into());
    } else {
        tracing::warn!("DATABASE_URL not set; running iam-worker with seeded in-memory adapters");
        IamWorkerEngine::new_in_memory_with_config(&cfg)?
    };

    let listener = TcpListener::bind(&cfg.metrics_bind).await?;
    let probe_router = build_worker_probe_router(engine.clone());

    tracing::info!(
        metrics_bind = %cfg.metrics_bind,
        db_max_conns = cfg.db_max_conns,
        worm_anchor_interval_secs = cfg.worm_anchor_interval_secs,
        worm_anchor_batch_events = cfg.worm_anchor_batch_events,
        worm_s3_enabled = engine.worm_replicator.as_ref().is_some_and(|r| r.has_s3_sink()),
        worm_syslog_enabled = engine.worm_replicator.as_ref().is_some_and(|r| r.has_syslog_sink()),
        pqc_kat_verified = engine.kat_report.verified,
        "sovereign-iam worker booted fail-closed"
    );

    let poll_ms = cfg.poll_interval_ms.clamp(100, 60_000);
    let worm_interval = Duration::from_secs(cfg.worm_anchor_interval_secs);
    let loop_engine = engine;
    let worker_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(poll_ms));
        let mut last_worm = Instant::now()
            .checked_sub(worm_interval)
            .unwrap_or_else(Instant::now);
        loop {
            ticker.tick().await;
            if let Err(err) = loop_engine.drain_outbox_tick().await {
                tracing::error!(error = %err, "iam-worker outbox drain error");
            }
            if last_worm.elapsed() >= worm_interval {
                last_worm = Instant::now();
                if let Err(err) = loop_engine.anchor_worm_and_gc_tick().await {
                    tracing::error!(error = %err, "iam-worker WORM anchor / GC error");
                }
            }
        }
    });

    tokio::select! {
        res = axum::serve(listener, probe_router) => { res?; }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown signal received by iam-worker");
        }
    }
    worker_task.abort();
    Ok(())
}
