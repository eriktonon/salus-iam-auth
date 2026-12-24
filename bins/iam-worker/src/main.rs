#![forbid(unsafe_code)]

use std::time::Duration;

use iam_worker::{IamWorkerConfig, IamWorkerEngine, build_worker_probe_router};
use kernel_observability::init_json_tracing;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_json_tracing("iam-worker");
    let cfg = IamWorkerConfig::from_env();

    let engine = if let Some(ref db_url) = cfg.database_url {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(db_url)
            .await?;
        IamWorkerEngine::from_postgres_with_config(&cfg, pool)?
    } else if cfg.is_production() {
        return Err("DATABASE_URL is required when IAM_ENV=production".into());
    } else {
        tracing::warn!("DATABASE_URL not set; running iam-worker with in-memory adapters");
        let _ = cfg.resolve_pqc_master_seed()?;
        IamWorkerEngine::new_in_memory()?
    };

    let listener = TcpListener::bind(&cfg.metrics_bind).await?;
    let probe_router = build_worker_probe_router(engine.clone());

    tracing::info!(
        metrics_bind = %cfg.metrics_bind,
        pqc_kat_verified = engine.kat_report.verified,
        "sovereign-iam worker booted fail-closed"
    );

    let poll_ms = cfg.poll_interval_ms.clamp(100, 60_000);
    let loop_engine = engine;
    let worker_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(poll_ms));
        loop {
            ticker.tick().await;
            if let Err(err) = loop_engine.run_single_tick().await {
                tracing::error!(error = %err, "iam-worker tick error");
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
