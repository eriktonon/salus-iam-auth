#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use iam_server::server_runtime::{load_optional_pqc_tls_acceptor, serve_router_auto};
use iam_server::{
    IamAppState, IamServerConfig, build_grpc_router, build_metrics_router, build_rest_router,
};
use kernel_observability::init_json_tracing;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_json_tracing("iam-server");
    let cfg = IamServerConfig::from_env();

    let state = if let Some(ref db_url) = cfg.database_url {
        let pool = PgPoolOptions::new()
            .max_connections(cfg.db_max_conns)
            .min_connections(cfg.db_min_conns)
            .acquire_timeout(Duration::from_millis(cfg.db_acquire_timeout_ms))
            .idle_timeout(Duration::from_secs(cfg.db_idle_timeout_secs))
            .connect(db_url)
            .await?;
        IamAppState::from_postgres(cfg.clone(), pool)?
    } else if cfg.is_production() {
        return Err("DATABASE_URL is required when IAM_ENV=production".into());
    } else {
        tracing::warn!(
            "DATABASE_URL not set; starting iam-server with deterministic in-memory adapters"
        );
        IamAppState::new_in_memory_with_config(cfg.clone())?
    };

    let (cert_path, key_path) = cfg.effective_tls_paths();
    let tls_acceptor = load_optional_pqc_tls_acceptor(cert_path, key_path)?;

    let rest_listener = TcpListener::bind(&cfg.http_bind).await?;
    let grpc_listener = TcpListener::bind(&cfg.grpc_bind).await?;
    let metrics_listener = TcpListener::bind(&cfg.metrics_bind).await?;

    tracing::info!(
        http_bind = %cfg.http_bind,
        grpc_bind = %cfg.grpc_bind,
        metrics_bind = %cfg.metrics_bind,
        db_max_conns = cfg.db_max_conns,
        vault_mode = %cfg.vault_mode,
        tls_pqc_enabled = tls_acceptor.is_some(),
        pqc_kat_verified = state.kat_report.verified,
        "sovereign-iam server booted fail-closed"
    );

    let rest_router = build_rest_router(state.clone());
    let grpc_router = build_grpc_router(state.clone());
    let metrics_router = build_metrics_router(state);

    tokio::select! {
        res = serve_router_auto(rest_listener, rest_router, tls_acceptor.clone()) => { res?; }
        res = serve_router_auto(grpc_listener, grpc_router, tls_acceptor) => { res?; }
        res = axum::serve(metrics_listener, metrics_router) => { res?; }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown signal received by iam-server");
        }
    }
    Ok(())
}
