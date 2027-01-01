#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use iam_server::server_runtime::{load_optional_pqc_tls_acceptor, serve_router_auto};
use iam_server::{
    IamAppState, IamServerConfig, build_grpc_router, build_metrics_router,
    build_pg_connect_options, build_rest_router,
};
use kernel_observability::init_json_tracing;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

/// Sub-path `/ready/health` compatibility handler on `:8462` so
/// `salus healthcheck --url http://127.0.0.1:8462/ready` verifies full DB + Vault + PQC KAT readiness.
async fn get_ready_salus_probe(State(state): State<Arc<IamAppState>>) -> Response {
    let pg_ok = match state.pg_pool.as_ref() {
        Some(pool) => sqlx::query_scalar::<_, i32>("SELECT 1")
            .persistent(false)
            .fetch_one(pool)
            .await
            .is_ok(),
        None => true,
    };
    let vault_ok = state.secret_store.health_check().await.is_ok();
    let ready = state.kat_report.verified && pg_ok && vault_ok;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if ready { "ok" } else { "degraded" },
            "ready": ready,
            "pqc_kat_verified": state.kat_report.verified,
            "postgres_ok": pg_ok,
            "vault_ok": vault_ok
        })),
    )
        .into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_json_tracing("iam-server");
    let cfg = IamServerConfig::from_env();

    let state = if let Some(ref db_url) = cfg.database_url {
        let primary_opts = build_pg_connect_options(db_url, &cfg)?;
        let pool = PgPoolOptions::new()
            .max_connections(cfg.db_max_conns)
            .min_connections(cfg.db_min_conns)
            .acquire_timeout(Duration::from_millis(cfg.db_acquire_timeout_ms))
            .idle_timeout(Duration::from_secs(cfg.db_idle_timeout_secs))
            .connect_with(primary_opts)
            .await?;

        let read_pool = if let Some(ref ro_url) = cfg.read_replica_database_url {
            let ro_opts = build_pg_connect_options(ro_url, &cfg)?;
            Some(
                PgPoolOptions::new()
                    .max_connections(cfg.db_max_conns)
                    .min_connections(cfg.db_min_conns.min(2))
                    .acquire_timeout(Duration::from_millis(cfg.db_acquire_timeout_ms))
                    .idle_timeout(Duration::from_secs(cfg.db_idle_timeout_secs))
                    .connect_with(ro_opts)
                    .await?,
            )
        } else {
            None
        };

        IamAppState::from_postgres_with_read_replica(cfg.clone(), pool, read_pool)?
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
        db_pool_mode = %cfg.db_pool_mode,
        db_stmt_cache_cap = cfg.effective_statement_cache_capacity(),
        db_max_conns = cfg.db_max_conns,
        has_read_replica = state.read_pg_pool.is_some(),
        rate_limit_backend = %cfg.rate_limit_backend,
        vault_mode = %cfg.vault_mode,
        tls_pqc_enabled = tls_acceptor.is_some(),
        pqc_kat_verified = state.kat_report.verified,
        "sovereign-iam server booted fail-closed"
    );

    let rest_router = build_rest_router(state.clone());
    let grpc_router = build_grpc_router(state.clone());
    let metrics_router = build_metrics_router(state.clone()).merge(
        Router::new()
            .route("/ready/health", get(get_ready_salus_probe))
            .with_state(state),
    );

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
