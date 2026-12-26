use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::routing::get;
use axum::{Json, Router};
use http::{StatusCode, header};
use kernel_observability::{HealthResponse, ReadyResponse};
use kernel_pqc::{SUITE_ANCHOR_SLH, SUITE_SIG_HYBRID};
use sqlx::PgPool;

use crate::IamWorkerEngine;

pub(crate) async fn run_postgres_gc(pool: &PgPool) -> u64 {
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
                    let pg_ok = match e.pg_pool.as_ref() {
                        Some(p) => sqlx::query_scalar::<_, i32>("SELECT 1")
                            .fetch_one(p)
                            .await
                            .is_ok(),
                        None => true,
                    };
                    let lag = e.outbox.pending_lag().await.unwrap_or(0);
                    let ready = e.kat_report.verified && pg_ok;
                    let st = if ready {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    };
                    (
                        st,
                        Json(ReadyResponse {
                            ready,
                            pqc_kat_verified: e.kat_report.verified,
                            postgres_ok: pg_ok,
                            vault_ok: true,
                            outbox_lag_events: lag,
                        }),
                    )
                }
            }),
        )
        .route(
            "/metrics",
            get(move || async move {
                if let Some(ref p) = engine.pg_pool {
                    let total = u64::from(p.size());
                    let idle = u64::try_from(p.num_idle()).unwrap_or(0);
                    engine.metrics.db_pool_idle.store(idle, Ordering::Relaxed);
                    engine
                        .metrics
                        .db_pool_active
                        .store(total.saturating_sub(idle), Ordering::Relaxed);
                }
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
