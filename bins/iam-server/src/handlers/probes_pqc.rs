use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use kernel_observability::{HealthResponse, HttpApiError, ReadyResponse};
use kernel_pqc::{
    CbomDocument, DALEK_VERSION, PqcPostureResponse, SUITE_ANCHOR_SLH, SUITE_KEM_768,
    SUITE_SIG_HYBRID, SUITE_TLS_HYBRID,
};
use kernel_types::KernelError;

use crate::auth_extract::{authenticate_request, extract_correlation_id};
use crate::auth_rbac::caller_has_scope_or_tenant_admin;
use crate::state::IamAppState;

pub async fn get_health(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
) -> Result<Json<HealthResponse>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    if !state.kat_report.verified {
        return Err(HttpApiError::new(
            KernelError::ServiceUnavailable("NIST PQC KAT self-test failed".to_owned()),
            cid,
        ));
    }
    Ok(Json(HealthResponse {
        status: "ok".to_owned(),
        service: "sovereign-iam".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pqc_kat_verified: state.kat_report.verified,
        active_suites: vec![
            SUITE_TLS_HYBRID.to_owned(),
            SUITE_KEM_768.to_owned(),
            SUITE_SIG_HYBRID.to_owned(),
            SUITE_ANCHOR_SLH.to_owned(),
        ],
    }))
}

pub async fn get_ready(State(state): State<Arc<IamAppState>>) -> Response {
    let pg_ok = match state.pg_pool.as_ref() {
        Some(pool) => sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(pool)
            .await
            .is_ok(),
        None => true,
    };
    let vault_ok = state.secret_store.health_check().await.is_ok();
    let lag = state.outbox.pending_lag().await.unwrap_or(0);
    state
        .metrics
        .outbox_pending_events
        .store(lag, Ordering::Relaxed);
    let ready = state.kat_report.verified && pg_ok && vault_ok;
    let code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(ReadyResponse {
            ready,
            pqc_kat_verified: state.kat_report.verified,
            postgres_ok: pg_ok,
            vault_ok,
            outbox_lag_events: lag,
        }),
    )
        .into_response()
}

pub async fn get_prometheus_metrics(State(state): State<Arc<IamAppState>>) -> Response {
    let lag = state.outbox.pending_lag().await.unwrap_or(0);
    state
        .metrics
        .outbox_pending_events
        .store(lag, Ordering::Relaxed);
    let text = state.metrics.render_prometheus_text();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
        .into_response()
}

pub async fn get_pqc_posture(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
) -> Result<Json<PqcPostureResponse>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let _caller = authenticate_request(&state, &headers, None, false, cid).await?;
    Ok(Json(PqcPostureResponse {
        tls_group: SUITE_TLS_HYBRID.to_owned(),
        kem_suite: SUITE_KEM_768.to_owned(),
        hybrid_sig_suite: SUITE_SIG_HYBRID.to_owned(),
        worm_anchor_suite: SUITE_ANCHOR_SLH.to_owned(),
        dalek_version: DALEK_VERSION.to_owned(),
        pqc_kat_verified: state.kat_report.verified,
    }))
}

pub async fn get_pqc_cbom(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
) -> Result<Json<CbomDocument>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let caller = authenticate_request(&state, &headers, None, false, cid).await?;
    let is_authorized = caller_has_scope_or_tenant_admin(
        &state,
        &caller,
        caller.tenant_id,
        &["iam:admin", "iam:audit:read"],
    )
    .await
    .map_err(|e| HttpApiError::new(e, cid))?;
    if !is_authorized {
        return Err(HttpApiError::new(
            KernelError::Forbidden(
                "iam:admin or iam:audit:read required for CBOM export".to_owned(),
            ),
            cid,
        ));
    }
    let cbom = state
        .tenant_service
        .export_cbom(&state.suite_registry, &state.kat_report)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(cbom))
}
