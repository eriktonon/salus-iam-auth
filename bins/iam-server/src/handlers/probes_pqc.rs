use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use kernel_observability::{HealthResponse, HttpApiError, ReadyResponse};
use kernel_pqc::{
    CbomDocument, CbomKeyAsset, DALEK_VERSION, SUITE_ANCHOR_SLH, SUITE_KEM_768, SUITE_KEM_XWING,
    SUITE_SIG_HYBRID, SUITE_SIG_RFC10073, SUITE_TLS_HYBRID, generate_cyclonedx_cbom_with_tls,
};
use kernel_types::{KernelError, PaginationQuery};
use serde::Serialize;

use crate::auth_extract::{authenticate_request, extract_correlation_id};
use crate::auth_rbac::caller_has_scope_or_tenant_admin;
use crate::state::IamAppState;

#[derive(Debug, Serialize)]
pub struct PqcPostureDto {
    pub tls_enabled: bool,
    pub tls_group: String,
    pub kem_suite: String,
    pub xwing_kem_suite: String,
    pub hybrid_sig_suite: String,
    pub rfc10073_sig_suite: String,
    pub worm_anchor_suite: String,
    pub slh_dsa_pub_b64u: String,
    pub dalek_version: String,
    pub pqc_kat_verified: bool,
}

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
    let mut active_suites = Vec::with_capacity(6);
    if state.config.tls_enabled {
        active_suites.push(SUITE_TLS_HYBRID.to_owned());
    }
    active_suites.extend([
        SUITE_KEM_768.to_owned(),
        SUITE_KEM_XWING.to_owned(),
        SUITE_SIG_HYBRID.to_owned(),
        SUITE_SIG_RFC10073.to_owned(),
        SUITE_ANCHOR_SLH.to_owned(),
    ]);
    Ok(Json(HealthResponse {
        status: "ok".to_owned(),
        service: "sovereign-iam".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pqc_kat_verified: state.kat_report.verified,
        active_suites,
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
    state.metrics.argon2_semaphore_available.store(
        u64::try_from(state.argon2.available_permits()).unwrap_or(0),
        Ordering::Relaxed,
    );
    state
        .metrics
        .argon2_semaphore_rejected_total
        .store(state.argon2.rejected_count(), Ordering::Relaxed);

    if let Some(ref pool) = state.pg_pool {
        let total = u64::from(pool.size());
        let idle = u64::try_from(pool.num_idle()).unwrap_or(0);
        state.metrics.db_pool_idle.store(idle, Ordering::Relaxed);
        state
            .metrics
            .db_pool_active
            .store(total.saturating_sub(idle), Ordering::Relaxed);
        if let Ok(cnt) = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit.worm_anchors")
            .fetch_one(pool)
            .await
        {
            state
                .metrics
                .worm_anchors_sealed_total
                .store(u64::try_from(cnt).unwrap_or(0), Ordering::Relaxed);
        }
    } else if let Ok((tenants, _)) = state
        .tenant_repo
        .list_tenants(PaginationQuery {
            page: 1,
            limit: 100,
        })
        .await
    {
        let mut anchors_sum = 0u64;
        for t in tenants {
            if let Ok((_, cnt)) = state
                .audit_repo
                .list_worm_anchors(t.id, PaginationQuery { page: 1, limit: 1 })
                .await
            {
                anchors_sum = anchors_sum.saturating_add(cnt);
            }
        }
        state
            .metrics
            .worm_anchors_sealed_total
            .store(anchors_sum, Ordering::Relaxed);
    }

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus_text(),
    )
        .into_response()
}

pub async fn get_pqc_posture(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
) -> Result<Json<PqcPostureDto>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let _caller = authenticate_request(&state, &headers, None, false, cid).await?;
    Ok(Json(PqcPostureDto {
        tls_enabled: state.config.tls_enabled,
        tls_group: if state.config.tls_enabled {
            SUITE_TLS_HYBRID.to_owned()
        } else {
            "disabled".to_owned()
        },
        kem_suite: SUITE_KEM_768.to_owned(),
        xwing_kem_suite: SUITE_KEM_XWING.to_owned(),
        hybrid_sig_suite: SUITE_SIG_HYBRID.to_owned(),
        rfc10073_sig_suite: SUITE_SIG_RFC10073.to_owned(),
        worm_anchor_suite: SUITE_ANCHOR_SLH.to_owned(),
        slh_dsa_pub_b64u: state.worm_slh_dsa_pub_b64u.clone(),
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
    let (tenants, _) = state
        .tenant_repo
        .list_tenants(PaginationQuery {
            page: 1,
            limit: 100,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let mut assets = Vec::new();
    for t in tenants {
        let keys = state
            .tenant_repo
            .list_verifying_keys(t.id)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?;
        for k in keys {
            assets.push(CbomKeyAsset {
                bom_ref: format!("tenant-{}-{}", t.slug, k.kid),
                key_id: k.kid,
                algorithm: k.suite_id,
                status: k.status,
                not_before: k.not_before,
                expires_at: k.expires_at,
            });
        }
    }
    Ok(Json(generate_cyclonedx_cbom_with_tls(
        &state.suite_registry,
        &state.kat_report,
        &assets,
        state.config.tls_enabled,
    )))
}
