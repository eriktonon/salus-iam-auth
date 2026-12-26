use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_audit_worm::AuditEventCategory;
use bc_authn_oidc::{LoginInput, RegisterInput, build_phantom_set_cookie_header_with_policy};
use bc_bot_defense::ProtectedAction;
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_types::KernelError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_extract::{
    PeerClientIp, authenticate_request, enforce_bot_defense_gate, extract_client_ip,
    extract_correlation_id, record_audit_best_effort,
};
use crate::handlers::users_admin_roles::resolve_principal_direct_roles;
use crate::state::IamAppState;

#[derive(Debug, Deserialize)]
pub struct RegisterDto {
    pub email: String,
    pub password: String,
    pub display_name: String,
}

#[derive(Debug, Serialize)]
pub struct PrincipalSummaryDto {
    pub principal_id: Uuid,
    pub tenant_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct LoginDto {
    pub email: String,
    pub password: String,
    pub totp_code: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SessionSummaryDto {
    pub session_id: Uuid,
    pub issued_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub transport_pqc_suite: String,
}

#[derive(Debug, Serialize)]
pub struct LoginRespDto {
    pub principal_id: Uuid,
    pub tenant_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub mfa_totp_enabled: bool,
    pub amr: Vec<String>,
    pub direct_roles: Vec<String>,
    pub session: SessionSummaryDto,
}

#[derive(Debug, Serialize)]
pub struct MeRespDto {
    pub principal_id: Uuid,
    pub tenant_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub mfa_totp_enabled: bool,
    pub amr: Vec<String>,
    pub direct_roles: Vec<String>,
    pub transport_pqc_suite: String,
}

pub async fn register_local_principal(
    State(state): State<Arc<IamAppState>>,
    peer: Option<Extension<PeerClientIp>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<RegisterDto>,
) -> Result<(StatusCode, Json<PrincipalSummaryDto>), HttpApiError> {
    let peer_ip = peer.map(|Extension(p)| p);
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    if !tenant.allow_self_registration {
        return Err(HttpApiError::new(
            KernelError::Forbidden(
                "self-service registration is disabled for this tenant".to_owned(),
            ),
            cid,
        ));
    }
    if !(12..=128).contains(&req.password.len()) {
        return Err(HttpApiError::new(
            KernelError::validation_field("password", "must be between 12 and 128 characters"),
            cid,
        ));
    }
    enforce_bot_defense_gate(
        &state,
        peer_ip,
        &headers,
        tenant.id,
        &tenant.slug,
        ProtectedAction::AuthnRegister,
        Some(&req.email),
        cid,
    )
    .await?;
    let p = state
        .authn_service
        .register_principal(RegisterInput {
            tenant_id: tenant.id,
            email: req.email,
            password: req.password,
            display_name: req.display_name,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        tenant.id,
        AuditEventCategory::Authn,
        "authn.principal.registered",
        Some(p.id),
        format!("principal:{}", p.id.as_uuid()),
        cid,
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(PrincipalSummaryDto {
            principal_id: p.id.as_uuid(),
            tenant_id: p.tenant_id.as_uuid(),
            email: p.email,
            display_name: p.display_name,
            status: p.status.as_str().to_owned(),
            created_at: p.created_at,
        }),
    ))
}

pub async fn login_local_principal(
    State(state): State<Arc<IamAppState>>,
    peer: Option<Extension<PeerClientIp>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<LoginDto>,
) -> Result<Response, HttpApiError> {
    let peer_ip = peer.map(|Extension(p)| p);
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    enforce_bot_defense_gate(
        &state,
        peer_ip,
        &headers,
        tenant.id,
        &tenant.slug,
        ProtectedAction::AuthnLogin,
        Some(&req.email),
        cid,
    )
    .await?;
    let outcome = state
        .authn_service
        .login_password(LoginInput {
            tenant_id: tenant.id,
            email: req.email,
            password: req.password,
            totp_code: req.totp_code,
            session_ttl_seconds: i64::from(tenant.session_ttl_seconds),
            lockout_max_attempts: 5,
            lockout_window_seconds: 900,
            client_ip: Some(extract_client_ip(peer_ip, &headers, &state.config).to_string()),
            now: Utc::now(),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let direct_roles = resolve_principal_direct_roles(
        &state,
        tenant.id,
        &tenant.slug,
        outcome.principal.id,
        &outcome.cookie.session.scopes,
    )
    .await
    .map_err(|e| HttpApiError::new(e, cid))?;
    let body = LoginRespDto {
        principal_id: outcome.principal.id.as_uuid(),
        tenant_id: tenant.id.as_uuid(),
        email: outcome.principal.email,
        display_name: outcome.principal.display_name,
        mfa_totp_enabled: outcome.principal.mfa_totp_enabled,
        amr: outcome.cookie.session.amr,
        direct_roles,
        session: SessionSummaryDto {
            session_id: outcome.cookie.session.id.as_uuid(),
            issued_at: outcome.cookie.session.issued_at,
            expires_at: outcome.cookie.session.expires_at,
            transport_pqc_suite: outcome.cookie.session.transport_pqc_suite,
        },
    };
    let set_cookie = build_phantom_set_cookie_header_with_policy(
        &outcome.cookie.raw_token,
        i64::from(tenant.session_ttl_seconds),
        state.config.cookie_secure(),
    );
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = http::HeaderValue::from_str(&set_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

pub async fn logout_session(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    if let Some(sid) = caller.session_id {
        state
            .authn_repo
            .revoke_session(tenant.id, sid)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?;
    }
    let clear_cookie =
        build_phantom_set_cookie_header_with_policy("", 0, state.config.cookie_secure());
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(hv) = http::HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

pub async fn get_current_me(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Json<MeRespDto>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    let pid = caller.principal_id.ok_or_else(|| {
        HttpApiError::new(
            KernelError::Unauthorized("token lacks user subject".to_owned()),
            cid,
        )
    })?;
    let p = state
        .authn_repo
        .find_principal_by_id(tenant.id, pid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(KernelError::NotFound("principal not found".to_owned()), cid)
        })?;
    let direct_roles =
        resolve_principal_direct_roles(&state, tenant.id, &tenant.slug, pid, &caller.scopes)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(MeRespDto {
        principal_id: p.id.as_uuid(),
        tenant_id: tenant.id.as_uuid(),
        email: p.email,
        display_name: p.display_name,
        mfa_totp_enabled: p.mfa_totp_enabled,
        amr: caller.amr,
        direct_roles,
        transport_pqc_suite: caller.transport_suite,
    }))
}

pub(crate) async fn resolve_tenant(
    state: &IamAppState,
    slug: &str,
    cid: kernel_types::CorrelationId,
) -> Result<bc_tenants::TenantRecord, HttpApiError> {
    state
        .tenant_repo
        .find_tenant_by_slug(slug)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::NotFound(format!("tenant '{slug}' not found")),
                cid,
            )
        })
}
