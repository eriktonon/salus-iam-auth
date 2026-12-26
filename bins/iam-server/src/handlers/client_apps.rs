use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use bc_audit_worm::AuditEventCategory;
use bc_tenants::{AppKind, KeyRotationOutcome, RegisterClientAppRequest};
use kernel_observability::HttpApiError;
use kernel_types::{PaginationQuery, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_extract::{extract_correlation_id, record_audit_best_effort};
use crate::auth_rbac::authorize_tenant_scope;
use crate::handlers::tenants::PaginatedResponse;
use crate::state::IamAppState;

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct CreateClientAppDto {
    pub name: String,
    pub app_kind: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    pub allowed_grant_types: Vec<String>,
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub require_dpop: bool,
    #[serde(default = "default_true")]
    pub first_party_skip_consent: bool,
}

#[derive(Debug, Serialize)]
pub struct ClientAppResponseDto {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_once: Option<String>,
    pub app_kind: String,
    pub require_dpop: bool,
    pub first_party_skip_consent: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

pub async fn list_client_apps(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<PaginatedResponse<ClientAppResponseDto>>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    let p = page.validate().map_err(|e| HttpApiError::new(e, cid))?;
    let (apps, total) = state
        .tenant_repo
        .list_client_apps(tid, p)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let data = apps
        .into_iter()
        .map(|a| ClientAppResponseDto {
            id: a.id.as_uuid(),
            tenant_id: a.tenant_id.as_uuid(),
            client_id: a.client_id,
            client_secret_once: None,
            app_kind: a.app_kind.as_str().to_owned(),
            require_dpop: a.require_dpop,
            first_party_skip_consent: a.first_party_skip_consent,
            created_at: a.created_at,
        })
        .collect();
    Ok(Json(PaginatedResponse {
        data,
        total,
        page: p.page,
        limit: p.limit,
    }))
}

pub async fn create_client_app(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<CreateClientAppDto>,
) -> Result<(StatusCode, Json<ClientAppResponseDto>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    let kind = AppKind::parse(&req.app_kind).map_err(|e| HttpApiError::new(e, cid))?;
    let require_pqc = kind == AppKind::S2sPqcService;
    let provisioned = state
        .tenant_service
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tid,
            name: req.name,
            app_kind: kind,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: req.redirect_uris,
            allowed_grant_types: req.allowed_grant_types,
            allowed_scopes: req.allowed_scopes,
            require_pqc_token_exchange: require_pqc,
            require_dpop: req.require_dpop,
            first_party_skip_consent: req.first_party_skip_consent,
            allow_http_redirect_uris: !state.config.is_production(),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::CREATED,
        Json(ClientAppResponseDto {
            id: provisioned.app.id.as_uuid(),
            tenant_id: provisioned.app.tenant_id.as_uuid(),
            client_id: provisioned.app.client_id,
            client_secret_once: provisioned.client_secret_once.map(|z| z.to_string()),
            app_kind: provisioned.app.app_kind.as_str().to_owned(),
            require_dpop: provisioned.app.require_dpop,
            first_party_skip_consent: provisioned.app.first_party_skip_consent,
            created_at: provisioned.app.created_at,
        }),
    ))
}

pub async fn rotate_tenant_keys(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
) -> Result<Json<KeyRotationOutcome>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        true,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    let outcome = state
        .tenant_service
        .rotate_tenant_keys(tid, cid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::KeyRotation,
        "tenant.keys.rotated",
        caller.principal_id,
        format!("key:{}", outcome.new_active_key_id),
        cid,
    )
    .await;
    Ok(Json(outcome))
}
