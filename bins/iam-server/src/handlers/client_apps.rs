use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use bc_audit_worm::AuditEventCategory;
use bc_tenants::{
    AppKind, ClientAppRecord, KeyRotationOutcome, RegisterClientAppRequest, UpdateClientAppInput,
    default_access_token_ttl,
};
use kernel_observability::HttpApiError;
use kernel_types::{KernelError, PaginationQuery, TenantId};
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
    pub allowed_audiences: Vec<String>,
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl_seconds: i32,
    #[serde(default)]
    pub require_dpop: bool,
    #[serde(default = "default_true")]
    pub first_party_skip_consent: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateClientAppDto {
    pub status: Option<String>,
    pub allowed_scopes: Option<Vec<String>>,
    pub allowed_audiences: Option<Vec<String>>,
    pub access_token_ttl_seconds: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct ClientAppResponseDto {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_once: Option<String>,
    pub app_kind: String,
    pub status: String,
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub access_token_ttl_seconds: i32,
    pub require_dpop: bool,
    pub first_party_skip_consent: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl ClientAppResponseDto {
    fn from_record(a: ClientAppRecord, client_secret_once: Option<String>) -> Self {
        Self {
            id: a.id.as_uuid(),
            tenant_id: a.tenant_id.as_uuid(),
            client_id: a.client_id,
            client_secret_once,
            app_kind: a.app_kind.as_str().to_owned(),
            status: a.status,
            allowed_scopes: a.allowed_scopes,
            allowed_audiences: a.allowed_audiences,
            access_token_ttl_seconds: a.access_token_ttl_seconds,
            require_dpop: a.require_dpop,
            first_party_skip_consent: a.first_party_skip_consent,
            created_at: a.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RotateClientSecretResponseDto {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    pub client_secret_once: String,
    pub rotated_at: chrono::DateTime<chrono::Utc>,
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
        .map(|a| ClientAppResponseDto::from_record(a, None))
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
    let caller = authorize_tenant_scope(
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
            allowed_audiences: req.allowed_audiences,
            access_token_ttl_seconds: req.access_token_ttl_seconds,
            require_pqc_token_exchange: require_pqc,
            require_dpop: req.require_dpop,
            first_party_skip_consent: req.first_party_skip_consent,
            allow_http_redirect_uris: !state.config.is_production(),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let created_client_id = provisioned.app.client_id.clone();
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::TenantAdmin,
        "tenant.app.created",
        caller.principal_id,
        format!("client_app:{created_client_id}"),
        cid,
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(ClientAppResponseDto::from_record(
            provisioned.app,
            provisioned.client_secret_once.map(|z| z.to_string()),
        )),
    ))
}

pub async fn update_client_app(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_uuid, client_id)): Path<(Uuid, String)>,
    Json(req): Json<UpdateClientAppDto>,
) -> Result<Json<ClientAppResponseDto>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    let updated = state
        .tenant_service
        .update_client_app(
            tid,
            &client_id,
            UpdateClientAppInput {
                status: req.status,
                allowed_scopes: req.allowed_scopes,
                allowed_audiences: req.allowed_audiences,
                access_token_ttl_seconds: req.access_token_ttl_seconds,
            },
        )
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::TenantAdmin,
        "tenant.app.updated",
        caller.principal_id,
        format!("client_app:{client_id}"),
        cid,
    )
    .await;
    Ok(Json(ClientAppResponseDto::from_record(updated, None)))
}

pub async fn delete_client_app(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_uuid, client_id)): Path<(Uuid, String)>,
) -> Result<Json<serde_json::Value>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    state
        .tenant_service
        .delete_client_app(tid, &client_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::TenantAdmin,
        "tenant.app.deleted",
        caller.principal_id,
        format!("client_app:{client_id}"),
        cid,
    )
    .await;
    Ok(Json(serde_json::json!({
        "deleted": true,
        "client_id": client_id,
    })))
}

/// Handles `POST /api/v1/tenants/{tenant_id}/apps/{client_id}:rotate-secret`.
/// Uses suffix dispatch on the single path segment because Axum 0.8 (`matchit`) forbids
/// mixing `{param}` with literal suffixes in a route pattern.
pub async fn post_client_app_action(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_uuid, client_segment)): Path<(Uuid, String)>,
) -> Result<Json<RotateClientSecretResponseDto>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let Some(client_id) = client_segment
        .strip_suffix(":rotate-secret")
        .filter(|s| !s.is_empty())
    else {
        return Err(HttpApiError::new(
            KernelError::NotFound("unknown client app action".to_owned()),
            cid,
        ));
    };
    let tid = TenantId::from_uuid(tenant_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    let rotated = state
        .tenant_service
        .rotate_client_app_secret(tid, client_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::TenantAdmin,
        "tenant.app.secret_rotated",
        caller.principal_id,
        format!("client_app:{client_id}"),
        cid,
    )
    .await;
    Ok(Json(RotateClientSecretResponseDto {
        id: rotated.app.id.as_uuid(),
        tenant_id: rotated.app.tenant_id.as_uuid(),
        client_id: rotated.app.client_id,
        client_secret_once: rotated.client_secret_once.to_string(),
        rotated_at: rotated.rotated_at,
    }))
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
