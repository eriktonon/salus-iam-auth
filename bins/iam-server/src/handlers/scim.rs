use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_federation_scim::{ScimGroupResource, ScimPatchRequest, ScimUserResource};
use kernel_observability::HttpApiError;
use kernel_types::{KernelError, PrincipalId, TenantId};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth_extract::extract_correlation_id;
use crate::auth_rbac::authorize_tenant_scope;
use crate::handlers::authn::resolve_tenant;
use crate::state::IamAppState;

#[derive(Debug, Deserialize)]
pub struct CreateScimTokenDto {
    pub name: String,
    pub idp_id: Option<Uuid>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

pub async fn create_scim_token(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<CreateScimTokenDto>,
) -> Result<(StatusCode, Json<serde_json::Value>), HttpApiError> {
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
    let issued = state
        .scim_service
        .issue_scim_token(tid, req.idp_id, &req.name, req.scopes, 90)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": issued.record.id,
            "raw_bearer_token": issued.raw_bearer_token,
            "expires_at": issued.record.expires_at,
        })),
    ))
}

async fn verify_scim_auth(
    state: &IamAppState,
    headers: &HeaderMap,
    tenant_id: TenantId,
    scope: &str,
    cid: kernel_types::CorrelationId,
) -> Result<Option<Uuid>, HttpApiError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("missing SCIM Bearer token".to_owned()),
                cid,
            )
        })?;
    let rec = state
        .scim_service
        .authenticate_scim_token(tenant_id, raw, scope)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(rec.idp_id)
}

pub async fn scim_list_users(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let _ = verify_scim_auth(&state, &headers, tenant.id, "scim:users:write", cid).await?;
    let out = state
        .scim_service
        .list_users(tenant.id, 1, 50)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/scim+json")],
        Json(out),
    )
        .into_response())
}

pub async fn scim_create_user(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<ScimUserResource>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let idp_id = verify_scim_auth(&state, &headers, tenant.id, "scim:users:write", cid).await?;
    let created = state
        .scim_service
        .create_user(tenant.id, idp_id, req)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/scim+json")],
        Json(created),
    )
        .into_response())
}

pub async fn scim_patch_user(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_slug, user_id)): Path<(String, Uuid)>,
    Json(req): Json<ScimPatchRequest>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let _ = verify_scim_auth(&state, &headers, tenant.id, "scim:users:write", cid).await?;
    let updated = state
        .scim_service
        .patch_user(tenant.id, PrincipalId::from_uuid(user_id), req, cid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/scim+json")],
        Json(updated),
    )
        .into_response())
}

pub async fn scim_delete_user(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_slug, user_id)): Path<(String, Uuid)>,
) -> Result<StatusCode, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let _ = verify_scim_auth(&state, &headers, tenant.id, "scim:users:write", cid).await?;
    state
        .scim_service
        .delete_user(tenant.id, PrincipalId::from_uuid(user_id), cid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn scim_list_groups(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let _ = verify_scim_auth(&state, &headers, tenant.id, "scim:groups:write", cid).await?;
    let out = state
        .scim_service
        .list_groups(tenant.id, 1, 50)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/scim+json")],
        Json(out),
    )
        .into_response())
}

pub async fn scim_create_group(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<ScimGroupResource>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let idp_id = verify_scim_auth(&state, &headers, tenant.id, "scim:groups:write", cid).await?;
    let out = state
        .scim_service
        .upsert_group(tenant.id, idp_id, req)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/scim+json")],
        Json(out),
    )
        .into_response())
}

pub async fn scim_delete_group(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_slug, group_id)): Path<(String, Uuid)>,
) -> Result<StatusCode, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let _ = verify_scim_auth(&state, &headers, tenant.id, "scim:groups:write", cid).await?;
    state
        .scim_service
        .delete_group(tenant.id, group_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(StatusCode::NO_CONTENT)
}
