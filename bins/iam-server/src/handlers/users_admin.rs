use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use bc_audit_worm::AuditEventCategory;
use bc_authn_oidc::{PrincipalRecord, RegisterInput};
use bc_authz_zanzibar::WriteTuplesInput;
use bc_tenants::TenantRecord;
use chrono::{DateTime, Utc};
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError, PaginationQuery, PrincipalId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_extract::{extract_correlation_id, record_audit_best_effort};
use crate::auth_rbac::authorize_tenant_scope;
use crate::handlers::tenants::PaginatedResponse;
pub use crate::handlers::users_admin_mutations::{delete_tenant_user, update_tenant_user};
use crate::handlers::users_admin_roles::{
    build_role_and_permission_tuples, default_permissions_for_role, derive_role_and_permissions,
    normalize_role,
};
use crate::state::IamAppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAdminDto {
    pub principal_id: Uuid,
    pub tenant_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub status: String,
    pub mfa_totp_enabled: bool,
    pub role: String,
    pub permissions: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTenantUserDto {
    pub email: String,
    pub display_name: String,
    pub password: String,
    pub role: Option<String>,
    pub permissions: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateTenantUserDto {
    pub display_name: Option<String>,
    pub password: Option<String>,
    pub status: Option<String>,
    pub role: Option<String>,
    pub permissions: Option<Vec<String>>,
}

pub(crate) async fn load_tenant_by_id(
    state: &IamAppState,
    tid: TenantId,
    cid: CorrelationId,
) -> Result<TenantRecord, HttpApiError> {
    state
        .tenant_repo
        .find_tenant_by_id(tid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| HttpApiError::new(KernelError::NotFound("tenant not found".to_owned()), cid))
}

pub(crate) async fn build_user_admin_dto(
    state: &IamAppState,
    tenant_slug: &str,
    p: PrincipalRecord,
    cid: CorrelationId,
) -> Result<UserAdminDto, HttpApiError> {
    let tuples = state
        .authz_engine
        .list_subject_tuples(p.tenant_id, "user", &p.id.as_uuid().to_string())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let (role, permissions) = derive_role_and_permissions(tenant_slug, &tuples);
    Ok(UserAdminDto {
        principal_id: p.id.as_uuid(),
        tenant_id: p.tenant_id.as_uuid(),
        email: p.email,
        display_name: p.display_name,
        status: p.status.as_str().to_owned(),
        mfa_totp_enabled: p.mfa_totp_enabled,
        role,
        permissions,
        created_at: p.created_at,
    })
}

pub async fn list_tenant_users(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<PaginatedResponse<UserAdminDto>>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:users:read", "iam:tenants:read"],
        cid,
    )
    .await?;
    let tenant = load_tenant_by_id(&state, tid, cid).await?;
    let p = page.validate().map_err(|e| HttpApiError::new(e, cid))?;
    let (principals, total) = state
        .authn_repo
        .list_principals(tid, p.page, p.limit)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let mut data = Vec::with_capacity(principals.len());
    for rec in principals {
        data.push(build_user_admin_dto(&state, &tenant.slug, rec, cid).await?);
    }
    Ok(Json(PaginatedResponse {
        data,
        total,
        page: p.page,
        limit: p.limit,
    }))
}

pub async fn create_tenant_user(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<CreateTenantUserDto>,
) -> Result<(StatusCode, Json<UserAdminDto>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:users:write"],
        cid,
    )
    .await?;
    let tenant = load_tenant_by_id(&state, tid, cid).await?;
    let role = normalize_role(req.role.as_deref().unwrap_or("viewer"))
        .map_err(|e| HttpApiError::new(e, cid))?;
    let perms = match req.permissions {
        Some(v) if !v.is_empty() => v,
        _ => default_permissions_for_role(role),
    };
    let _ = build_role_and_permission_tuples(&tenant.slug, PrincipalId::new(), role, &perms)
        .map_err(|e| HttpApiError::new(e, cid))?;

    let created = state
        .authn_service
        .register_principal(RegisterInput {
            tenant_id: tid,
            email: req.email,
            password: req.password,
            display_name: req.display_name,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let writes = build_role_and_permission_tuples(&tenant.slug, created.id, role, &perms)
        .map_err(|e| HttpApiError::new(e, cid))?;
    state
        .authz_engine
        .write_tuples(WriteTuplesInput {
            tenant_id: tid,
            writes,
            deletes: Vec::new(),
            actor_principal_id: caller.principal_id.map(|p| p.as_uuid()),
            idempotency_key: None,
            correlation_id: cid,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::TenantAdmin,
        "tenant.user.created",
        caller.principal_id,
        format!("principal:{}", created.id.as_uuid()),
        cid,
    )
    .await;
    let dto = build_user_admin_dto(&state, &tenant.slug, created, cid).await?;
    Ok((StatusCode::CREATED, Json(dto)))
}
