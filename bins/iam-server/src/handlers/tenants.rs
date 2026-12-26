use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use bc_audit_worm::AuditEventCategory;
use bc_authn_oidc::RegisterInput;
use bc_authz_zanzibar::{TupleMutation, WriteTuplesInput};
use bc_tenants::{ProvisionTenantRequest, TenantBotDefenseMode, TenantRecord};
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError, PaginationQuery};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::auth_extract::{extract_correlation_id, record_audit_best_effort};
use crate::auth_rbac::authorize_root_tenant_admin;
use crate::state::IamAppState;

#[derive(Debug, Deserialize)]
pub struct BootstrapRequestDto {
    pub org_name: String,
    pub tenant_slug: String,
    pub admin_email: String,
    pub admin_password: String,
    pub admin_display_name: String,
    #[serde(default)]
    pub setup_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BootstrapResponseDto {
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub admin_principal_id: Uuid,
    pub active_key_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTenantDto {
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub allow_self_registration: bool,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_seconds: i32,
    pub bot_defense_mode: String,
}

const fn default_session_ttl() -> i32 {
    28_800
}

#[derive(Debug, Serialize)]
pub struct TenantSummaryDto {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub bot_defense_mode: String,
    pub active_key_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<TenantRecord> for TenantSummaryDto {
    fn from(t: TenantRecord) -> Self {
        Self {
            id: t.id.as_uuid(),
            slug: t.slug,
            display_name: t.display_name,
            bot_defense_mode: t.bot_defense_mode.as_str().to_owned(),
            active_key_id: t.active_key_id,
            created_at: t.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T> {
    pub data: Vec<T>,
    pub total: u64,
    pub page: u32,
    pub limit: u32,
}

fn verify_bootstrap_token(
    state: &IamAppState,
    headers: &HeaderMap,
    body_token: Option<&str>,
    cid: CorrelationId,
) -> Result<(), HttpApiError> {
    let expected = match state.config.bootstrap_setup_token.as_deref() {
        Some(tok) => tok,
        None if !state.config.is_test() => {
            return Err(HttpApiError::new(
                KernelError::ServiceUnavailable(
                    "IAM_BOOTSTRAP_SETUP_TOKEN must be configured outside IAM_ENV=test".to_owned(),
                ),
                cid,
            ));
        }
        None => return Ok(()),
    };

    let provided = headers
        .get("x-bootstrap-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
        })
        .or(body_token)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("missing X-Bootstrap-Token header".to_owned()),
                cid,
            )
        })?;

    if !bool::from(provided.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(HttpApiError::new(
            KernelError::Forbidden("invalid bootstrap setup token".to_owned()),
            cid,
        ));
    }
    Ok(())
}

pub async fn bootstrap_root_tenant(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Json(req): Json<BootstrapRequestDto>,
) -> Result<(StatusCode, Json<BootstrapResponseDto>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    verify_bootstrap_token(&state, &headers, req.setup_token.as_deref(), cid)?;

    let tenant = state
        .tenant_service
        .provision_tenant(ProvisionTenantRequest {
            slug: req.tenant_slug,
            org_name: req.org_name,
            display_name: "Root Master Tenant".to_owned(),
            is_root_tenant: true,
            allow_self_registration: false,
            session_ttl_seconds: 28_800,
            bot_defense_mode: TenantBotDefenseMode::SovereignLanOffline,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let admin = state
        .authn_service
        .register_principal(RegisterInput {
            tenant_id: tenant.id,
            email: req.admin_email,
            password: req.admin_password,
            display_name: req.admin_display_name,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    if let Ok(tup) = TupleMutation::parse_raw(
        &format!("tenant:{}", tenant.slug),
        "admin",
        &format!("user:{}", admin.id.as_uuid()),
        None,
    ) {
        let _ = state
            .authz_engine
            .write_tuples(WriteTuplesInput {
                tenant_id: tenant.id,
                writes: vec![tup],
                deletes: vec![],
                actor_principal_id: Some(admin.id.as_uuid()),
                idempotency_key: Some(format!("bootstrap:{}", tenant.id.as_uuid())),
                correlation_id: cid,
            })
            .await;
    }
    record_audit_best_effort(
        &state,
        tenant.id,
        AuditEventCategory::TenantAdmin,
        "tenant.bootstrapped",
        Some(admin.id),
        format!("tenant:{}", tenant.slug),
        cid,
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(BootstrapResponseDto {
            tenant_id: tenant.id.as_uuid(),
            tenant_slug: tenant.slug,
            admin_principal_id: admin.id.as_uuid(),
            active_key_id: tenant.active_key_id,
            created_at: tenant.created_at,
        }),
    ))
}

pub async fn list_tenants(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<PaginatedResponse<TenantSummaryDto>>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let _caller =
        authorize_root_tenant_admin(&state, &headers, &["iam:admin", "iam:tenants:write"], cid)
            .await?;
    let p = page.validate().map_err(|e| HttpApiError::new(e, cid))?;
    let (items, total) = state
        .tenant_repo
        .list_tenants(p)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(PaginatedResponse {
        data: items.into_iter().map(TenantSummaryDto::from).collect(),
        total,
        page: p.page,
        limit: p.limit,
    }))
}

pub async fn create_tenant(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateTenantDto>,
) -> Result<(StatusCode, Json<TenantSummaryDto>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let caller =
        authorize_root_tenant_admin(&state, &headers, &["iam:admin", "iam:tenants:write"], cid)
            .await?;
    let mode = TenantBotDefenseMode::parse(&req.bot_defense_mode)
        .map_err(|e| HttpApiError::new(e, cid))?;
    let created = state
        .tenant_service
        .provision_tenant(ProvisionTenantRequest {
            slug: req.slug,
            org_name: req.display_name.clone(),
            display_name: req.display_name,
            is_root_tenant: false,
            allow_self_registration: req.allow_self_registration,
            session_ttl_seconds: req.session_ttl_seconds,
            bot_defense_mode: mode,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        created.id,
        AuditEventCategory::TenantAdmin,
        "tenant.created",
        caller.principal_id,
        format!("tenant:{}", created.slug),
        cid,
    )
    .await;
    Ok((StatusCode::CREATED, Json(TenantSummaryDto::from(created))))
}
