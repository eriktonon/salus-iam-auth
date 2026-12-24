use chrono::{Duration, Utc};
use kernel_pqc::fill_os_random;
use kernel_types::{KernelError, TenantId};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::domain::ports::FederationRepository;
use crate::domain::scim_models::{
    IssuedScimBearerToken, SCIM_CORE_GROUP_SCHEMA, SCIM_LIST_RESPONSE_SCHEMA, ScimGroupResource,
    ScimListResponse, ScimTokenRecord,
};

pub(crate) async fn issue_scim_bearer_token(
    repo: &dyn FederationRepository,
    tenant_id: TenantId,
    idp_id: Option<Uuid>,
    name: &str,
    scopes: Vec<String>,
    ttl_days: i64,
) -> Result<IssuedScimBearerToken, KernelError> {
    let mut raw_bytes = [0u8; 32];
    fill_os_random(&mut raw_bytes);
    let raw_token = format!("scim_sov_{}", hex::encode(raw_bytes));
    let token_sha256 = hex::encode(Sha256::digest(raw_token.as_bytes()));
    let now = Utc::now();
    let record = ScimTokenRecord {
        id: Uuid::now_v7(),
        tenant_id,
        idp_id,
        name: name.trim().to_owned(),
        token_sha256,
        scopes: if scopes.is_empty() {
            vec![
                "scim:users:write".to_owned(),
                "scim:groups:write".to_owned(),
            ]
        } else {
            scopes
        },
        status: "active".to_owned(),
        expires_at: now + Duration::days(ttl_days.clamp(1, 365)),
        revoked_at: None,
        created_at: now,
    };
    repo.store_scim_token(record.clone()).await?;
    Ok(IssuedScimBearerToken {
        record,
        raw_bearer_token: raw_token,
    })
}

pub(crate) async fn verify_scim_bearer_token(
    repo: &dyn FederationRepository,
    tenant_id: TenantId,
    raw_bearer: &str,
    required_scope: &str,
) -> Result<ScimTokenRecord, KernelError> {
    let digest = hex::encode(Sha256::digest(raw_bearer.trim().as_bytes()));
    let rec = repo
        .find_active_scim_token(&digest, Utc::now())
        .await?
        .ok_or_else(|| {
            KernelError::Unauthorized("invalid or expired SCIM bearer token".to_owned())
        })?;
    if rec.tenant_id != tenant_id {
        return Err(KernelError::Forbidden(
            "SCIM token does not belong to target tenant".to_owned(),
        ));
    }
    if !rec
        .scopes
        .iter()
        .any(|s| s == required_scope || s == "scim:*")
    {
        return Err(KernelError::Forbidden(format!(
            "SCIM token missing required scope '{required_scope}'"
        )));
    }
    Ok(rec)
}

pub(crate) async fn scim_upsert_group(
    repo: &dyn FederationRepository,
    tenant_id: TenantId,
    idp_id: Option<Uuid>,
    mut group: ScimGroupResource,
) -> Result<ScimGroupResource, KernelError> {
    if group.display_name.trim().is_empty() {
        return Err(KernelError::validation("SCIM group displayName required"));
    }
    group.schemas = vec![SCIM_CORE_GROUP_SCHEMA.to_owned()];
    repo.save_scim_group(tenant_id, idp_id, group).await
}

pub(crate) async fn scim_list_groups(
    repo: &dyn FederationRepository,
    tenant_id: TenantId,
    page: u32,
    limit: u32,
) -> Result<ScimListResponse<ScimGroupResource>, KernelError> {
    let (resources, total) = repo
        .list_scim_groups(tenant_id, page.max(1), limit.clamp(1, 100))
        .await?;
    let count = u32::try_from(resources.len()).unwrap_or(0);
    Ok(ScimListResponse {
        schemas: vec![SCIM_LIST_RESPONSE_SCHEMA.to_owned()],
        total_results: total,
        start_index: 1,
        items_per_page: count,
        resources,
    })
}
