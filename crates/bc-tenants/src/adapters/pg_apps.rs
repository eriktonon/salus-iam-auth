use chrono::{DateTime, Utc};
use kernel_types::{AppId, KernelError, PaginationQuery, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::domain::models::{
    AppKind, ClientAppRecord, NewClientApp, UpdateClientAppInput, validate_new_client_app_with_mode,
};

#[derive(sqlx::FromRow)]
struct PgClientAppRow {
    id: Uuid,
    tenant_id: Uuid,
    client_id: String,
    name: String,
    app_kind: String,
    status: String,
    client_secret_hash: Option<String>,
    pkce_required: bool,
    pkce_challenge_method: String,
    redirect_uris: Vec<String>,
    allowed_grant_types: Vec<String>,
    allowed_scopes: Vec<String>,
    allowed_audiences: Vec<String>,
    access_token_ttl_seconds: i32,
    require_pqc_token_exchange: bool,
    require_dpop: bool,
    first_party_skip_consent: bool,
    created_at: DateTime<Utc>,
}

impl PgClientAppRow {
    fn into_domain(self) -> Result<ClientAppRecord, KernelError> {
        Ok(ClientAppRecord {
            id: AppId::from_uuid(self.id),
            tenant_id: TenantId::from_uuid(self.tenant_id),
            client_id: self.client_id,
            name: self.name,
            app_kind: AppKind::parse(&self.app_kind)?,
            status: self.status,
            client_secret_hash: self.client_secret_hash,
            pkce_required: self.pkce_required,
            pkce_challenge_method: self.pkce_challenge_method,
            redirect_uris: self.redirect_uris,
            allowed_grant_types: self.allowed_grant_types,
            allowed_scopes: self.allowed_scopes,
            allowed_audiences: self.allowed_audiences,
            access_token_ttl_seconds: self.access_token_ttl_seconds,
            require_pqc_token_exchange: self.require_pqc_token_exchange,
            require_dpop: self.require_dpop,
            first_party_skip_consent: self.first_party_skip_consent,
            created_at: self.created_at,
        })
    }
}

pub(crate) async fn insert_client_app_pg(
    pool: &PgPool,
    input: NewClientApp,
) -> Result<ClientAppRecord, KernelError> {
    validate_new_client_app_with_mode(&input, input.allow_http_redirect_uris)?;
    let row = sqlx::query_as::<_, PgClientAppRow>(
        r#"
        INSERT INTO tenants.client_apps (
            id, tenant_id, client_id, name, app_kind, client_secret_hash,
            client_secret_vault_ref, pkce_required, pkce_challenge_method,
            redirect_uris, allowed_grant_types, allowed_scopes,
            allowed_audiences, access_token_ttl_seconds, require_pqc_token_exchange,
            require_dpop, first_party_skip_consent
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
        RETURNING id, tenant_id, client_id, name, app_kind, status, client_secret_hash,
                  pkce_required, pkce_challenge_method, redirect_uris, allowed_grant_types,
                  allowed_scopes, allowed_audiences, access_token_ttl_seconds,
                  require_pqc_token_exchange, require_dpop, first_party_skip_consent, created_at
        "#,
    )
    .bind(input.id.into_uuid())
    .bind(input.tenant_id.into_uuid())
    .bind(&input.client_id)
    .bind(&input.name)
    .bind(input.app_kind.as_str())
    .bind(&input.client_secret_hash)
    .bind(&input.client_secret_vault_ref)
    .bind(input.pkce_required)
    .bind(&input.pkce_challenge_method)
    .bind(&input.redirect_uris)
    .bind(&input.allowed_grant_types)
    .bind(&input.allowed_scopes)
    .bind(&input.allowed_audiences)
    .bind(input.access_token_ttl_seconds)
    .bind(input.require_pqc_token_exchange)
    .bind(input.require_dpop)
    .bind(input.first_party_skip_consent)
    .fetch_one(pool)
    .await
    .map_err(|e| KernelError::Conflict(format!("create_client_app: {e}")))?;

    row.into_domain()
}

pub(crate) async fn find_client_app_pg(
    pool: &PgPool,
    tenant_id: TenantId,
    client_id: &str,
) -> Result<Option<ClientAppRecord>, KernelError> {
    let row = sqlx::query_as::<_, PgClientAppRow>(
        r#"
        SELECT id, tenant_id, client_id, name, app_kind, status, client_secret_hash,
               pkce_required, pkce_challenge_method, redirect_uris, allowed_grant_types,
               allowed_scopes, allowed_audiences, access_token_ttl_seconds,
               require_pqc_token_exchange, require_dpop, first_party_skip_consent, created_at
        FROM tenants.client_apps
        WHERE tenant_id = $1 AND client_id = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(client_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("find_client_app: {e}")))?;

    row.map(PgClientAppRow::into_domain).transpose()
}

pub(crate) async fn list_client_apps_pg(
    pool: &PgPool,
    tenant_id: TenantId,
    page: PaginationQuery,
) -> Result<(Vec<ClientAppRecord>, u64), KernelError> {
    let page = page.validate()?;
    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants.client_apps WHERE tenant_id = $1")
            .bind(tenant_id.into_uuid())
            .fetch_one(pool)
            .await
            .map_err(|e| KernelError::Internal(format!("count client_apps: {e}")))?;

    let rows = sqlx::query_as::<_, PgClientAppRow>(
        r#"
        SELECT id, tenant_id, client_id, name, app_kind, status, client_secret_hash,
               pkce_required, pkce_challenge_method, redirect_uris, allowed_grant_types,
               allowed_scopes, allowed_audiences, access_token_ttl_seconds,
               require_pqc_token_exchange, require_dpop, first_party_skip_consent, created_at
        FROM tenants.client_apps
        WHERE tenant_id = $1
        ORDER BY created_at DESC LIMIT $2 OFFSET $3
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(page.limit_i64())
    .bind(page.offset())
    .fetch_all(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("list_client_apps: {e}")))?;

    let items = rows
        .into_iter()
        .map(PgClientAppRow::into_domain)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((items, u64::try_from(total.max(0)).unwrap_or(0)))
}

pub(crate) async fn update_client_app_pg(
    pool: &PgPool,
    tenant_id: TenantId,
    client_id: &str,
    input: UpdateClientAppInput,
) -> Result<ClientAppRecord, KernelError> {
    let row = sqlx::query_as::<_, PgClientAppRow>(
        r#"
        UPDATE tenants.client_apps
        SET status = COALESCE($3, status),
            allowed_scopes = COALESCE($4, allowed_scopes),
            allowed_audiences = COALESCE($5, allowed_audiences),
            access_token_ttl_seconds = COALESCE($6, access_token_ttl_seconds)
        WHERE tenant_id = $1 AND client_id = $2
        RETURNING id, tenant_id, client_id, name, app_kind, status, client_secret_hash,
                  pkce_required, pkce_challenge_method, redirect_uris, allowed_grant_types,
                  allowed_scopes, allowed_audiences, access_token_ttl_seconds,
                  require_pqc_token_exchange, require_dpop, first_party_skip_consent, created_at
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(client_id)
    .bind(input.status)
    .bind(input.allowed_scopes)
    .bind(input.allowed_audiences)
    .bind(input.access_token_ttl_seconds)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("update_client_app: {e}")))?
    .ok_or_else(|| KernelError::NotFound(format!("client app '{client_id}' not found")))?;

    row.into_domain()
}

pub(crate) async fn delete_client_app_pg(
    pool: &PgPool,
    tenant_id: TenantId,
    client_id: &str,
) -> Result<bool, KernelError> {
    let res = sqlx::query(
        r#"
        DELETE FROM tenants.client_apps
        WHERE tenant_id = $1 AND client_id = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(client_id)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("delete_client_app: {e}")))?;

    Ok(res.rows_affected() > 0)
}

pub(crate) async fn update_client_app_secret_hash_pg(
    pool: &PgPool,
    tenant_id: TenantId,
    client_id: &str,
    new_secret_hash: String,
) -> Result<ClientAppRecord, KernelError> {
    let row = sqlx::query_as::<_, PgClientAppRow>(
        r#"
        UPDATE tenants.client_apps
        SET client_secret_hash = $3
        WHERE tenant_id = $1 AND client_id = $2 AND app_kind <> 'public_spa_mobile'
        RETURNING id, tenant_id, client_id, name, app_kind, status, client_secret_hash,
                  pkce_required, pkce_challenge_method, redirect_uris, allowed_grant_types,
                  allowed_scopes, allowed_audiences, access_token_ttl_seconds,
                  require_pqc_token_exchange, require_dpop, first_party_skip_consent, created_at
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(client_id)
    .bind(new_secret_hash)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("update_client_app_secret_hash: {e}")))?
    .ok_or_else(|| KernelError::NotFound(format!("client app '{client_id}' not found")))?;

    row.into_domain()
}
