use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::adapters::pg_repo::PgAuthnRepository;
use crate::domain::oauth_models::{OidcConsentRecord, TokenFormat};

impl PgAuthnRepository {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn purge_expired_ephemeral(&self, limit: i64) -> Result<u64, KernelError> {
        pg_purge_expired_ephemeral(&self.pool, limit).await
    }
}

#[derive(sqlx::FromRow)]
struct PgOidcConsentRow {
    id: Uuid,
    tenant_id: Uuid,
    principal_id: Uuid,
    client_id: String,
    granted_scopes: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<PgOidcConsentRow> for OidcConsentRecord {
    fn from(r: PgOidcConsentRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            principal_id: PrincipalId::from_uuid(r.principal_id),
            client_id: r.client_id,
            granted_scopes: r.granted_scopes,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

pub(crate) async fn pg_purge_expired_ephemeral(
    pool: &PgPool,
    limit: i64,
) -> Result<u64, KernelError> {
    let clamped = limit.clamp(1, 5000);
    let r1 = sqlx::query(
        "DELETE FROM authn.sessions WHERE id IN (SELECT id FROM authn.sessions WHERE expires_at <= NOW() LIMIT $1)",
    )
    .bind(clamped)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("purge sessions: {e}")))?;
    let r2 = sqlx::query(
        "DELETE FROM authn.par_requests WHERE id IN (SELECT id FROM authn.par_requests WHERE expires_at <= NOW() LIMIT $1)",
    )
    .bind(clamped)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("purge par: {e}")))?;
    Ok(r1.rows_affected() + r2.rows_affected())
}

pub(crate) async fn pg_try_claim_totp_step(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    step: i64,
    now: DateTime<Utc>,
) -> Result<bool, KernelError> {
    if step < 0 {
        return Ok(false);
    }
    let claimed: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE authn.principals
        SET totp_last_used_step = $3, last_login_at = $4
        WHERE tenant_id = $1 AND id = $2
          AND (totp_last_used_step IS NULL OR totp_last_used_step < $3)
        RETURNING id
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(step)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("try_claim_totp_step: {e}")))?;
    Ok(claimed.is_some())
}

pub(crate) async fn pg_configure_principal_totp(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    encrypted_seed: Option<Vec<u8>>,
) -> Result<(), KernelError> {
    let enabled = encrypted_seed.is_some();
    let res = sqlx::query(
        r#"
        UPDATE authn.principals
        SET mfa_totp_enabled = $3, totp_encrypted_seed = $4, totp_last_used_step = NULL
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(enabled)
    .bind(encrypted_seed)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("configure_principal_totp: {e}")))?;
    if res.rows_affected() == 0 {
        return Err(KernelError::NotFound("principal not found".to_owned()));
    }
    Ok(())
}

pub(crate) async fn pg_get_oidc_consent(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    client_id: &str,
) -> Result<Option<OidcConsentRecord>, KernelError> {
    let row = sqlx::query_as::<_, PgOidcConsentRow>(
        r#"
        SELECT id, tenant_id, principal_id, client_id, granted_scopes, created_at, updated_at
        FROM authn.oidc_consents
        WHERE tenant_id = $1 AND principal_id = $2 AND client_id = $3
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(client_id.trim())
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("get_oidc_consent: {e}")))?;
    Ok(row.map(OidcConsentRecord::from))
}

pub(crate) async fn pg_upsert_oidc_consent(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    client_id: &str,
    granted_scopes: &str,
) -> Result<OidcConsentRecord, KernelError> {
    let trimmed_client = client_id.trim();
    if trimmed_client.is_empty() || trimmed_client.len() > 128 {
        return Err(KernelError::validation_field(
            "client_id",
            "must be between 1 and 128 characters",
        ));
    }
    let normalized_scopes = granted_scopes
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if normalized_scopes.is_empty() {
        return Err(KernelError::validation_field(
            "granted_scopes",
            "must not be empty",
        ));
    }
    let row = sqlx::query_as::<_, PgOidcConsentRow>(
        r#"
        INSERT INTO authn.oidc_consents (id, tenant_id, principal_id, client_id, granted_scopes)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tenant_id, principal_id, client_id)
        DO UPDATE SET granted_scopes = EXCLUDED.granted_scopes, updated_at = NOW()
        RETURNING id, tenant_id, principal_id, client_id, granted_scopes, created_at, updated_at
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(trimmed_client)
    .bind(&normalized_scopes)
    .fetch_one(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("upsert_oidc_consent: {e}")))?;
    Ok(OidcConsentRecord::from(row))
}

pub(crate) async fn pg_revoke_jti(
    pool: &PgPool,
    tenant_id: TenantId,
    jti: Uuid,
    principal_id: Option<PrincipalId>,
    format: TokenFormat,
    reason: &str,
    expires_at: DateTime<Utc>,
) -> Result<(), KernelError> {
    let fmt = match format {
        TokenFormat::OidcEddsa => "oidc_eddsa",
        _ => "hybrid_pqc_mldsa65",
    };
    sqlx::query(
        r#"
        INSERT INTO authn.revoked_hybrid_jtis (id, tenant_id, jti, principal_id, token_format, revoked_reason, expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7)
        ON CONFLICT (tenant_id, jti) DO NOTHING
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id.into_uuid())
    .bind(jti)
    .bind(principal_id.map(PrincipalId::into_uuid))
    .bind(fmt)
    .bind(reason)
    .bind(expires_at)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("revoke_jti: {e}")))?;
    Ok(())
}

pub(crate) async fn pg_is_jti_revoked(
    pool: &PgPool,
    tenant_id: TenantId,
    jti: Uuid,
) -> Result<bool, KernelError> {
    let exists: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM authn.revoked_hybrid_jtis WHERE tenant_id = $1 AND jti = $2 AND expires_at > NOW()",
    )
    .bind(tenant_id.into_uuid())
    .bind(jti)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("is_jti_revoked: {e}")))?;
    Ok(exists.is_some())
}

pub(crate) async fn pg_revoke_all_for_principal(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    reason: &str,
) -> Result<u64, KernelError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| KernelError::Internal(format!("revoke_all tx: {e}")))?;
    sqlx::query(
        "UPDATE authn.principals SET status = 'offboarded', offboarded_at = NOW(), offboarded_reason = $3, tokens_valid_after = NOW() WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(reason)
    .execute(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("offboard principal: {e}")))?;

    let s_res = sqlx::query(
        "UPDATE authn.sessions SET revoked_at = NOW(), revoked_reason = $3 WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(reason)
    .execute(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("revoke sessions: {e}")))?;

    let r_res = sqlx::query(
        "UPDATE authn.refresh_tokens SET revoked_at = NOW(), revoked_reason = $3 WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(reason)
    .execute(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("revoke refresh: {e}")))?;

    tx.commit()
        .await
        .map_err(|e| KernelError::Internal(format!("offboard commit: {e}")))?;
    Ok(s_res.rows_affected() + r_res.rows_affected())
}
