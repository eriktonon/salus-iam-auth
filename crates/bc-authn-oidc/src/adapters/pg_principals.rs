use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::domain::models::{
    AuthenticatedPrincipalView, NewPhantomSession, NewPrincipalInput, PhantomSessionRecord,
    PrincipalRecord, PrincipalStatus,
};

#[derive(sqlx::FromRow)]
pub(crate) struct PgPrincipalRow {
    id: Uuid,
    tenant_id: Uuid,
    principal_kind: String,
    email: String,
    email_normalized: String,
    email_verified: bool,
    display_name: String,
    password_argon2id_hash: Option<String>,
    mfa_totp_enabled: bool,
    totp_encrypted_seed: Option<Vec<u8>>,
    status: String,
    failed_login_count: i16,
    locked_until: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl PgPrincipalRow {
    pub(crate) fn into_pair(self) -> Result<(PrincipalRecord, Option<String>), KernelError> {
        let status = PrincipalStatus::parse(&self.status)?;
        Ok((
            PrincipalRecord {
                id: PrincipalId::from_uuid(self.id),
                tenant_id: TenantId::from_uuid(self.tenant_id),
                principal_kind: self.principal_kind,
                email: self.email,
                email_normalized: self.email_normalized,
                email_verified: self.email_verified,
                display_name: self.display_name,
                mfa_totp_enabled: self.mfa_totp_enabled,
                totp_encrypted_seed: self.totp_encrypted_seed,
                status,
                failed_login_count: self.failed_login_count,
                locked_until: self.locked_until,
                created_at: self.created_at,
            },
            self.password_argon2id_hash,
        ))
    }
}

#[derive(sqlx::FromRow)]
struct PgSessionViewRow {
    session_id: Uuid,
    tenant_id: Uuid,
    principal_id: Uuid,
    email: String,
    display_name: String,
    principal_status: String,
    amr: Vec<String>,
    scopes: Vec<String>,
    transport_pqc_suite: String,
    expires_at: DateTime<Utc>,
}

pub(crate) async fn pg_create_principal(
    pool: &PgPool,
    input: NewPrincipalInput,
) -> Result<PrincipalRecord, KernelError> {
    let row = sqlx::query_as::<_, PgPrincipalRow>(
        r#"
        INSERT INTO authn.principals (
            id, tenant_id, principal_kind, email, email_normalized,
            email_verified, display_name, password_argon2id_hash
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
        RETURNING id, tenant_id, principal_kind, email, email_normalized, email_verified,
                  display_name, password_argon2id_hash, mfa_totp_enabled, totp_encrypted_seed,
                  status, failed_login_count, locked_until, created_at
        "#,
    )
    .bind(input.id.into_uuid())
    .bind(input.tenant_id.into_uuid())
    .bind(input.principal_kind.as_str())
    .bind(&input.email)
    .bind(&input.email_normalized)
    .bind(input.email_verified)
    .bind(&input.display_name)
    .bind(&input.password_argon2id_hash)
    .fetch_one(pool)
    .await
    .map_err(|e| KernelError::Conflict(format!("create_principal: {e}")))?;

    Ok(row.into_pair()?.0)
}

pub(crate) async fn pg_find_principal_with_hash(
    pool: &PgPool,
    tenant_id: TenantId,
    email_normalized: &str,
) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError> {
    let row = sqlx::query_as::<_, PgPrincipalRow>(
        r#"
        SELECT id, tenant_id, principal_kind, email, email_normalized, email_verified,
               display_name, password_argon2id_hash, mfa_totp_enabled, totp_encrypted_seed,
               status, failed_login_count, locked_until, created_at
        FROM authn.principals
        WHERE tenant_id = $1 AND email_normalized = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(email_normalized)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("find_principal_with_hash: {e}")))?;

    row.map(PgPrincipalRow::into_pair).transpose()
}

pub(crate) async fn pg_find_principal_by_id(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
) -> Result<Option<PrincipalRecord>, KernelError> {
    let row = sqlx::query_as::<_, PgPrincipalRow>(
        r#"
        SELECT id, tenant_id, principal_kind, email, email_normalized, email_verified,
               display_name, password_argon2id_hash, mfa_totp_enabled, totp_encrypted_seed,
               status, failed_login_count, locked_until, created_at
        FROM authn.principals
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("find_principal_by_id: {e}")))?;

    Ok(row
        .map(PgPrincipalRow::into_pair)
        .transpose()?
        .map(|(p, _)| p))
}

pub(crate) async fn pg_create_session(
    pool: &PgPool,
    input: NewPhantomSession,
) -> Result<PhantomSessionRecord, KernelError> {
    sqlx::query(
        r#"
        INSERT INTO authn.sessions (
            id, tenant_id, principal_id, token_sha256, amr, scopes,
            transport_pqc_suite, client_ip, issued_at, expires_at
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        "#,
    )
    .bind(input.id.into_uuid())
    .bind(input.tenant_id.into_uuid())
    .bind(input.principal_id.into_uuid())
    .bind(&input.token_sha256)
    .bind(&input.amr)
    .bind(&input.scopes)
    .bind(&input.transport_pqc_suite)
    .bind(&input.client_ip)
    .bind(input.issued_at)
    .bind(input.expires_at)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("create_phantom_session: {e}")))?;

    Ok(PhantomSessionRecord {
        id: input.id,
        tenant_id: input.tenant_id,
        principal_id: input.principal_id,
        amr: input.amr,
        scopes: input.scopes,
        transport_pqc_suite: input.transport_pqc_suite,
        issued_at: input.issued_at,
        expires_at: input.expires_at,
    })
}

pub(crate) async fn pg_find_active_session(
    pool: &PgPool,
    token_sha256: &str,
    now: DateTime<Utc>,
) -> Result<Option<AuthenticatedPrincipalView>, KernelError> {
    let row = sqlx::query_as::<_, PgSessionViewRow>(
        r#"
        SELECT s.id AS session_id, s.tenant_id, s.principal_id, p.email, p.display_name,
               p.status AS principal_status, s.amr, s.scopes, s.transport_pqc_suite, s.expires_at
        FROM authn.sessions s
        JOIN authn.principals p ON p.tenant_id = s.tenant_id AND p.id = s.principal_id
        WHERE s.token_sha256 = $1 AND s.revoked_at IS NULL AND s.expires_at > $2
        "#,
    )
    .bind(token_sha256)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("find_active_session_by_hash: {e}")))?;

    row.map(|r| {
        Ok(AuthenticatedPrincipalView {
            session_id: SessionId::from_uuid(r.session_id),
            tenant_id: TenantId::from_uuid(r.tenant_id),
            principal_id: PrincipalId::from_uuid(r.principal_id),
            email: r.email,
            display_name: r.display_name,
            principal_status: PrincipalStatus::parse(&r.principal_status)?,
            amr: r.amr,
            scopes: r.scopes,
            transport_pqc_suite: r.transport_pqc_suite,
            expires_at: r.expires_at,
        })
    })
    .transpose()
}
