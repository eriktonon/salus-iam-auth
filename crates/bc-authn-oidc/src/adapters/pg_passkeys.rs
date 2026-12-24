use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::domain::models::{NewPasskeyCredential, PasskeyCredentialRecord};

#[derive(sqlx::FromRow)]
struct PgPasskeyRow {
    id: Uuid,
    tenant_id: Uuid,
    principal_id: Uuid,
    credential_id: Vec<u8>,
    credential_id_b64u: String,
    public_key_cose: Vec<u8>,
    sign_count: i64,
    rp_id: String,
    user_verified: bool,
    label: String,
    status: String,
    created_at: DateTime<Utc>,
}

impl From<PgPasskeyRow> for PasskeyCredentialRecord {
    fn from(r: PgPasskeyRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            principal_id: PrincipalId::from_uuid(r.principal_id),
            credential_id: r.credential_id,
            credential_id_b64u: r.credential_id_b64u,
            public_key_cose: r.public_key_cose,
            sign_count: u32::try_from(r.sign_count.max(0)).unwrap_or(0),
            rp_id: r.rp_id,
            user_verified: r.user_verified,
            label: r.label,
            status: r.status,
            created_at: r.created_at,
        }
    }
}

pub(crate) async fn pg_save_passkey(
    pool: &PgPool,
    cred: NewPasskeyCredential,
) -> Result<PasskeyCredentialRecord, KernelError> {
    let row = sqlx::query_as::<_, PgPasskeyRow>(
        r#"
        INSERT INTO authn.passkey_credentials (
            id, tenant_id, principal_id, credential_id, credential_id_b64u,
            public_key_cose, sign_count, rp_id, user_verified, label
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        RETURNING id, tenant_id, principal_id, credential_id, credential_id_b64u,
                  public_key_cose, sign_count, rp_id, user_verified, label, status, created_at
        "#,
    )
    .bind(cred.id)
    .bind(cred.tenant_id.into_uuid())
    .bind(cred.principal_id.into_uuid())
    .bind(&cred.credential_id)
    .bind(&cred.credential_id_b64u)
    .bind(&cred.public_key_cose)
    .bind(i64::from(cred.sign_count))
    .bind(&cred.rp_id)
    .bind(cred.user_verified)
    .bind(&cred.label)
    .fetch_one(pool)
    .await
    .map_err(|e| KernelError::Conflict(format!("save_webauthn_credential: {e}")))?;

    Ok(PasskeyCredentialRecord::from(row))
}

pub(crate) async fn pg_list_passkeys(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
) -> Result<Vec<PasskeyCredentialRecord>, KernelError> {
    let rows = sqlx::query_as::<_, PgPasskeyRow>(
        r#"
        SELECT id, tenant_id, principal_id, credential_id, credential_id_b64u,
               public_key_cose, sign_count, rp_id, user_verified, label, status, created_at
        FROM authn.passkey_credentials
        WHERE tenant_id = $1 AND principal_id = $2 AND status = 'active'
        ORDER BY created_at DESC
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("list_webauthn_credentials: {e}")))?;

    Ok(rows
        .into_iter()
        .map(PasskeyCredentialRecord::from)
        .collect())
}

pub(crate) async fn pg_find_passkey_b64u(
    pool: &PgPool,
    tenant_id: TenantId,
    credential_id_b64u: &str,
) -> Result<Option<PasskeyCredentialRecord>, KernelError> {
    let row = sqlx::query_as::<_, PgPasskeyRow>(
        r#"
        SELECT id, tenant_id, principal_id, credential_id, credential_id_b64u,
               public_key_cose, sign_count, rp_id, user_verified, label, status, created_at
        FROM authn.passkey_credentials
        WHERE tenant_id = $1 AND credential_id_b64u = $2 AND status = 'active'
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(credential_id_b64u)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("find_webauthn_credential_by_b64u: {e}")))?;

    Ok(row.map(PasskeyCredentialRecord::from))
}

pub(crate) async fn pg_update_passkey_count(
    pool: &PgPool,
    tenant_id: TenantId,
    credential_id: &[u8],
    new_count: u32,
) -> Result<(), KernelError> {
    sqlx::query(
        r#"
        UPDATE authn.passkey_credentials
        SET sign_count = $3, last_used_at = NOW()
        WHERE tenant_id = $1 AND credential_id = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(credential_id)
    .bind(i64::from(new_count))
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("update_webauthn_sign_count: {e}")))?;
    Ok(())
}
