use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use sqlx::PgPool;

use crate::adapters::pg_principals::PgPrincipalRow;
use crate::domain::models::{PrincipalRecord, PrincipalStatus};

pub(crate) async fn pg_list_principals(
    pool: &PgPool,
    tenant_id: TenantId,
    page: u32,
    limit: u32,
) -> Result<(Vec<PrincipalRecord>, u64), KernelError> {
    let safe_page = page.max(1);
    let safe_limit = limit.clamp(1, 100);
    let offset = i64::from(safe_page.saturating_sub(1)).saturating_mul(i64::from(safe_limit));

    let total_i64: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM authn.principals WHERE tenant_id = $1")
            .bind(tenant_id.into_uuid())
            .fetch_one(pool)
            .await
            .map_err(|e| KernelError::Internal(format!("count_principals: {e}")))?;

    let rows = sqlx::query_as::<_, PgPrincipalRow>(
        r#"
        SELECT id, tenant_id, principal_kind, email, email_normalized, email_verified,
               display_name, password_argon2id_hash, mfa_totp_enabled, totp_encrypted_seed,
               status, failed_login_count, locked_until, created_at
        FROM authn.principals
        WHERE tenant_id = $1
        ORDER BY created_at ASC, id ASC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(i64::from(safe_limit))
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("list_principals: {e}")))?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(row.into_pair()?.0);
    }
    let total = u64::try_from(total_i64.max(0)).unwrap_or(0);
    Ok((items, total))
}

pub(crate) async fn pg_update_principal_admin(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    display_name: Option<String>,
    status: Option<PrincipalStatus>,
    password_argon2id_hash: Option<String>,
) -> Result<PrincipalRecord, KernelError> {
    let trimmed_display = match display_name {
        Some(raw) => {
            let trimmed = raw.trim().to_owned();
            if !(2..=120).contains(&trimmed.len()) || trimmed.chars().count() < 2 {
                return Err(KernelError::validation_field(
                    "display_name",
                    "must be between 2 and 120 characters",
                ));
            }
            Some(trimmed)
        }
        None => None,
    };
    let status_str = status.map(PrincipalStatus::as_str);
    let should_revoke_tokens =
        password_argon2id_hash.is_some() || status.is_some_and(|s| s != PrincipalStatus::Active);

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| KernelError::Internal(format!("update_principal_admin tx: {e}")))?;

    let row = sqlx::query_as::<_, PgPrincipalRow>(
        r#"
        UPDATE authn.principals
        SET display_name = COALESCE($3, display_name),
            status = COALESCE($4, status),
            password_argon2id_hash = COALESCE($5, password_argon2id_hash),
            password_changed_at = CASE WHEN $5 IS NOT NULL THEN NOW() ELSE password_changed_at END,
            failed_login_count = CASE WHEN $4 = 'active' THEN 0 ELSE failed_login_count END,
            locked_until = CASE WHEN $4 = 'active' THEN NULL ELSE locked_until END,
            offboarded_at = CASE
                WHEN $4 = 'active' THEN NULL
                WHEN $4 = 'offboarded' THEN COALESCE(offboarded_at, NOW())
                ELSE offboarded_at
            END,
            offboarded_reason = CASE
                WHEN $4 = 'active' THEN NULL
                WHEN $4 = 'offboarded' THEN COALESCE(offboarded_reason, 'admin_update')
                ELSE offboarded_reason
            END,
            tokens_valid_after = CASE
                WHEN $5 IS NOT NULL OR ($4 IS NOT NULL AND $4 <> 'active') THEN NOW()
                ELSE tokens_valid_after
            END
        WHERE tenant_id = $1 AND id = $2
        RETURNING id, tenant_id, principal_kind, email, email_normalized, email_verified,
                  display_name, password_argon2id_hash, mfa_totp_enabled, totp_encrypted_seed,
                  status, failed_login_count, locked_until, created_at
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(trimmed_display.as_deref())
    .bind(status_str)
    .bind(password_argon2id_hash.as_deref())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("update_principal_admin: {e}")))?
    .ok_or_else(|| KernelError::NotFound("principal not found".to_owned()))?;

    if should_revoke_tokens {
        sqlx::query(
            "UPDATE authn.sessions SET revoked_at = NOW(), revoked_reason = 'admin_update' WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant_id.into_uuid())
        .bind(principal_id.into_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| KernelError::Internal(format!("revoke sessions on admin update: {e}")))?;

        sqlx::query(
            "UPDATE authn.refresh_tokens SET revoked_at = NOW(), revoked_reason = 'admin_update' WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant_id.into_uuid())
        .bind(principal_id.into_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| KernelError::Internal(format!("revoke refresh on admin update: {e}")))?;
    }

    tx.commit()
        .await
        .map_err(|e| KernelError::Internal(format!("update_principal_admin commit: {e}")))?;

    Ok(row.into_pair()?.0)
}

pub(crate) async fn pg_record_failed_login(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    max_attempts: i16,
    lockout_seconds: i64,
    now: DateTime<Utc>,
) -> Result<(), KernelError> {
    sqlx::query(
        r#"
        UPDATE authn.principals
        SET failed_login_count = failed_login_count + 1,
            locked_until = CASE WHEN failed_login_count + 1 >= $3 THEN $5 + ($4 * INTERVAL '1 second') ELSE locked_until END,
            status = CASE WHEN failed_login_count + 1 >= $3 THEN 'locked' ELSE status END
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(max_attempts)
    .bind(lockout_seconds)
    .bind(now)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("record_failed_login: {e}")))?;
    Ok(())
}

pub(crate) async fn pg_reset_failed_login(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    now: DateTime<Utc>,
) -> Result<(), KernelError> {
    sqlx::query(
        r#"
        UPDATE authn.principals
        SET failed_login_count = 0, locked_until = NULL, last_login_at = $3,
            status = CASE WHEN status = 'locked' THEN 'active' ELSE status END
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(principal_id.into_uuid())
    .bind(now)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("reset_failed_login: {e}")))?;
    Ok(())
}

pub(crate) async fn pg_revoke_session(
    pool: &PgPool,
    tenant_id: TenantId,
    session_id: SessionId,
) -> Result<(), KernelError> {
    sqlx::query(
        "UPDATE authn.sessions SET revoked_at = NOW(), revoked_reason = 'logout' WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id.into_uuid())
    .bind(session_id.into_uuid())
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("revoke_session: {e}")))?;
    Ok(())
}
