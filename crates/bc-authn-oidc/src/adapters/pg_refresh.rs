use chrono::{DateTime, Duration, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use sqlx::PgPool;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::domain::oauth_models::{RefreshRotationOutcome, RefreshTokenRecord, RotateRefreshInput};

#[derive(sqlx::FromRow)]
struct PgRefreshRow {
    id: Uuid,
    tenant_id: Uuid,
    principal_id: Uuid,
    session_id: Option<Uuid>,
    family_id: Uuid,
    client_id: String,
    scope: String,
    amr: Vec<String>,
    rotation_generation: i32,
    dpop_jkt: Option<String>,
    consumed_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
}

pub(crate) async fn pg_store_refresh(
    pool: &PgPool,
    token: RefreshTokenRecord,
) -> Result<(), KernelError> {
    sqlx::query(
        r#"
        INSERT INTO authn.refresh_tokens (
            id, tenant_id, principal_id, session_id, family_id, parent_token_id,
            client_id, token_sha256, scope, amr, rotation_generation, dpop_jkt, expires_at
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        "#,
    )
    .bind(token.id)
    .bind(token.tenant_id.into_uuid())
    .bind(token.principal_id.into_uuid())
    .bind(token.session_id.map(SessionId::into_uuid))
    .bind(token.family_id)
    .bind(token.parent_token_id)
    .bind(&token.client_id)
    .bind(&token.token_sha256)
    .bind(&token.scope)
    .bind(&token.amr)
    .bind(token.rotation_generation)
    .bind(&token.dpop_jkt)
    .bind(token.expires_at)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("store_refresh_token: {e}")))?;
    Ok(())
}

pub(crate) async fn pg_rotate_refresh(
    pool: &PgPool,
    input: RotateRefreshInput,
) -> Result<RefreshRotationOutcome, KernelError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| KernelError::Internal(format!("refresh tx begin: {e}")))?;

    let row = sqlx::query_as::<_, PgRefreshRow>(
        r#"
        SELECT id, tenant_id, principal_id, session_id, family_id, client_id,
               scope, amr, rotation_generation, dpop_jkt, consumed_at, revoked_at, expires_at
        FROM authn.refresh_tokens
        WHERE tenant_id = $1 AND client_id = $2 AND token_sha256 = $3
        FOR UPDATE
        "#,
    )
    .bind(input.tenant_id.into_uuid())
    .bind(&input.client_id)
    .bind(&input.presented_token_sha256)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("refresh lock: {e}")))?;

    let Some(r) = row else {
        return Ok(RefreshRotationOutcome::NotFoundOrExpired);
    };

    if r.consumed_at.is_some() {
        let res = sqlx::query(
            r#"
            UPDATE authn.refresh_tokens
            SET revoked_at = $3, revoked_reason = 'refresh_token_reuse_detected'
            WHERE tenant_id = $1 AND family_id = $2 AND revoked_at IS NULL
            "#,
        )
        .bind(input.tenant_id.into_uuid())
        .bind(r.family_id)
        .bind(input.now)
        .execute(&mut *tx)
        .await
        .map_err(|e| KernelError::Internal(format!("kill family: {e}")))?;

        if let Some(sid) = r.session_id {
            sqlx::query(
                "UPDATE authn.sessions SET revoked_at = $3, revoked_reason = 'refresh_token_reuse_detected' WHERE tenant_id = $1 AND id = $2",
            )
            .bind(input.tenant_id.into_uuid())
            .bind(sid)
            .bind(input.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| KernelError::Internal(format!("kill session: {e}")))?;
        }
        tx.commit()
            .await
            .map_err(|e| KernelError::Internal(format!("kill tx commit: {e}")))?;
        return Ok(RefreshRotationOutcome::ReuseDetectedFamilyKilled {
            family_id: r.family_id,
            principal_id: PrincipalId::from_uuid(r.principal_id),
            revoked_count: res.rows_affected(),
        });
    }

    if r.revoked_at.is_some() || r.expires_at <= input.now {
        return Ok(RefreshRotationOutcome::NotFoundOrExpired);
    }

    if let Some(ref bound_jkt) = r.dpop_jkt {
        let Some(ref presented) = input.presented_dpop_jkt else {
            return Ok(RefreshRotationOutcome::DpopMismatch);
        };
        if !bool::from(bound_jkt.as_bytes().ct_eq(presented.as_bytes())) {
            return Ok(RefreshRotationOutcome::DpopMismatch);
        }
    } else if input.require_dpop && input.presented_dpop_jkt.is_none() {
        return Ok(RefreshRotationOutcome::DpopMismatch);
    }

    let next_dpop_jkt = r.dpop_jkt.or(input.presented_dpop_jkt);
    let next_exp = input.now + Duration::seconds(input.ttl_seconds);
    sqlx::query(
        r#"
        INSERT INTO authn.refresh_tokens (
            id, tenant_id, principal_id, session_id, family_id, parent_token_id,
            client_id, token_sha256, scope, amr, rotation_generation, dpop_jkt, expires_at
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        "#,
    )
    .bind(input.new_token_id)
    .bind(r.tenant_id)
    .bind(r.principal_id)
    .bind(r.session_id)
    .bind(r.family_id)
    .bind(Some(r.id))
    .bind(&r.client_id)
    .bind(&input.new_token_sha256)
    .bind(&r.scope)
    .bind(&r.amr)
    .bind(r.rotation_generation + 1)
    .bind(&next_dpop_jkt)
    .bind(next_exp)
    .execute(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("insert rotated refresh: {e}")))?;

    sqlx::query(
        "UPDATE authn.refresh_tokens SET consumed_at = $2, replaced_by_token_id = $3 WHERE id = $1",
    )
    .bind(r.id)
    .bind(input.now)
    .bind(input.new_token_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("mark refresh consumed: {e}")))?;

    tx.commit()
        .await
        .map_err(|e| KernelError::Internal(format!("rotate tx commit: {e}")))?;

    Ok(RefreshRotationOutcome::Rotated(RefreshTokenRecord {
        id: input.new_token_id,
        tenant_id: TenantId::from_uuid(r.tenant_id),
        principal_id: PrincipalId::from_uuid(r.principal_id),
        session_id: r.session_id.map(SessionId::from_uuid),
        family_id: r.family_id,
        parent_token_id: Some(r.id),
        client_id: r.client_id,
        token_sha256: input.new_token_sha256,
        scope: r.scope,
        amr: r.amr,
        rotation_generation: r.rotation_generation + 1,
        dpop_jkt: next_dpop_jkt,
        expires_at: next_exp,
    }))
}

pub(crate) async fn pg_revoke_refresh_by_hash(
    pool: &PgPool,
    tenant_id: TenantId,
    token_sha256: &str,
    now: DateTime<Utc>,
) -> Result<bool, KernelError> {
    let res = sqlx::query(
        "UPDATE authn.refresh_tokens SET revoked_at = $3, revoked_reason = 'rfc7009' WHERE tenant_id = $1 AND token_sha256 = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id.into_uuid())
    .bind(token_sha256)
    .bind(now)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("revoke_refresh: {e}")))?;
    Ok(res.rows_affected() > 0)
}
