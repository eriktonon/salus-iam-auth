use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::domain::oauth_models::{AuthorizationCodeRecord, ParRequestRecord};

#[derive(sqlx::FromRow)]
struct PgParRow {
    id: Uuid,
    tenant_id: Uuid,
    client_id: String,
    request_uri: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: Option<String>,
    oidc_nonce: Option<String>,
    code_challenge_s256: String,
    code_challenge_method: String,
    dpop_jkt: Option<String>,
    expires_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct PgAuthCodeRow {
    id: Uuid,
    tenant_id: Uuid,
    principal_id: Uuid,
    session_id: Option<Uuid>,
    client_id: String,
    code_sha256: String,
    redirect_uri: String,
    scope: String,
    oidc_nonce: Option<String>,
    amr: Vec<String>,
    code_challenge_s256: String,
    code_challenge_method: String,
    dpop_jkt: Option<String>,
    expires_at: DateTime<Utc>,
}

pub(crate) async fn pg_store_par(pool: &PgPool, par: ParRequestRecord) -> Result<(), KernelError> {
    sqlx::query(
        r#"
        INSERT INTO authn.par_requests (
            id, tenant_id, client_id, request_uri, redirect_uri, response_type,
            scope, state, oidc_nonce, code_challenge_s256, code_challenge_method,
            dpop_jkt, expires_at
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        "#,
    )
    .bind(par.id)
    .bind(par.tenant_id.into_uuid())
    .bind(&par.client_id)
    .bind(&par.request_uri)
    .bind(&par.redirect_uri)
    .bind(&par.response_type)
    .bind(&par.scope)
    .bind(&par.state)
    .bind(&par.oidc_nonce)
    .bind(&par.code_challenge_s256)
    .bind(&par.code_challenge_method)
    .bind(&par.dpop_jkt)
    .bind(par.expires_at)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("store_par_request: {e}")))?;
    Ok(())
}

pub(crate) async fn pg_consume_par(
    pool: &PgPool,
    tenant_id: TenantId,
    request_uri: &str,
    now: DateTime<Utc>,
) -> Result<Option<ParRequestRecord>, KernelError> {
    let row = sqlx::query_as::<_, PgParRow>(
        r#"
        UPDATE authn.par_requests
        SET consumed_at = $3
        WHERE tenant_id = $1 AND request_uri = $2 AND consumed_at IS NULL AND expires_at > $3
        RETURNING id, tenant_id, client_id, request_uri, redirect_uri, response_type,
                  scope, state, oidc_nonce, code_challenge_s256, code_challenge_method,
                  dpop_jkt, expires_at
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(request_uri)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("consume_par_request: {e}")))?;

    Ok(row.map(|r| ParRequestRecord {
        id: r.id,
        tenant_id: TenantId::from_uuid(r.tenant_id),
        client_id: r.client_id,
        request_uri: r.request_uri,
        redirect_uri: r.redirect_uri,
        response_type: r.response_type,
        scope: r.scope,
        state: r.state,
        oidc_nonce: r.oidc_nonce,
        code_challenge_s256: r.code_challenge_s256,
        code_challenge_method: r.code_challenge_method,
        dpop_jkt: r.dpop_jkt,
        expires_at: r.expires_at,
    }))
}

pub(crate) async fn pg_store_code(
    pool: &PgPool,
    code: AuthorizationCodeRecord,
) -> Result<(), KernelError> {
    sqlx::query(
        r#"
        INSERT INTO authn.authorization_codes (
            id, tenant_id, principal_id, session_id, client_id, code_sha256,
            redirect_uri, scope, oidc_nonce, amr, code_challenge_s256,
            code_challenge_method, dpop_jkt, expires_at
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
        "#,
    )
    .bind(code.id)
    .bind(code.tenant_id.into_uuid())
    .bind(code.principal_id.into_uuid())
    .bind(code.session_id.map(SessionId::into_uuid))
    .bind(&code.client_id)
    .bind(&code.code_sha256)
    .bind(&code.redirect_uri)
    .bind(&code.scope)
    .bind(&code.oidc_nonce)
    .bind(&code.amr)
    .bind(&code.code_challenge_s256)
    .bind(&code.code_challenge_method)
    .bind(&code.dpop_jkt)
    .bind(code.expires_at)
    .execute(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("store_auth_code: {e}")))?;
    Ok(())
}

pub(crate) async fn pg_consume_code(
    pool: &PgPool,
    tenant_id: TenantId,
    code_sha256: &str,
    now: DateTime<Utc>,
) -> Result<Option<AuthorizationCodeRecord>, KernelError> {
    let row = sqlx::query_as::<_, PgAuthCodeRow>(
        r#"
        UPDATE authn.authorization_codes
        SET consumed_at = $3
        WHERE tenant_id = $1 AND code_sha256 = $2 AND consumed_at IS NULL AND expires_at > $3
        RETURNING id, tenant_id, principal_id, session_id, client_id, code_sha256,
                  redirect_uri, scope, oidc_nonce, amr, code_challenge_s256,
                  code_challenge_method, dpop_jkt, expires_at
        "#,
    )
    .bind(tenant_id.into_uuid())
    .bind(code_sha256)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|e| KernelError::Internal(format!("consume_auth_code: {e}")))?;

    Ok(row.map(|r| AuthorizationCodeRecord {
        id: r.id,
        tenant_id: TenantId::from_uuid(r.tenant_id),
        principal_id: PrincipalId::from_uuid(r.principal_id),
        session_id: r.session_id.map(SessionId::from_uuid),
        client_id: r.client_id,
        code_sha256: r.code_sha256,
        redirect_uri: r.redirect_uri,
        scope: r.scope,
        oidc_nonce: r.oidc_nonce,
        amr: r.amr,
        code_challenge_s256: r.code_challenge_s256,
        code_challenge_method: r.code_challenge_method,
        dpop_jkt: r.dpop_jkt,
        expires_at: r.expires_at,
    }))
}
