use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::adapters::pg_oauth::{pg_consume_code, pg_consume_par, pg_store_code, pg_store_par};
use crate::adapters::pg_passkeys::{
    pg_find_passkey_b64u, pg_list_passkeys, pg_save_passkey, pg_update_passkey_count,
};
use crate::adapters::pg_principals::{
    pg_create_principal, pg_create_session, pg_find_active_session, pg_find_principal_by_id,
    pg_find_principal_with_hash,
};
use crate::adapters::pg_principals_admin::{
    pg_list_principals, pg_record_failed_login, pg_reset_failed_login, pg_revoke_session,
    pg_update_principal_admin,
};
use crate::adapters::pg_refresh::{
    pg_revoke_all_for_principal, pg_revoke_jti, pg_rotate_refresh, pg_store_refresh,
};
use crate::domain::models::{
    AuthenticatedPrincipalView, NewPasskeyCredential, NewPhantomSession, NewPrincipalInput,
    PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord, PrincipalStatus,
};
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, ParRequestRecord, RefreshRotationOutcome, RefreshTokenRecord,
    RotateRefreshInput, TokenFormat,
};
use crate::domain::ports::AuthnRepository;

/// PostgreSQL 16 adapter for `schema: authn` (`V4__authn_principals_passkeys_oauth2.sql`).
#[derive(Clone)]
pub struct PgAuthnRepository {
    pool: PgPool,
}

impl PgAuthnRepository {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn purge_expired_ephemeral(&self, limit: i64) -> Result<u64, KernelError> {
        let clamped = limit.clamp(1, 5000);
        let r1 = sqlx::query(
            "DELETE FROM authn.sessions WHERE id IN (SELECT id FROM authn.sessions WHERE expires_at <= NOW() LIMIT $1)",
        )
        .bind(clamped)
        .execute(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("purge sessions: {e}")))?;
        let r2 = sqlx::query(
            "DELETE FROM authn.par_requests WHERE id IN (SELECT id FROM authn.par_requests WHERE expires_at <= NOW() LIMIT $1)",
        )
        .bind(clamped)
        .execute(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("purge par: {e}")))?;
        Ok(r1.rows_affected() + r2.rows_affected())
    }
}

#[async_trait]
impl AuthnRepository for PgAuthnRepository {
    async fn create_principal(
        &self,
        input: NewPrincipalInput,
    ) -> Result<PrincipalRecord, KernelError> {
        pg_create_principal(&self.pool, input).await
    }

    async fn find_principal_with_hash(
        &self,
        tenant_id: TenantId,
        email_normalized: &str,
    ) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError> {
        pg_find_principal_with_hash(&self.pool, tenant_id, email_normalized).await
    }

    async fn find_principal_by_id(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<PrincipalRecord>, KernelError> {
        pg_find_principal_by_id(&self.pool, tenant_id, principal_id).await
    }

    async fn list_principals(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<PrincipalRecord>, u64), KernelError> {
        pg_list_principals(&self.pool, tenant_id, page, limit).await
    }

    async fn update_principal_admin(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        display_name: Option<String>,
        status: Option<PrincipalStatus>,
        password_argon2id_hash: Option<String>,
    ) -> Result<PrincipalRecord, KernelError> {
        pg_update_principal_admin(
            &self.pool,
            tenant_id,
            principal_id,
            display_name,
            status,
            password_argon2id_hash,
        )
        .await
    }

    async fn record_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        max_attempts: i16,
        lockout_seconds: i64,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        pg_record_failed_login(
            &self.pool,
            tenant_id,
            principal_id,
            max_attempts,
            lockout_seconds,
            now,
        )
        .await
    }

    async fn reset_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        pg_reset_failed_login(&self.pool, tenant_id, principal_id, now).await
    }

    async fn create_phantom_session(
        &self,
        input: NewPhantomSession,
    ) -> Result<PhantomSessionRecord, KernelError> {
        pg_create_session(&self.pool, input).await
    }

    async fn find_active_session_by_hash(
        &self,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthenticatedPrincipalView>, KernelError> {
        pg_find_active_session(&self.pool, token_sha256, now).await
    }

    async fn revoke_session(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), KernelError> {
        pg_revoke_session(&self.pool, tenant_id, session_id).await
    }

    async fn save_webauthn_credential(
        &self,
        cred: NewPasskeyCredential,
    ) -> Result<PasskeyCredentialRecord, KernelError> {
        pg_save_passkey(&self.pool, cred).await
    }

    async fn list_webauthn_credentials(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Vec<PasskeyCredentialRecord>, KernelError> {
        pg_list_passkeys(&self.pool, tenant_id, principal_id).await
    }

    async fn find_webauthn_credential_by_b64u(
        &self,
        tenant_id: TenantId,
        credential_id_b64u: &str,
    ) -> Result<Option<PasskeyCredentialRecord>, KernelError> {
        pg_find_passkey_b64u(&self.pool, tenant_id, credential_id_b64u).await
    }

    async fn update_webauthn_sign_count(
        &self,
        tenant_id: TenantId,
        credential_id: &[u8],
        new_count: u32,
    ) -> Result<(), KernelError> {
        pg_update_passkey_count(&self.pool, tenant_id, credential_id, new_count).await
    }

    async fn store_par_request(&self, par: ParRequestRecord) -> Result<(), KernelError> {
        pg_store_par(&self.pool, par).await
    }

    async fn consume_par_request(
        &self,
        tenant_id: TenantId,
        request_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ParRequestRecord>, KernelError> {
        pg_consume_par(&self.pool, tenant_id, request_uri, now).await
    }

    async fn store_auth_code(&self, code: AuthorizationCodeRecord) -> Result<(), KernelError> {
        pg_store_code(&self.pool, code).await
    }

    async fn consume_auth_code(
        &self,
        tenant_id: TenantId,
        code_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthorizationCodeRecord>, KernelError> {
        pg_consume_code(&self.pool, tenant_id, code_sha256, now).await
    }

    async fn store_refresh_token(&self, token: RefreshTokenRecord) -> Result<(), KernelError> {
        pg_store_refresh(&self.pool, token).await
    }

    async fn rotate_refresh_token(
        &self,
        input: RotateRefreshInput,
    ) -> Result<RefreshRotationOutcome, KernelError> {
        pg_rotate_refresh(&self.pool, input).await
    }

    async fn revoke_refresh_token_by_hash(
        &self,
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
        .execute(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("revoke_refresh: {e}")))?;
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_jti(
        &self,
        tenant_id: TenantId,
        jti: Uuid,
        principal_id: Option<PrincipalId>,
        format: TokenFormat,
        reason: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        pg_revoke_jti(
            &self.pool,
            tenant_id,
            jti,
            principal_id,
            format,
            reason,
            expires_at,
        )
        .await
    }

    async fn is_jti_revoked(&self, tenant_id: TenantId, jti: Uuid) -> Result<bool, KernelError> {
        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM authn.revoked_hybrid_jtis WHERE tenant_id = $1 AND jti = $2 AND expires_at > NOW()",
        )
        .bind(tenant_id.into_uuid())
        .bind(jti)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("is_jti_revoked: {e}")))?;
        Ok(exists.is_some())
    }

    async fn revoke_all_for_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        reason: &str,
    ) -> Result<u64, KernelError> {
        pg_revoke_all_for_principal(&self.pool, tenant_id, principal_id, reason).await
    }
}
