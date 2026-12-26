use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::adapters::{
    pg_consents as pc, pg_oauth as po, pg_passkeys as ppk, pg_principals as pp,
    pg_principals_admin as ppa, pg_refresh as pr,
};
use crate::domain::models::{
    AuthenticatedPrincipalView, NewPasskeyCredential, NewPhantomSession, NewPrincipalInput,
    PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord, PrincipalStatus,
};
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, OidcConsentRecord, ParRequestRecord, RefreshRotationOutcome,
    RefreshTokenRecord, RotateRefreshInput, TokenFormat,
};
use crate::domain::ports::AuthnRepository;

/// PostgreSQL 16 adapter for `schema: authn` (`V4` + `V9__auth2027_dpop_xwing_and_consent.sql`).
#[derive(Clone)]
pub struct PgAuthnRepository {
    pub(crate) pool: PgPool,
}

#[async_trait]
impl AuthnRepository for PgAuthnRepository {
    async fn create_principal(
        &self,
        input: NewPrincipalInput,
    ) -> Result<PrincipalRecord, KernelError> {
        pp::pg_create_principal(&self.pool, input).await
    }

    async fn find_principal_with_hash(
        &self,
        tid: TenantId,
        email: &str,
    ) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError> {
        pp::pg_find_principal_with_hash(&self.pool, tid, email).await
    }

    async fn find_principal_by_id(
        &self,
        tid: TenantId,
        pid: PrincipalId,
    ) -> Result<Option<PrincipalRecord>, KernelError> {
        pp::pg_find_principal_by_id(&self.pool, tid, pid).await
    }

    async fn list_principals(
        &self,
        tid: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<PrincipalRecord>, u64), KernelError> {
        ppa::pg_list_principals(&self.pool, tid, page, limit).await
    }

    async fn update_principal_admin(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        name: Option<String>,
        st: Option<PrincipalStatus>,
        hash: Option<String>,
    ) -> Result<PrincipalRecord, KernelError> {
        ppa::pg_update_principal_admin(&self.pool, tid, pid, name, st, hash).await
    }

    async fn record_failed_login(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        max: i16,
        win: i64,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        ppa::pg_record_failed_login(&self.pool, tid, pid, max, win, now).await
    }

    async fn reset_failed_login(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        ppa::pg_reset_failed_login(&self.pool, tid, pid, now).await
    }

    async fn try_claim_totp_step(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        step: i64,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError> {
        pc::pg_try_claim_totp_step(&self.pool, tid, pid, step, now).await
    }

    async fn configure_principal_totp(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        seed: Option<Vec<u8>>,
    ) -> Result<(), KernelError> {
        pc::pg_configure_principal_totp(&self.pool, tid, pid, seed).await
    }

    async fn create_phantom_session(
        &self,
        input: NewPhantomSession,
    ) -> Result<PhantomSessionRecord, KernelError> {
        pp::pg_create_session(&self.pool, input).await
    }

    async fn find_active_session_by_hash(
        &self,
        sha: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthenticatedPrincipalView>, KernelError> {
        pp::pg_find_active_session(&self.pool, sha, now).await
    }

    async fn revoke_session(&self, tid: TenantId, sid: SessionId) -> Result<(), KernelError> {
        ppa::pg_revoke_session(&self.pool, tid, sid).await
    }

    async fn save_webauthn_credential(
        &self,
        cred: NewPasskeyCredential,
    ) -> Result<PasskeyCredentialRecord, KernelError> {
        ppk::pg_save_passkey(&self.pool, cred).await
    }

    async fn list_webauthn_credentials(
        &self,
        tid: TenantId,
        pid: PrincipalId,
    ) -> Result<Vec<PasskeyCredentialRecord>, KernelError> {
        ppk::pg_list_passkeys(&self.pool, tid, pid).await
    }

    async fn find_webauthn_credential_by_b64u(
        &self,
        tid: TenantId,
        b64u: &str,
    ) -> Result<Option<PasskeyCredentialRecord>, KernelError> {
        ppk::pg_find_passkey_b64u(&self.pool, tid, b64u).await
    }

    async fn update_webauthn_sign_count(
        &self,
        tid: TenantId,
        cid: &[u8],
        cnt: u32,
    ) -> Result<(), KernelError> {
        ppk::pg_update_passkey_count(&self.pool, tid, cid, cnt).await
    }

    async fn store_par_request(&self, par: ParRequestRecord) -> Result<(), KernelError> {
        po::pg_store_par(&self.pool, par).await
    }

    async fn consume_par_request(
        &self,
        tid: TenantId,
        uri: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ParRequestRecord>, KernelError> {
        po::pg_consume_par(&self.pool, tid, uri, now).await
    }

    async fn store_auth_code(&self, code: AuthorizationCodeRecord) -> Result<(), KernelError> {
        po::pg_store_code(&self.pool, code).await
    }

    async fn consume_auth_code(
        &self,
        tid: TenantId,
        sha: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthorizationCodeRecord>, KernelError> {
        po::pg_consume_code(&self.pool, tid, sha, now).await
    }

    async fn store_refresh_token(&self, token: RefreshTokenRecord) -> Result<(), KernelError> {
        pr::pg_store_refresh(&self.pool, token).await
    }

    async fn rotate_refresh_token(
        &self,
        input: RotateRefreshInput,
    ) -> Result<RefreshRotationOutcome, KernelError> {
        pr::pg_rotate_refresh(&self.pool, input).await
    }

    async fn revoke_refresh_token_by_hash(
        &self,
        tid: TenantId,
        sha: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError> {
        pr::pg_revoke_refresh_by_hash(&self.pool, tid, sha, now).await
    }

    async fn revoke_jti(
        &self,
        tid: TenantId,
        jti: Uuid,
        pid: Option<PrincipalId>,
        fmt: TokenFormat,
        reason: &str,
        exp: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        pc::pg_revoke_jti(&self.pool, tid, jti, pid, fmt, reason, exp).await
    }

    async fn is_jti_revoked(&self, tid: TenantId, jti: Uuid) -> Result<bool, KernelError> {
        pc::pg_is_jti_revoked(&self.pool, tid, jti).await
    }

    async fn revoke_all_for_principal(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        reason: &str,
    ) -> Result<u64, KernelError> {
        pc::pg_revoke_all_for_principal(&self.pool, tid, pid, reason).await
    }

    async fn get_oidc_consent(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        cid: &str,
    ) -> Result<Option<OidcConsentRecord>, KernelError> {
        pc::pg_get_oidc_consent(&self.pool, tid, pid, cid).await
    }

    async fn upsert_oidc_consent(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        cid: &str,
        scopes: &str,
    ) -> Result<OidcConsentRecord, KernelError> {
        pc::pg_upsert_oidc_consent(&self.pool, tid, pid, cid, scopes).await
    }
}
