use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use uuid::Uuid;

use crate::adapters::memory_state::AuthnMemoryState;
use crate::adapters::{memory_consents as mc, memory_oauth as mo, memory_principals as mp};
use crate::domain::models::{
    AuthenticatedPrincipalView, NewPasskeyCredential, NewPhantomSession, NewPrincipalInput,
    PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord, PrincipalStatus,
};
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, OidcConsentRecord, ParRequestRecord, RefreshRotationOutcome,
    RefreshTokenRecord, RotateRefreshInput, TokenFormat,
};
use crate::domain::ports::AuthnRepository;

/// Deterministic in-memory `AuthnRepository` implementing OAuth 2.1, DPoP, OIDC Consent & Passkeys.
#[derive(Default)]
pub struct InMemoryAuthnRepository {
    pub(crate) state: RwLock<AuthnMemoryState>,
}

#[async_trait]
impl AuthnRepository for InMemoryAuthnRepository {
    async fn create_principal(
        &self,
        input: NewPrincipalInput,
    ) -> Result<PrincipalRecord, KernelError> {
        self.w(|s| mp::mem_create_principal(s, input))?
    }

    async fn find_principal_with_hash(
        &self,
        tid: TenantId,
        email: &str,
    ) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError> {
        self.r(|s| mc::mem_find_principal_with_hash(s, tid, email))
    }

    async fn find_principal_by_id(
        &self,
        tid: TenantId,
        pid: PrincipalId,
    ) -> Result<Option<PrincipalRecord>, KernelError> {
        self.r(|s| s.principals.get(&(tid, pid)).map(|(p, _)| p.clone()))
    }

    async fn list_principals(
        &self,
        tid: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<PrincipalRecord>, u64), KernelError> {
        self.r(|s| mp::mem_list_principals(s, tid, page, limit))
    }

    async fn update_principal_admin(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        name: Option<String>,
        st: Option<PrincipalStatus>,
        hash: Option<String>,
    ) -> Result<PrincipalRecord, KernelError> {
        self.w(|s| mp::mem_update_principal_admin(s, tid, pid, name, st, hash))?
    }

    async fn record_failed_login(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        max: i16,
        win: i64,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.w(|s| mp::mem_record_failed_login(s, tid, pid, max, win, now))
    }

    async fn reset_failed_login(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        _now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.w(|s| mp::mem_reset_failed_login(s, tid, pid))
    }

    async fn try_claim_totp_step(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        step: i64,
        _now: DateTime<Utc>,
    ) -> Result<bool, KernelError> {
        self.w(|s| mc::mem_try_claim_totp_step(s, tid, pid, step))?
    }

    async fn configure_principal_totp(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        seed: Option<Vec<u8>>,
    ) -> Result<(), KernelError> {
        self.w(|s| mc::mem_configure_principal_totp(s, tid, pid, seed))?
    }

    async fn create_phantom_session(
        &self,
        input: NewPhantomSession,
    ) -> Result<PhantomSessionRecord, KernelError> {
        self.w(|s| mp::mem_create_session(s, input))
    }

    async fn find_active_session_by_hash(
        &self,
        sha: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthenticatedPrincipalView>, KernelError> {
        self.r(|s| mp::mem_find_session(s, sha, now))
    }

    async fn revoke_session(&self, tid: TenantId, sid: SessionId) -> Result<(), KernelError> {
        self.w(|s| mp::mem_revoke_session(s, tid, sid))
    }

    async fn save_webauthn_credential(
        &self,
        cred: NewPasskeyCredential,
    ) -> Result<PasskeyCredentialRecord, KernelError> {
        self.w(|s| mp::mem_save_passkey(s, cred))?
    }

    async fn list_webauthn_credentials(
        &self,
        tid: TenantId,
        pid: PrincipalId,
    ) -> Result<Vec<PasskeyCredentialRecord>, KernelError> {
        self.r(|s| mp::mem_list_passkeys(s, tid, pid))
    }

    async fn find_webauthn_credential_by_b64u(
        &self,
        tid: TenantId,
        cred_b64u: &str,
    ) -> Result<Option<PasskeyCredentialRecord>, KernelError> {
        self.r(|s| mp::mem_find_passkey(s, tid, cred_b64u))
    }

    async fn update_webauthn_sign_count(
        &self,
        tid: TenantId,
        cred_id: &[u8],
        cnt: u32,
    ) -> Result<(), KernelError> {
        self.w(|s| mc::mem_update_passkey_sign_count(s, tid, cred_id, cnt))
    }

    async fn store_par_request(&self, par: ParRequestRecord) -> Result<(), KernelError> {
        self.w(|s| mo::mem_store_par(s, par))
    }

    async fn consume_par_request(
        &self,
        tid: TenantId,
        uri: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ParRequestRecord>, KernelError> {
        self.w(|s| mo::mem_consume_par(s, tid, uri, now))
    }

    async fn store_auth_code(&self, code: AuthorizationCodeRecord) -> Result<(), KernelError> {
        self.w(|s| mo::mem_store_auth_code(s, code))
    }

    async fn consume_auth_code(
        &self,
        tid: TenantId,
        sha: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthorizationCodeRecord>, KernelError> {
        self.w(|s| mo::mem_consume_auth_code(s, tid, sha, now))
    }

    async fn store_refresh_token(&self, token: RefreshTokenRecord) -> Result<(), KernelError> {
        self.w(|s| mo::mem_store_refresh(s, token))
    }

    async fn rotate_refresh_token(
        &self,
        input: RotateRefreshInput,
    ) -> Result<RefreshRotationOutcome, KernelError> {
        self.w(|s| mo::mem_rotate_refresh(s, input))?
    }

    async fn revoke_refresh_token_by_hash(
        &self,
        tid: TenantId,
        sha: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError> {
        self.w(|s| mo::mem_revoke_refresh_by_hash(s, tid, sha, now))
    }

    async fn revoke_jti(
        &self,
        tid: TenantId,
        jti: Uuid,
        _pid: Option<PrincipalId>,
        _fmt: TokenFormat,
        _reason: &str,
        _exp: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.w(|s| {
            s.revoked_jtis.insert((tid, jti));
        })
    }

    async fn is_jti_revoked(&self, tid: TenantId, jti: Uuid) -> Result<bool, KernelError> {
        self.r(|s| s.revoked_jtis.contains(&(tid, jti)))
    }

    async fn revoke_all_for_principal(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        _reason: &str,
    ) -> Result<u64, KernelError> {
        self.w(|s| mo::mem_revoke_all_principal(s, tid, pid, Utc::now()))
    }

    async fn get_oidc_consent(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        cid: &str,
    ) -> Result<Option<OidcConsentRecord>, KernelError> {
        self.r(|s| mc::mem_get_oidc_consent(s, tid, pid, cid))
    }

    async fn upsert_oidc_consent(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        cid: &str,
        scopes: &str,
    ) -> Result<OidcConsentRecord, KernelError> {
        self.w(|s| mc::mem_upsert_oidc_consent(s, tid, pid, cid, scopes))?
    }
}
