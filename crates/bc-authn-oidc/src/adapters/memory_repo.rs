use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use uuid::Uuid;

use crate::adapters::memory_oauth::{
    mem_consume_auth_code, mem_consume_par, mem_revoke_all_principal, mem_revoke_refresh_by_hash,
    mem_rotate_refresh,
};
use crate::adapters::memory_principals::{
    mem_create_principal, mem_create_session, mem_find_passkey, mem_find_session,
    mem_list_passkeys, mem_list_principals, mem_record_failed_login, mem_reset_failed_login,
    mem_revoke_session, mem_save_passkey, mem_update_principal_admin,
};
use crate::adapters::memory_state::{AuthnMemoryState, StoredRefresh};
use crate::domain::models::{
    AuthenticatedPrincipalView, NewPasskeyCredential, NewPhantomSession, NewPrincipalInput,
    PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord, PrincipalStatus,
};
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, ParRequestRecord, RefreshRotationOutcome, RefreshTokenRecord,
    RotateRefreshInput, TokenFormat,
};
use crate::domain::ports::AuthnRepository;

/// Deterministic in-memory `AuthnRepository` implementing full OAuth 2.1, Passkey & SCIM kill semantics.
#[derive(Default)]
pub struct InMemoryAuthnRepository {
    state: RwLock<AuthnMemoryState>,
}

impl InMemoryAuthnRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with_read<T>(&self, f: impl FnOnce(&AuthnMemoryState) -> T) -> Result<T, KernelError> {
        let guard = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("authn lock poisoned".to_owned()))?;
        Ok(f(&guard))
    }

    fn with_write<T>(&self, f: impl FnOnce(&mut AuthnMemoryState) -> T) -> Result<T, KernelError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("authn lock poisoned".to_owned()))?;
        Ok(f(&mut guard))
    }
}

#[async_trait]
impl AuthnRepository for InMemoryAuthnRepository {
    async fn create_principal(
        &self,
        input: NewPrincipalInput,
    ) -> Result<PrincipalRecord, KernelError> {
        self.with_write(|s| mem_create_principal(s, input))?
    }

    async fn find_principal_with_hash(
        &self,
        tenant_id: TenantId,
        email_normalized: &str,
    ) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError> {
        self.with_read(|s| {
            s.principals
                .values()
                .find(|(p, _)| p.tenant_id == tenant_id && p.email_normalized == email_normalized)
                .cloned()
        })
    }

    async fn find_principal_by_id(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<PrincipalRecord>, KernelError> {
        self.with_read(|s| {
            s.principals
                .get(&(tenant_id, principal_id))
                .map(|(p, _)| p.clone())
        })
    }

    async fn list_principals(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<PrincipalRecord>, u64), KernelError> {
        self.with_read(|s| mem_list_principals(s, tenant_id, page, limit))
    }

    async fn update_principal_admin(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        display_name: Option<String>,
        status: Option<PrincipalStatus>,
        password_argon2id_hash: Option<String>,
    ) -> Result<PrincipalRecord, KernelError> {
        self.with_write(|s| {
            mem_update_principal_admin(
                s,
                tenant_id,
                principal_id,
                display_name,
                status,
                password_argon2id_hash,
            )
        })?
    }

    async fn record_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        max_attempts: i16,
        lockout_seconds: i64,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.with_write(|s| {
            mem_record_failed_login(
                s,
                tenant_id,
                principal_id,
                max_attempts,
                lockout_seconds,
                now,
            );
        })
    }

    async fn reset_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        _now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.with_write(|s| mem_reset_failed_login(s, tenant_id, principal_id))
    }

    async fn create_phantom_session(
        &self,
        input: NewPhantomSession,
    ) -> Result<PhantomSessionRecord, KernelError> {
        self.with_write(|s| mem_create_session(s, input))
    }

    async fn find_active_session_by_hash(
        &self,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthenticatedPrincipalView>, KernelError> {
        self.with_read(|s| mem_find_session(s, token_sha256, now))
    }

    async fn revoke_session(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), KernelError> {
        self.with_write(|s| mem_revoke_session(s, tenant_id, session_id))
    }

    async fn save_webauthn_credential(
        &self,
        cred: NewPasskeyCredential,
    ) -> Result<PasskeyCredentialRecord, KernelError> {
        self.with_write(|s| mem_save_passkey(s, cred))?
    }

    async fn list_webauthn_credentials(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Vec<PasskeyCredentialRecord>, KernelError> {
        self.with_read(|s| mem_list_passkeys(s, tenant_id, principal_id))
    }

    async fn find_webauthn_credential_by_b64u(
        &self,
        tenant_id: TenantId,
        credential_id_b64u: &str,
    ) -> Result<Option<PasskeyCredentialRecord>, KernelError> {
        self.with_read(|s| mem_find_passkey(s, tenant_id, credential_id_b64u))
    }

    async fn update_webauthn_sign_count(
        &self,
        tenant_id: TenantId,
        credential_id: &[u8],
        new_count: u32,
    ) -> Result<(), KernelError> {
        self.with_write(|s| {
            if let Some(c) = s
                .passkeys
                .iter_mut()
                .find(|c| c.tenant_id == tenant_id && c.credential_id == credential_id)
            {
                c.sign_count = new_count;
            }
        })
    }

    async fn store_par_request(&self, par: ParRequestRecord) -> Result<(), KernelError> {
        self.with_write(|s| {
            s.pars
                .insert((par.tenant_id, par.request_uri.clone()), (par, false));
        })
    }

    async fn consume_par_request(
        &self,
        tenant_id: TenantId,
        request_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ParRequestRecord>, KernelError> {
        self.with_write(|s| mem_consume_par(s, tenant_id, request_uri, now))
    }

    async fn store_auth_code(&self, code: AuthorizationCodeRecord) -> Result<(), KernelError> {
        self.with_write(|s| {
            s.auth_codes.insert(code.code_sha256.clone(), (code, false));
        })
    }

    async fn consume_auth_code(
        &self,
        tenant_id: TenantId,
        code_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthorizationCodeRecord>, KernelError> {
        self.with_write(|s| mem_consume_auth_code(s, tenant_id, code_sha256, now))
    }

    async fn store_refresh_token(&self, token: RefreshTokenRecord) -> Result<(), KernelError> {
        self.with_write(|s| {
            s.refresh_tokens.insert(
                token.token_sha256.clone(),
                StoredRefresh {
                    record: token,
                    consumed_at: None,
                    revoked_at: None,
                },
            );
        })
    }

    async fn rotate_refresh_token(
        &self,
        input: RotateRefreshInput,
    ) -> Result<RefreshRotationOutcome, KernelError> {
        self.with_write(|s| mem_rotate_refresh(s, input))?
    }

    async fn revoke_refresh_token_by_hash(
        &self,
        tenant_id: TenantId,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError> {
        self.with_write(|s| mem_revoke_refresh_by_hash(s, tenant_id, token_sha256, now))
    }

    async fn revoke_jti(
        &self,
        tenant_id: TenantId,
        jti: Uuid,
        _principal_id: Option<PrincipalId>,
        _format: TokenFormat,
        _reason: &str,
        _expires_at: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.with_write(|s| {
            s.revoked_jtis.insert((tenant_id, jti));
        })
    }

    async fn is_jti_revoked(&self, tenant_id: TenantId, jti: Uuid) -> Result<bool, KernelError> {
        self.with_read(|s| s.revoked_jtis.contains(&(tenant_id, jti)))
    }

    async fn revoke_all_for_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        _reason: &str,
    ) -> Result<u64, KernelError> {
        self.with_write(|s| mem_revoke_all_principal(s, tenant_id, principal_id, Utc::now()))
    }
}
