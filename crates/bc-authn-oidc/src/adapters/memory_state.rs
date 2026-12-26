use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use uuid::Uuid;

use crate::adapters::memory_repo::InMemoryAuthnRepository;
use crate::domain::models::{PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord};
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, OidcConsentRecord, ParRequestRecord, RefreshTokenRecord,
};

impl InMemoryAuthnRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn r<T>(&self, f: impl FnOnce(&AuthnMemoryState) -> T) -> Result<T, KernelError> {
        let guard = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("authn lock poisoned".to_owned()))?;
        Ok(f(&guard))
    }

    pub(crate) fn w<T>(
        &self,
        f: impl FnOnce(&mut AuthnMemoryState) -> T,
    ) -> Result<T, KernelError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("authn lock poisoned".to_owned()))?;
        Ok(f(&mut guard))
    }
}

#[derive(Clone)]
pub(crate) struct StoredSession {
    pub record: PhantomSessionRecord,
    pub token_sha256: String,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub(crate) struct StoredRefresh {
    pub record: RefreshTokenRecord,
    pub consumed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
pub(crate) struct AuthnMemoryState {
    pub principals: HashMap<(TenantId, PrincipalId), (PrincipalRecord, Option<String>)>,
    pub totp_last_used_step: HashMap<(TenantId, PrincipalId), i64>,
    pub sessions: HashMap<SessionId, StoredSession>,
    pub passkeys: Vec<PasskeyCredentialRecord>,
    pub pars: HashMap<(TenantId, String), (ParRequestRecord, bool)>,
    pub auth_codes: HashMap<String, (AuthorizationCodeRecord, bool)>,
    pub refresh_tokens: HashMap<String, StoredRefresh>,
    pub revoked_jtis: HashSet<(TenantId, Uuid)>,
    pub oidc_consents: HashMap<(TenantId, PrincipalId, String), OidcConsentRecord>,
}
