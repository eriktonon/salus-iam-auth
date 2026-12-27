use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use kernel_pqc::SuiteStatus;
use kernel_types::{KernelError, PaginationQuery, TenantId};

use crate::domain::models::{
    AppKind, ClientAppRecord, NewClientApp, NewTenantWithKeys, RotateTenantKeysInput,
    SealedSigningKeyRecord, SigningKeyMeta, TenantRecord, UpdateClientAppInput,
};
use crate::domain::ports::TenantRepository;

#[derive(Default)]
struct TenantStoreState {
    tenants: HashMap<TenantId, TenantRecord>,
    apps: Vec<ClientAppRecord>,
    keys: HashMap<TenantId, Vec<SealedSigningKeyRecord>>,
}

/// Deterministic in-memory `TenantRepository` adapter.
#[derive(Default)]
pub struct InMemoryTenantRepository {
    state: RwLock<TenantStoreState>,
}

impl InMemoryTenantRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn read_err<T>(_: std::sync::PoisonError<T>) -> KernelError {
        KernelError::Internal("tenant lock poisoned".to_owned())
    }

    fn write_err<T>(_: std::sync::PoisonError<T>) -> KernelError {
        KernelError::Internal("tenant lock poisoned".to_owned())
    }
}

fn to_meta(k: &SealedSigningKeyRecord) -> SigningKeyMeta {
    let mut pqc = k.public_jwk_pqc.clone();
    pqc.status = k.status;
    SigningKeyMeta {
        tenant_id: k.tenant_id,
        kid: k.kid.clone(),
        key_purpose: k.key_purpose.clone(),
        suite_id: k.suite_id.clone(),
        status: k.status,
        public_jwk_classical: k.public_jwk_classical.clone(),
        public_jwk_pqc: pqc,
        not_before: k.not_before,
        expires_at: k.expires_at,
    }
}

#[async_trait]
impl TenantRepository for InMemoryTenantRepository {
    async fn create_tenant_with_keys(
        &self,
        input: NewTenantWithKeys,
    ) -> Result<TenantRecord, KernelError> {
        let mut guard = self.state.write().map_err(Self::write_err)?;
        if input.is_root_tenant && guard.tenants.values().any(|t| t.is_root_tenant) {
            return Err(KernelError::Conflict(
                "root tenant already bootstrapped".to_owned(),
            ));
        }
        if guard.tenants.values().any(|t| t.slug == input.slug) {
            return Err(KernelError::Conflict(format!(
                "tenant slug '{}' already exists",
                input.slug
            )));
        }
        let active_key_id = input
            .initial_keys
            .iter()
            .find(|k| k.status == SuiteStatus::Active)
            .map_or_else(|| "none".to_owned(), |k| k.kid.clone());

        let record = TenantRecord {
            id: input.id,
            slug: input.slug,
            org_name: input.org_name,
            display_name: input.display_name,
            status: "active".to_owned(),
            is_root_tenant: input.is_root_tenant,
            allow_self_registration: input.allow_self_registration,
            session_ttl_seconds: input.session_ttl_seconds,
            access_token_ttl_seconds: 300,
            refresh_token_ttl_seconds: 604_800,
            mfa_policy: "optional".to_owned(),
            bot_defense_mode: input.bot_defense_mode,
            key_grace_window_seconds: input.key_grace_window_seconds,
            active_key_id,
            created_at: Utc::now(),
        };
        guard.tenants.insert(record.id, record.clone());
        guard.keys.insert(record.id, input.initial_keys);
        Ok(record)
    }

    async fn find_tenant_by_slug(&self, slug: &str) -> Result<Option<TenantRecord>, KernelError> {
        let guard = self.state.read().map_err(Self::read_err)?;
        Ok(guard.tenants.values().find(|t| t.slug == slug).cloned())
    }

    async fn find_tenant_by_id(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<TenantRecord>, KernelError> {
        let guard = self.state.read().map_err(Self::read_err)?;
        Ok(guard.tenants.get(&tenant_id).cloned())
    }

    async fn list_tenants(
        &self,
        page: PaginationQuery,
    ) -> Result<(Vec<TenantRecord>, u64), KernelError> {
        let page = page.validate()?;
        let guard = self.state.read().map_err(Self::read_err)?;
        let mut all: Vec<TenantRecord> = guard.tenants.values().cloned().collect();
        all.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        let total = all.len() as u64;
        let start = usize::try_from(page.offset()).unwrap_or(0);
        let items = all
            .into_iter()
            .skip(start)
            .take(page.limit as usize)
            .collect();
        Ok((items, total))
    }

    async fn create_client_app(&self, input: NewClientApp) -> Result<ClientAppRecord, KernelError> {
        let mut guard = self.state.write().map_err(Self::write_err)?;
        if guard
            .apps
            .iter()
            .any(|a| a.tenant_id == input.tenant_id && a.client_id == input.client_id)
        {
            return Err(KernelError::Conflict("client_id already exists".to_owned()));
        }
        let rec = ClientAppRecord {
            id: input.id,
            tenant_id: input.tenant_id,
            client_id: input.client_id,
            name: input.name,
            app_kind: input.app_kind,
            status: "active".to_owned(),
            client_secret_hash: input.client_secret_hash,
            pkce_required: input.pkce_required,
            pkce_challenge_method: input.pkce_challenge_method,
            redirect_uris: input.redirect_uris,
            allowed_grant_types: input.allowed_grant_types,
            allowed_scopes: input.allowed_scopes,
            allowed_audiences: input.allowed_audiences,
            access_token_ttl_seconds: input.access_token_ttl_seconds,
            require_pqc_token_exchange: input.require_pqc_token_exchange,
            require_dpop: input.require_dpop,
            first_party_skip_consent: input.first_party_skip_consent,
            created_at: Utc::now(),
        };
        guard.apps.push(rec.clone());
        Ok(rec)
    }

    async fn find_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Option<ClientAppRecord>, KernelError> {
        let guard = self.state.read().map_err(Self::read_err)?;
        Ok(guard
            .apps
            .iter()
            .find(|a| a.tenant_id == tenant_id && a.client_id == client_id)
            .cloned())
    }

    async fn list_client_apps(
        &self,
        tenant_id: TenantId,
        page: PaginationQuery,
    ) -> Result<(Vec<ClientAppRecord>, u64), KernelError> {
        let page = page.validate()?;
        let guard = self.state.read().map_err(Self::read_err)?;
        let all: Vec<ClientAppRecord> = guard
            .apps
            .iter()
            .filter(|a| a.tenant_id == tenant_id)
            .cloned()
            .collect();
        let total = u64::try_from(all.len()).unwrap_or(0);
        let start = usize::try_from(page.offset()).unwrap_or(0);
        Ok((
            all.into_iter()
                .skip(start)
                .take(page.limit as usize)
                .collect(),
            total,
        ))
    }

    async fn update_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        input: UpdateClientAppInput,
    ) -> Result<ClientAppRecord, KernelError> {
        let mut guard = self.state.write().map_err(Self::write_err)?;
        let app = guard
            .apps
            .iter_mut()
            .find(|a| a.tenant_id == tenant_id && a.client_id == client_id)
            .ok_or_else(|| KernelError::NotFound(format!("client app '{client_id}' not found")))?;
        if let Some(status) = input.status {
            app.status = status;
        }
        if let Some(scopes) = input.allowed_scopes {
            app.allowed_scopes = scopes;
        }
        if let Some(audiences) = input.allowed_audiences {
            app.allowed_audiences = audiences;
        }
        if let Some(ttl) = input.access_token_ttl_seconds {
            app.access_token_ttl_seconds = ttl;
        }
        Ok(app.clone())
    }

    async fn delete_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<bool, KernelError> {
        let mut guard = self.state.write().map_err(Self::write_err)?;
        let before = guard.apps.len();
        guard
            .apps
            .retain(|a| !(a.tenant_id == tenant_id && a.client_id == client_id));
        Ok(guard.apps.len() < before)
    }

    async fn update_client_app_secret_hash(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        new_secret_hash: String,
    ) -> Result<ClientAppRecord, KernelError> {
        let mut guard = self.state.write().map_err(Self::write_err)?;
        let app = guard
            .apps
            .iter_mut()
            .find(|a| {
                a.tenant_id == tenant_id
                    && a.client_id == client_id
                    && a.app_kind != AppKind::PublicSpaMobile
            })
            .ok_or_else(|| KernelError::NotFound(format!("client app '{client_id}' not found")))?;
        app.client_secret_hash = Some(new_secret_hash);
        Ok(app.clone())
    }

    async fn rotate_signing_keys(
        &self,
        input: RotateTenantKeysInput,
    ) -> Result<Vec<SigningKeyMeta>, KernelError> {
        let mut guard = self.state.write().map_err(Self::write_err)?;
        let now = Utc::now();
        let grace_exp = now + Duration::seconds(i64::from(input.grace_window_seconds));

        let keys = guard
            .keys
            .get_mut(&input.tenant_id)
            .ok_or_else(|| KernelError::NotFound("tenant keys not found".to_owned()))?;

        let mut promoted_kid: Option<String> = None;
        for k in keys.iter_mut() {
            if k.key_purpose == input.key_purpose {
                match k.status {
                    SuiteStatus::Active => {
                        k.status = SuiteStatus::Retiring;
                        k.expires_at = grace_exp;
                        k.public_jwk_pqc.status = SuiteStatus::Retiring;
                        k.public_jwk_pqc.expires_at = grace_exp;
                    }
                    SuiteStatus::Next if promoted_kid.is_none() => {
                        k.status = SuiteStatus::Active;
                        k.public_jwk_pqc.status = SuiteStatus::Active;
                        promoted_kid = Some(k.kid.clone());
                    }
                    _ => {}
                }
            }
        }

        let mut next_key = input.replacement_next_key;
        if promoted_kid.is_none() {
            next_key.status = SuiteStatus::Active;
            next_key.public_jwk_pqc.status = SuiteStatus::Active;
            promoted_kid = Some(next_key.kid.clone());
        }
        keys.push(next_key);
        let metas: Vec<SigningKeyMeta> = keys.iter().map(to_meta).collect();

        if let Some(new_kid) = promoted_kid
            && let Some(t) = guard.tenants.get_mut(&input.tenant_id)
        {
            t.active_key_id = new_kid;
        }

        Ok(metas)
    }

    async fn list_verifying_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<SigningKeyMeta>, KernelError> {
        let guard = self.state.read().map_err(Self::read_err)?;
        let metas = guard
            .keys
            .get(&tenant_id)
            .map(|list| {
                list.iter()
                    .filter(|k| k.status.is_verifiable())
                    .map(to_meta)
                    .collect()
            })
            .unwrap_or_default();
        Ok(metas)
    }

    async fn find_active_sealed_key(
        &self,
        tenant_id: TenantId,
        key_purpose: &str,
    ) -> Result<Option<SealedSigningKeyRecord>, KernelError> {
        let guard = self.state.read().map_err(Self::read_err)?;
        Ok(guard.keys.get(&tenant_id).and_then(|list| {
            list.iter()
                .find(|k| k.key_purpose == key_purpose && k.status == SuiteStatus::Active)
                .cloned()
        }))
    }
}
