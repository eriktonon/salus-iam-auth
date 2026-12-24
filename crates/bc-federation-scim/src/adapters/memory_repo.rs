use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::domain::models::{IdentityProviderRecord, LinkedIdentityRecord};
use crate::domain::ports::FederationRepository;
use crate::domain::scim_models::{ScimGroupResource, ScimTokenRecord};

#[derive(Default)]
struct FederationMemState {
    idps: HashMap<(TenantId, Uuid), IdentityProviderRecord>,
    links: Vec<LinkedIdentityRecord>,
    scim_tokens: HashMap<String, ScimTokenRecord>,
    groups: HashMap<(TenantId, Uuid), ScimGroupResource>,
}

/// Deterministic in-memory `FederationRepository` for unit and E2E testing.
#[derive(Default)]
pub struct InMemoryFederationRepository {
    state: RwLock<FederationMemState>,
}

impl InMemoryFederationRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with_read<T>(&self, f: impl FnOnce(&FederationMemState) -> T) -> Result<T, KernelError> {
        let g = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("federation lock poisoned".to_owned()))?;
        Ok(f(&g))
    }

    fn with_write<T>(
        &self,
        f: impl FnOnce(&mut FederationMemState) -> T,
    ) -> Result<T, KernelError> {
        let mut g = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("federation lock poisoned".to_owned()))?;
        Ok(f(&mut g))
    }
}

#[async_trait]
impl FederationRepository for InMemoryFederationRepository {
    async fn create_idp(
        &self,
        idp: IdentityProviderRecord,
    ) -> Result<IdentityProviderRecord, KernelError> {
        self.with_write(|s| {
            if s.idps
                .values()
                .any(|x| x.tenant_id == idp.tenant_id && x.name == idp.name)
            {
                return Err(KernelError::Conflict(
                    "IdP name already exists in tenant".to_owned(),
                ));
            }
            s.idps.insert((idp.tenant_id, idp.id), idp.clone());
            Ok(idp)
        })?
    }

    async fn get_idp(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
    ) -> Result<Option<IdentityProviderRecord>, KernelError> {
        self.with_read(|s| s.idps.get(&(tenant_id, idp_id)).cloned())
    }

    async fn list_idps(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<IdentityProviderRecord>, u64), KernelError> {
        self.with_read(|s| {
            let mut list: Vec<_> = s
                .idps
                .values()
                .filter(|x| x.tenant_id == tenant_id)
                .cloned()
                .collect();
            list.sort_by_key(|x| std::cmp::Reverse(x.created_at));
            let total = u64::try_from(list.len()).unwrap_or(0);
            let skip = usize::try_from((page.saturating_sub(1)).saturating_mul(limit)).unwrap_or(0);
            let take = usize::try_from(limit).unwrap_or(20);
            (list.into_iter().skip(skip).take(take).collect(), total)
        })
    }

    async fn find_linked_identity_by_subject(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
        issuer: &str,
        immutable_sub: &str,
    ) -> Result<Option<LinkedIdentityRecord>, KernelError> {
        self.with_read(|s| {
            s.links
                .iter()
                .find(|l| {
                    l.tenant_id == tenant_id
                        && l.idp_id == idp_id
                        && l.issuer == issuer
                        && l.immutable_sub == immutable_sub
                })
                .cloned()
        })
    }

    async fn find_linked_identity_by_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<LinkedIdentityRecord>, KernelError> {
        self.with_read(|s| {
            s.links
                .iter()
                .find(|l| l.tenant_id == tenant_id && l.principal_id == principal_id)
                .cloned()
        })
    }

    async fn list_linked_identities(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<LinkedIdentityRecord>, u64), KernelError> {
        self.with_read(|s| {
            let list: Vec<_> = s
                .links
                .iter()
                .filter(|l| l.tenant_id == tenant_id)
                .cloned()
                .collect();
            let total = u64::try_from(list.len()).unwrap_or(0);
            let skip = usize::try_from((page.saturating_sub(1)).saturating_mul(limit)).unwrap_or(0);
            let take = usize::try_from(limit).unwrap_or(20);
            (list.into_iter().skip(skip).take(take).collect(), total)
        })
    }

    async fn save_linked_identity(
        &self,
        record: LinkedIdentityRecord,
        _raw_claims: serde_json::Value,
    ) -> Result<LinkedIdentityRecord, KernelError> {
        self.with_write(|s| {
            if s.links.iter().any(|l| {
                l.tenant_id == record.tenant_id
                    && l.idp_id == record.idp_id
                    && l.issuer == record.issuer
                    && l.immutable_sub == record.immutable_sub
            }) {
                return Err(KernelError::Conflict(
                    "federated immutable subject already linked".to_owned(),
                ));
            }
            s.links.push(record.clone());
            Ok(record)
        })?
    }

    async fn touch_linked_identity_auth(
        &self,
        tenant_id: TenantId,
        link_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.with_write(|s| {
            if let Some(l) = s
                .links
                .iter_mut()
                .find(|l| l.tenant_id == tenant_id && l.id == link_id)
            {
                l.last_authenticated_at = Some(now);
            }
        })
    }

    async fn deactivate_linked_identities_for_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<u64, KernelError> {
        self.with_write(|s| {
            let mut count = 0u64;
            for l in &mut s.links {
                if l.tenant_id == tenant_id && l.principal_id == principal_id && l.active {
                    l.active = false;
                    l.deprovisioned_at = Some(now);
                    count = count.saturating_add(1);
                }
            }
            count
        })
    }

    async fn store_scim_token(&self, token: ScimTokenRecord) -> Result<(), KernelError> {
        self.with_write(|s| {
            s.scim_tokens.insert(token.token_sha256.clone(), token);
        })
    }

    async fn find_active_scim_token(
        &self,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ScimTokenRecord>, KernelError> {
        self.with_read(|s| {
            s.scim_tokens
                .get(token_sha256)
                .filter(|t| t.status == "active" && t.revoked_at.is_none() && t.expires_at > now)
                .cloned()
        })
    }

    async fn save_scim_group(
        &self,
        tenant_id: TenantId,
        _idp_id: Option<Uuid>,
        mut group: ScimGroupResource,
    ) -> Result<ScimGroupResource, KernelError> {
        self.with_write(|s| {
            let id = group.id.unwrap_or_else(Uuid::now_v7);
            group.id = Some(id);
            s.groups.insert((tenant_id, id), group.clone());
            group
        })
    }

    async fn get_scim_group(
        &self,
        tenant_id: TenantId,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupResource>, KernelError> {
        self.with_read(|s| s.groups.get(&(tenant_id, group_id)).cloned())
    }

    async fn list_scim_groups(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<ScimGroupResource>, u64), KernelError> {
        self.with_read(|s| {
            let list: Vec<_> = s
                .groups
                .iter()
                .filter(|((tid, _), _)| *tid == tenant_id)
                .map(|(_, g)| g.clone())
                .collect();
            let total = u64::try_from(list.len()).unwrap_or(0);
            let skip = usize::try_from((page.saturating_sub(1)).saturating_mul(limit)).unwrap_or(0);
            let take = usize::try_from(limit).unwrap_or(20);
            (list.into_iter().skip(skip).take(take).collect(), total)
        })
    }

    async fn delete_scim_group(
        &self,
        tenant_id: TenantId,
        group_id: Uuid,
    ) -> Result<bool, KernelError> {
        self.with_write(|s| s.groups.remove(&(tenant_id, group_id)).is_some())
    }
}
