use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::adapters::pg_links::{
    pg_deactivate_links, pg_find_link_by_principal, pg_find_link_by_subject, pg_list_links,
    pg_save_link, pg_touch_link_auth,
};
use crate::adapters::pg_scim::{
    map_fed_sqlx_err, pg_delete_scim_group, pg_find_scim_token, pg_get_scim_group,
    pg_list_scim_groups, pg_save_scim_group, pg_store_scim_token,
};
use crate::domain::models::{IdentityProviderRecord, LinkedIdentityRecord, ProviderKind};
use crate::domain::ports::FederationRepository;
use crate::domain::scim_models::{ScimGroupResource, ScimTokenRecord};

/// PostgreSQL 16 `FederationRepository` adapter aligned to `V5__federation_idps_and_scim.sql`.
#[derive(Clone)]
pub struct PostgresFederationRepository {
    pool: PgPool,
}

impl PostgresFederationRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn decode_idp_row(r: &sqlx::postgres::PgRow) -> Result<IdentityProviderRecord, KernelError> {
    let kind_raw: String = r.try_get("provider_kind").map_err(map_fed_sqlx_err)?;
    Ok(IdentityProviderRecord {
        id: r.try_get("id").map_err(map_fed_sqlx_err)?,
        tenant_id: TenantId::from_uuid(r.try_get("tenant_id").map_err(map_fed_sqlx_err)?),
        provider_kind: ProviderKind::parse(&kind_raw)?,
        name: r.try_get("name").map_err(map_fed_sqlx_err)?,
        enabled: r.try_get("enabled").map_err(map_fed_sqlx_err)?,
        issuer_or_ldaps_url: r.try_get("issuer_or_ldaps_url").map_err(map_fed_sqlx_err)?,
        client_id_or_bind_dn: r
            .try_get("client_id_or_bind_dn")
            .map_err(map_fed_sqlx_err)?,
        base_dn: r.try_get("base_dn").map_err(map_fed_sqlx_err)?,
        ldap_user_filter_template: r
            .try_get("ldap_user_filter_template")
            .map_err(map_fed_sqlx_err)?,
        hosted_domain: r.try_get("hosted_domain").map_err(map_fed_sqlx_err)?,
        require_email_verified: r
            .try_get("require_email_verified")
            .map_err(map_fed_sqlx_err)?,
        allowed_github_orgs: r.try_get("allowed_github_orgs").map_err(map_fed_sqlx_err)?,
        scopes: r.try_get("scopes").map_err(map_fed_sqlx_err)?,
        pkce_s256_required: r.try_get("pkce_s256_required").map_err(map_fed_sqlx_err)?,
        immutable_subject_claim: r
            .try_get("immutable_subject_claim")
            .map_err(map_fed_sqlx_err)?,
        auto_merge_by_email: r.try_get("auto_merge_by_email").map_err(map_fed_sqlx_err)?,
        secret_vault_ref: r.try_get("secret_vault_ref").map_err(map_fed_sqlx_err)?,
        scim_bearer_vault_ref: r
            .try_get("scim_bearer_vault_ref")
            .map_err(map_fed_sqlx_err)?,
        created_at: r.try_get("created_at").map_err(map_fed_sqlx_err)?,
    })
}

#[async_trait]
impl FederationRepository for PostgresFederationRepository {
    async fn create_idp(
        &self,
        idp: IdentityProviderRecord,
    ) -> Result<IdentityProviderRecord, KernelError> {
        sqlx::query(
            "INSERT INTO federation.identity_providers
             (id, tenant_id, provider_kind, name, enabled, issuer_or_ldaps_url, client_id_or_bind_dn,
              base_dn, ldap_user_filter_template, hosted_domain, require_email_verified,
              allowed_github_orgs, scopes, pkce_s256_required, immutable_subject_claim,
              auto_merge_by_email, secret_vault_ref, scim_bearer_vault_ref, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)",
        )
        .bind(idp.id)
        .bind(idp.tenant_id.as_uuid())
        .bind(idp.provider_kind.as_str())
        .bind(&idp.name)
        .bind(idp.enabled)
        .bind(&idp.issuer_or_ldaps_url)
        .bind(&idp.client_id_or_bind_dn)
        .bind(&idp.base_dn)
        .bind(&idp.ldap_user_filter_template)
        .bind(&idp.hosted_domain)
        .bind(idp.require_email_verified)
        .bind(&idp.allowed_github_orgs)
        .bind(&idp.scopes)
        .bind(idp.pkce_s256_required)
        .bind(&idp.immutable_subject_claim)
        .bind(false)
        .bind(&idp.secret_vault_ref)
        .bind(&idp.scim_bearer_vault_ref)
        .bind(idp.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_fed_sqlx_err)?;
        Ok(idp)
    }

    async fn get_idp(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
    ) -> Result<Option<IdentityProviderRecord>, KernelError> {
        let row = sqlx::query(
            "SELECT * FROM federation.identity_providers WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(idp_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_fed_sqlx_err)?;
        row.as_ref().map(decode_idp_row).transpose()
    }

    async fn list_idps(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<IdentityProviderRecord>, u64), KernelError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM federation.identity_providers WHERE tenant_id = $1",
        )
        .bind(tenant_id.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(map_fed_sqlx_err)?;
        let offset = i64::from((page.saturating_sub(1)).saturating_mul(limit));
        let rows = sqlx::query(
            "SELECT * FROM federation.identity_providers WHERE tenant_id = $1
             ORDER BY created_at DESC LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(i64::from(limit))
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(map_fed_sqlx_err)?;
        let items = rows
            .iter()
            .map(decode_idp_row)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, u64::try_from(total.max(0)).unwrap_or(0)))
    }

    async fn find_linked_identity_by_subject(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
        issuer: &str,
        immutable_sub: &str,
    ) -> Result<Option<LinkedIdentityRecord>, KernelError> {
        pg_find_link_by_subject(&self.pool, tenant_id, idp_id, issuer, immutable_sub).await
    }

    async fn find_linked_identity_by_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<LinkedIdentityRecord>, KernelError> {
        pg_find_link_by_principal(&self.pool, tenant_id, principal_id).await
    }

    async fn list_linked_identities(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<LinkedIdentityRecord>, u64), KernelError> {
        pg_list_links(&self.pool, tenant_id, page, limit).await
    }

    async fn save_linked_identity(
        &self,
        record: LinkedIdentityRecord,
        raw_claims: serde_json::Value,
    ) -> Result<LinkedIdentityRecord, KernelError> {
        pg_save_link(&self.pool, record, raw_claims).await
    }

    async fn touch_linked_identity_auth(
        &self,
        tenant_id: TenantId,
        link_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        pg_touch_link_auth(&self.pool, tenant_id, link_id, now).await
    }

    async fn deactivate_linked_identities_for_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<u64, KernelError> {
        pg_deactivate_links(&self.pool, tenant_id, principal_id, now).await
    }

    async fn store_scim_token(&self, token: ScimTokenRecord) -> Result<(), KernelError> {
        pg_store_scim_token(&self.pool, token).await
    }

    async fn find_active_scim_token(
        &self,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ScimTokenRecord>, KernelError> {
        pg_find_scim_token(&self.pool, token_sha256, now).await
    }

    async fn save_scim_group(
        &self,
        tenant_id: TenantId,
        idp_id: Option<Uuid>,
        group: ScimGroupResource,
    ) -> Result<ScimGroupResource, KernelError> {
        pg_save_scim_group(&self.pool, tenant_id, idp_id, group).await
    }

    async fn get_scim_group(
        &self,
        tenant_id: TenantId,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupResource>, KernelError> {
        pg_get_scim_group(&self.pool, tenant_id, group_id).await
    }

    async fn list_scim_groups(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<ScimGroupResource>, u64), KernelError> {
        pg_list_scim_groups(&self.pool, tenant_id, page, limit).await
    }

    async fn delete_scim_group(
        &self,
        tenant_id: TenantId,
        group_id: Uuid,
    ) -> Result<bool, KernelError> {
        pg_delete_scim_group(&self.pool, tenant_id, group_id).await
    }
}
