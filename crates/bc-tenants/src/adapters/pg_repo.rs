use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PaginationQuery, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::adapters::pg_apps::{
    delete_client_app_pg, find_client_app_pg, insert_client_app_pg, list_client_apps_pg,
    update_client_app_pg, update_client_app_secret_hash_pg,
};
use crate::adapters::pg_keys::{
    PgSigningKeyRow, insert_sealed_key_in_tx, rotate_keys_tx, row_to_meta, row_to_sealed,
};
use crate::domain::models::{
    ClientAppRecord, NewClientApp, NewTenantWithKeys, RotateTenantKeysInput,
    SealedSigningKeyRecord, SigningKeyMeta, TenantBotDefenseMode, TenantRecord,
    UpdateClientAppInput,
};
use crate::domain::ports::TenantRepository;

#[derive(Clone)]
pub struct PgTenantRepository {
    pool: PgPool,
}

impl PgTenantRepository {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct PgTenantRow {
    id: Uuid,
    slug: String,
    org_name: String,
    display_name: String,
    status: String,
    is_root_tenant: bool,
    allow_self_registration: bool,
    session_ttl_seconds: i32,
    access_token_ttl_seconds: i32,
    refresh_token_ttl_seconds: i32,
    mfa_policy: String,
    bot_defense_mode: String,
    key_grace_window_seconds: i32,
    active_key_id: Option<String>,
    created_at: DateTime<Utc>,
}

impl PgTenantRow {
    fn into_domain(self) -> Result<TenantRecord, KernelError> {
        Ok(TenantRecord {
            id: TenantId::from_uuid(self.id),
            slug: self.slug,
            org_name: self.org_name,
            display_name: self.display_name,
            status: self.status,
            is_root_tenant: self.is_root_tenant,
            allow_self_registration: self.allow_self_registration,
            session_ttl_seconds: self.session_ttl_seconds,
            access_token_ttl_seconds: self.access_token_ttl_seconds,
            refresh_token_ttl_seconds: self.refresh_token_ttl_seconds,
            mfa_policy: self.mfa_policy,
            bot_defense_mode: TenantBotDefenseMode::parse(&self.bot_defense_mode)?,
            key_grace_window_seconds: self.key_grace_window_seconds,
            active_key_id: self.active_key_id.unwrap_or_default(),
            created_at: self.created_at,
        })
    }
}

#[async_trait]
impl TenantRepository for PgTenantRepository {
    async fn create_tenant_with_keys(
        &self,
        input: NewTenantWithKeys,
    ) -> Result<TenantRecord, KernelError> {
        input.validate()?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| KernelError::Internal(format!("tx begin: {e}")))?;

        sqlx::query(
            r#"
            INSERT INTO tenants.tenants (
                id, slug, org_name, display_name, is_root_tenant,
                allow_self_registration, session_ttl_seconds, bot_defense_mode,
                key_grace_window_seconds
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(input.id.into_uuid())
        .bind(&input.slug)
        .bind(&input.org_name)
        .bind(&input.display_name)
        .bind(input.is_root_tenant)
        .bind(input.allow_self_registration)
        .bind(input.session_ttl_seconds)
        .bind(input.bot_defense_mode.as_str())
        .bind(input.key_grace_window_seconds)
        .execute(&mut *tx)
        .await
        .map_err(|e| KernelError::Conflict(format!("tenant insert failed: {e}")))?;

        for key in &input.initial_keys {
            insert_sealed_key_in_tx(&mut tx, key).await?;
        }

        tx.commit()
            .await
            .map_err(|e| KernelError::Internal(format!("tx commit: {e}")))?;

        self.find_tenant_by_id(input.id)
            .await?
            .ok_or_else(|| KernelError::Internal("created tenant missing after commit".to_owned()))
    }

    async fn find_tenant_by_slug(&self, slug: &str) -> Result<Option<TenantRecord>, KernelError> {
        let row = sqlx::query_as::<_, PgTenantRow>(
            r#"
            SELECT t.id, t.slug, t.org_name, t.display_name, t.status, t.is_root_tenant,
                   t.allow_self_registration, t.session_ttl_seconds, t.access_token_ttl_seconds,
                   t.refresh_token_ttl_seconds, t.mfa_policy, t.bot_defense_mode,
                   t.key_grace_window_seconds,
                   (SELECT kid FROM tenants.signing_keys sk
                    WHERE sk.tenant_id = t.id AND sk.key_purpose = 'token_signing' AND sk.status = 'active'
                    LIMIT 1) AS active_key_id,
                   t.created_at
            FROM tenants.tenants t
            WHERE t.slug = $1
            "#,
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("find_tenant_by_slug: {e}")))?;

        row.map(PgTenantRow::into_domain).transpose()
    }

    async fn find_tenant_by_id(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<TenantRecord>, KernelError> {
        let row = sqlx::query_as::<_, PgTenantRow>(
            r#"
            SELECT t.id, t.slug, t.org_name, t.display_name, t.status, t.is_root_tenant,
                   t.allow_self_registration, t.session_ttl_seconds, t.access_token_ttl_seconds,
                   t.refresh_token_ttl_seconds, t.mfa_policy, t.bot_defense_mode,
                   t.key_grace_window_seconds,
                   (SELECT kid FROM tenants.signing_keys sk
                    WHERE sk.tenant_id = t.id AND sk.key_purpose = 'token_signing' AND sk.status = 'active'
                    LIMIT 1) AS active_key_id,
                   t.created_at
            FROM tenants.tenants t
            WHERE t.id = $1
            "#,
        )
        .bind(tenant_id.into_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("find_tenant_by_id: {e}")))?;

        row.map(PgTenantRow::into_domain).transpose()
    }

    async fn list_tenants(
        &self,
        page: PaginationQuery,
    ) -> Result<(Vec<TenantRecord>, u64), KernelError> {
        let page = page.validate()?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tenants.tenants")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| KernelError::Internal(format!("count tenants: {e}")))?;

        let rows = sqlx::query_as::<_, PgTenantRow>(
            r#"
            SELECT t.id, t.slug, t.org_name, t.display_name, t.status, t.is_root_tenant,
                   t.allow_self_registration, t.session_ttl_seconds, t.access_token_ttl_seconds,
                   t.refresh_token_ttl_seconds, t.mfa_policy, t.bot_defense_mode,
                   t.key_grace_window_seconds,
                   (SELECT kid FROM tenants.signing_keys sk
                    WHERE sk.tenant_id = t.id AND sk.key_purpose = 'token_signing' AND sk.status = 'active'
                    LIMIT 1) AS active_key_id,
                   t.created_at
            FROM tenants.tenants t
            ORDER BY t.created_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(page.limit_i64())
        .bind(page.offset())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("list_tenants: {e}")))?;

        let list = rows
            .into_iter()
            .map(PgTenantRow::into_domain)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((list, u64::try_from(total.max(0)).unwrap_or(0)))
    }

    async fn create_client_app(&self, input: NewClientApp) -> Result<ClientAppRecord, KernelError> {
        insert_client_app_pg(&self.pool, input).await
    }

    async fn find_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Option<ClientAppRecord>, KernelError> {
        find_client_app_pg(&self.pool, tenant_id, client_id).await
    }

    async fn list_client_apps(
        &self,
        tenant_id: TenantId,
        page: PaginationQuery,
    ) -> Result<(Vec<ClientAppRecord>, u64), KernelError> {
        list_client_apps_pg(&self.pool, tenant_id, page).await
    }

    async fn update_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        input: UpdateClientAppInput,
    ) -> Result<ClientAppRecord, KernelError> {
        update_client_app_pg(&self.pool, tenant_id, client_id, input).await
    }

    async fn delete_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<bool, KernelError> {
        delete_client_app_pg(&self.pool, tenant_id, client_id).await
    }

    async fn update_client_app_secret_hash(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        new_secret_hash: String,
    ) -> Result<ClientAppRecord, KernelError> {
        update_client_app_secret_hash_pg(&self.pool, tenant_id, client_id, new_secret_hash).await
    }

    async fn rotate_signing_keys(
        &self,
        input: RotateTenantKeysInput,
    ) -> Result<Vec<SigningKeyMeta>, KernelError> {
        rotate_keys_tx(&self.pool, input).await
    }

    async fn list_verifying_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<SigningKeyMeta>, KernelError> {
        let rows = sqlx::query_as::<_, PgSigningKeyRow>(
            r#"
            SELECT id, tenant_id, kid, key_purpose, suite_id, kem_envelope_suite,
                   status, ed25519_pub_b64u, mldsa65_pub_b64u, slh_dsa_pub_b64u,
                   public_jwk_classical, public_jwk_pqc, vault_kek_ref,
                   kem_encapsulated_key, aes_gcm_nonce, encrypted_private_material,
                   aad_fingerprint_sha256, not_before, expires_at
            FROM tenants.signing_keys
            WHERE tenant_id = $1 AND status IN ('active', 'retiring') AND expires_at > NOW()
            ORDER BY expires_at DESC
            "#,
        )
        .bind(tenant_id.into_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("list_verifying_keys: {e}")))?;

        rows.into_iter().map(row_to_meta).collect()
    }

    async fn find_active_sealed_key(
        &self,
        tenant_id: TenantId,
        key_purpose: &str,
    ) -> Result<Option<SealedSigningKeyRecord>, KernelError> {
        let row = sqlx::query_as::<_, PgSigningKeyRow>(
            r#"
            SELECT id, tenant_id, kid, key_purpose, suite_id, kem_envelope_suite,
                   status, ed25519_pub_b64u, mldsa65_pub_b64u, slh_dsa_pub_b64u,
                   public_jwk_classical, public_jwk_pqc, vault_kek_ref,
                   kem_encapsulated_key, aes_gcm_nonce, encrypted_private_material,
                   aad_fingerprint_sha256, not_before, expires_at
            FROM tenants.signing_keys
            WHERE tenant_id = $1 AND key_purpose = $2 AND status = 'active'
            LIMIT 1
            "#,
        )
        .bind(tenant_id.into_uuid())
        .bind(key_purpose)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("find_active_sealed_key: {e}")))?;

        row.map(row_to_sealed).transpose()
    }
}
