use async_trait::async_trait;
use kernel_types::{KernelError, PaginationQuery, TenantId};

use crate::domain::models::{
    ClientAppRecord, NewClientApp, NewTenantWithKeys, RotateTenantKeysInput,
    SealedSigningKeyRecord, SigningKeyMeta, TenantRecord, UpdateClientAppInput,
};

/// Hexagonal persistence port for `schema: tenants` (`sovereign-iam-api-contract.md` §4).
#[async_trait]
pub trait TenantRepository: Send + Sync {
    async fn create_tenant_with_keys(
        &self,
        input: NewTenantWithKeys,
    ) -> Result<TenantRecord, KernelError>;

    async fn find_tenant_by_slug(&self, slug: &str) -> Result<Option<TenantRecord>, KernelError>;

    async fn find_tenant_by_id(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<TenantRecord>, KernelError>;

    async fn list_tenants(
        &self,
        page: PaginationQuery,
    ) -> Result<(Vec<TenantRecord>, u64), KernelError>;

    async fn create_client_app(&self, input: NewClientApp) -> Result<ClientAppRecord, KernelError>;

    async fn find_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Option<ClientAppRecord>, KernelError>;

    async fn list_client_apps(
        &self,
        tenant_id: TenantId,
        page: PaginationQuery,
    ) -> Result<(Vec<ClientAppRecord>, u64), KernelError>;

    async fn update_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        input: UpdateClientAppInput,
    ) -> Result<ClientAppRecord, KernelError>;

    async fn delete_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<bool, KernelError>;

    async fn update_client_app_secret_hash(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        new_secret_hash: String,
    ) -> Result<ClientAppRecord, KernelError>;

    async fn rotate_signing_keys(
        &self,
        input: RotateTenantKeysInput,
    ) -> Result<Vec<SigningKeyMeta>, KernelError>;

    async fn list_verifying_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<SigningKeyMeta>, KernelError>;

    async fn find_active_sealed_key(
        &self,
        tenant_id: TenantId,
        key_purpose: &str,
    ) -> Result<Option<SealedSigningKeyRecord>, KernelError>;
}
