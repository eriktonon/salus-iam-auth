use async_trait::async_trait;
use kernel_types::VaultRef;
use zeroize::Zeroizing;

use crate::domain::error::VaultError;

/// Hexagonal port abstracting HTTP KV v2 (HashiCorp Vault / OpenBao) & HSM-ready secret stores.
#[async_trait]
pub trait SecretStorePort: Send + Sync {
    async fn get_secret(
        &self,
        secret_ref: &VaultRef,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError>;

    async fn put_secret(
        &self,
        secret_ref: &VaultRef,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(), VaultError>;

    async fn health_check(&self) -> Result<(), VaultError>;
}
