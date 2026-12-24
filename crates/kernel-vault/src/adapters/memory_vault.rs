use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use kernel_pqc::PqcSealedEnvelope;
use kernel_types::VaultRef;
use zeroize::Zeroizing;

use crate::application::envelope_vault::PqcEnvelopeVault;
use crate::domain::error::VaultError;
use crate::domain::port::SecretStorePort;

/// PQC-envelope-backed in-memory secret store exercising full `ML-KEM + AES-256-GCM` AAD checks in tests.
pub struct InMemorySecretStore {
    envelope_vault: Arc<PqcEnvelopeVault>,
    entries: RwLock<HashMap<String, PqcSealedEnvelope>>,
}

impl InMemorySecretStore {
    #[must_use]
    pub fn new(envelope_vault: Arc<PqcEnvelopeVault>) -> Self {
        Self {
            envelope_vault,
            entries: RwLock::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl SecretStorePort for InMemorySecretStore {
    async fn get_secret(
        &self,
        secret_ref: &VaultRef,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let env = {
            let guard = self
                .entries
                .read()
                .map_err(|_| VaultError::Backend("vault lock poisoned".to_owned()))?;
            guard
                .get(secret_ref.as_str())
                .cloned()
                .ok_or_else(|| VaultError::NotFound(secret_ref.to_string()))?
        };
        self.envelope_vault.unseal(&env, aad)
    }

    async fn put_secret(
        &self,
        secret_ref: &VaultRef,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(), VaultError> {
        let env = self.envelope_vault.seal(plaintext, aad)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| VaultError::Backend("vault lock poisoned".to_owned()))?;
        guard.insert(secret_ref.as_str().to_owned(), env);
        Ok(())
    }

    async fn health_check(&self) -> Result<(), VaultError> {
        Ok(())
    }
}
