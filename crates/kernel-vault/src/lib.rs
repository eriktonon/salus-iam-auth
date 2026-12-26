#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::http_kv_vault::{
    HttpKvVaultAdapter, HttpKvVaultConfig, X_VAULT_TOKEN_HEADER, extract_sealed_envelope,
};
pub use adapters::local_sealed_vault::LocalSealedVaultAdapter;
pub use adapters::memory_vault::InMemorySecretStore;
pub use application::envelope_vault::PqcEnvelopeVault;
pub use domain::error::VaultError;
pub use domain::port::SecretStorePort;
