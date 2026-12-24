#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::memory_repo::InMemoryTenantRepository;
pub use adapters::pg_repo::PgTenantRepository;
pub use application::key_lifecycle::{
    build_pqc_jwks, build_standard_jwks, hash_client_secret_argon2id, seal_tenant_hybrid_signer,
    unseal_tenant_hybrid_signer, verify_client_secret_argon2id,
};
pub use application::service::{
    ClientAppProvisioned, KeyRotationOutcome, ProvisionTenantRequest, RegisterClientAppRequest,
    TenantLifecycleService,
};
pub use domain::models::{
    ALLOWED_OAUTH21_GRANTS, AppKind, ClientAppRecord, NewClientApp, NewTenantWithKeys,
    RotateTenantKeysInput, SealedSigningKeyRecord, SigningKeyMeta, TenantBotDefenseMode,
    TenantRecord, validate_new_client_app,
};
pub use domain::ports::TenantRepository;
