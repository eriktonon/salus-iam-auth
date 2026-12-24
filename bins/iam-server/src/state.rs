use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bc_audit_worm::{
    AuditLedgerRepository, InMemoryAuditLedgerRepository, PgAuditLedgerRepository,
};
use bc_authn_oidc::{
    Argon2Bulkhead, AuthnRepository, AuthnService, InMemoryAuthnRepository, OAuth21Service,
    PasskeyService, PgAuthnRepository,
};
use bc_authz_zanzibar::{
    AuthzEngine, AuthzRepository, InMemoryAuthzRepository, PostgresAuthzRepository,
    ZookieDecisionCache,
};
use bc_bot_defense::{
    BotDefensePort, BotDefenseService, DeviceKeyRegistryPort, HmacChallengeAuthority,
    InMemoryDeviceKeyRegistry, InMemoryNonceReplayStore, InMemoryRiskPolicyStore,
    PgDefenseRepository, RiskPolicyRepositoryPort, SlidingWindowRateLimiter, Tier2CircuitBreaker,
};
use bc_federation_scim::{
    DeterministicUpstreamVerifier, FederationRepository, FederationService,
    InMemoryFederationRepository, PostgresFederationRepository, ScimProvisioningService,
};
use bc_tenants::{
    InMemoryTenantRepository, PgTenantRepository, TenantLifecycleService, TenantRepository,
};
use kernel_http_guard::SovereignLanClient;
use kernel_observability::PrometheusMetricsRegistry;
use kernel_outbox::{InMemoryOutboxRepository, OutboxPort, PostgresOutboxRepository};
use kernel_pqc::{CryptoSuiteRegistry, KatReport, MlKemVariant, verify_nist_kats};
use kernel_types::KernelError;
use kernel_vault::{
    HttpKvVaultAdapter, HttpKvVaultConfig, InMemorySecretStore, PqcEnvelopeVault, SecretStorePort,
};
use sqlx::PgPool;

use crate::bridges::{ServerDirectoryOffboardingBridge, ServerTenantOAuthBridge};
pub use crate::config::IamServerConfig;

/// Shared application state injected into Axum (`:8460`, `:8462`) and gRPC (`:8461`).
/// Zero `SLH-DSA` WORM anchoring state lives here (`AD-10`, `[F-04]`).
pub struct IamAppState {
    pub config: IamServerConfig,
    pub kat_report: KatReport,
    pub suite_registry: CryptoSuiteRegistry,
    pub metrics: Arc<PrometheusMetricsRegistry>,
    pub pg_pool: Option<PgPool>,
    pub secret_store: Arc<dyn SecretStorePort>,
    pub envelope_vault: Arc<PqcEnvelopeVault>,
    pub outbox: Arc<dyn OutboxPort>,
    pub tenant_repo: Arc<dyn TenantRepository>,
    pub tenant_service: Arc<TenantLifecycleService>,
    pub authn_repo: Arc<dyn AuthnRepository>,
    pub authn_service: Arc<AuthnService>,
    pub passkey_service: Arc<PasskeyService>,
    pub oauth_service: Arc<OAuth21Service>,
    pub bot_defense: Arc<dyn BotDefensePort>,
    pub device_registry: Arc<dyn DeviceKeyRegistryPort>,
    pub risk_policy_repo: Arc<dyn RiskPolicyRepositoryPort>,
    pub upstream_verifier: Arc<DeterministicUpstreamVerifier>,
    pub federation_service: Arc<FederationService>,
    pub scim_service: Arc<ScimProvisioningService>,
    pub authz_engine: Arc<AuthzEngine>,
    pub audit_repo: Arc<dyn AuditLedgerRepository>,
}

impl IamAppState {
    /// Builds a fail-closed NIST KAT-verified in-memory `IamAppState` for deterministic E2E tests.
    pub fn new_in_memory(
        issuer_base_url: &str,
        rp_id: &str,
        rp_origin: &str,
    ) -> Result<Arc<Self>, KernelError> {
        let cfg = IamServerConfig::for_test(issuer_base_url, rp_id, rp_origin);
        Self::new_in_memory_with_config(cfg)
    }

    /// Builds an in-memory `IamAppState` with custom `IamServerConfig` (e.g. deterministic KEK, proxy policies, or prod checks).
    pub fn new_in_memory_with_config(cfg: IamServerConfig) -> Result<Arc<Self>, KernelError> {
        let argon2 = Arc::new(Argon2Bulkhead::fast_test_default(8, 250)?);
        Self::assemble(
            cfg,
            None,
            argon2,
            Arc::new(InMemoryOutboxRepository::new()),
            Arc::new(InMemoryTenantRepository::new()),
            Arc::new(InMemoryAuthnRepository::new()),
            Arc::new(InMemoryNonceReplayStore::new()),
            Arc::new(InMemoryDeviceKeyRegistry::new()),
            Arc::new(InMemoryRiskPolicyStore::new()),
            Arc::new(InMemoryFederationRepository::new()),
            Arc::new(InMemoryAuthzRepository::new()),
            Arc::new(InMemoryAuditLedgerRepository::new()),
        )
    }

    /// Builds a fail-closed NIST KAT-verified PostgreSQL 16 `IamAppState`.
    pub fn from_postgres(cfg: IamServerConfig, pool: PgPool) -> Result<Arc<Self>, KernelError> {
        let pg_def = Arc::new(PgDefenseRepository::new(pool.clone()));
        let argon2 = Arc::new(Argon2Bulkhead::production_default()?);
        Self::assemble(
            cfg,
            Some(pool.clone()),
            argon2,
            Arc::new(PostgresOutboxRepository::new(pool.clone())),
            Arc::new(PgTenantRepository::new(pool.clone())),
            Arc::new(PgAuthnRepository::new(pool.clone())),
            pg_def.clone(),
            pg_def.clone(),
            pg_def,
            Arc::new(PostgresFederationRepository::new(pool.clone())),
            Arc::new(PostgresAuthzRepository::new(pool.clone())),
            Arc::new(PgAuditLedgerRepository::new(pool)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        config: IamServerConfig,
        pg_pool: Option<PgPool>,
        argon2: Arc<Argon2Bulkhead>,
        outbox: Arc<dyn OutboxPort>,
        tenant_repo: Arc<dyn TenantRepository>,
        authn_repo: Arc<dyn AuthnRepository>,
        replay_store: Arc<dyn bc_bot_defense::NonceReplayStorePort>,
        device_registry: Arc<dyn DeviceKeyRegistryPort>,
        risk_policy_repo: Arc<dyn RiskPolicyRepositoryPort>,
        fed_repo: Arc<dyn FederationRepository>,
        authz_repo: Arc<dyn AuthzRepository>,
        audit_repo: Arc<dyn AuditLedgerRepository>,
    ) -> Result<Arc<Self>, KernelError> {
        if config.is_production() && config.bootstrap_setup_token.is_none() {
            return Err(KernelError::ServiceUnavailable(
                "IAM_BOOTSTRAP_SETUP_TOKEN must be configured in production".to_owned(),
            ));
        }
        let kat_report =
            verify_nist_kats().map_err(|e| KernelError::ServiceUnavailable(e.to_string()))?;
        let metrics = Arc::new(PrometheusMetricsRegistry::new());
        metrics
            .pqc_kat_verified
            .store(kat_report.verified, Ordering::Relaxed);

        let vault_ref_uri = format!(
            "vault://{}/kek-01",
            config.vault_kek_mount.trim_matches('/')
        );
        let envelope_vault = match config.resolve_pqc_master_seed()? {
            Some(seed) => Arc::new(
                PqcEnvelopeVault::from_master_seed(
                    "kek-root-01",
                    vault_ref_uri,
                    MlKemVariant::MlKem768,
                    &seed,
                )
                .map_err(|e| KernelError::Internal(e.to_string()))?,
            ),
            None if config.is_test() => Arc::new(
                PqcEnvelopeVault::generate("kek-root-01", vault_ref_uri, MlKemVariant::MlKem768)
                    .map_err(|e| KernelError::Internal(e.to_string()))?,
            ),
            None => {
                return Err(KernelError::ServiceUnavailable(
                    "deterministic IAM_PQC_MASTER_SEED_HEX (or Vault KEK) required outside IAM_ENV=test"
                        .to_owned(),
                ));
            }
        };

        let secret_store: Arc<dyn SecretStorePort> = if let (Some(v_url), Some(v_tok)) =
            (&config.vault_url, &config.vault_token)
        {
            let timeout = Duration::from_millis(config.vault_timeout_ms.clamp(200, 5_000));
            let lan_client = SovereignLanClient::new(Vec::new(), Vec::new(), None, false, timeout)
                .map_err(|e| KernelError::ServiceUnavailable(e.to_string()))?;
            let adapter = HttpKvVaultAdapter::new(
                HttpKvVaultConfig {
                    base_url: v_url.clone(),
                    bearer_token: v_tok.clone(),
                    request_timeout: timeout,
                },
                lan_client,
                envelope_vault.clone(),
            )
            .map_err(|e| KernelError::ServiceUnavailable(e.to_string()))?;
            Arc::new(adapter)
        } else {
            Arc::new(InMemorySecretStore::new(envelope_vault.clone()))
        };

        let hmac_authority = match config.resolve_hmac_secret()? {
            Some(secret) => Arc::new(HmacChallengeAuthority::from_secret(&secret)?),
            None if config.is_test() => Arc::new(HmacChallengeAuthority::generate()),
            None => {
                return Err(KernelError::ServiceUnavailable(
                    "IAM_BOT_DEFENSE_HMAC_SECRET must be configured outside IAM_ENV=test"
                        .to_owned(),
                ));
            }
        };

        let tenant_service = Arc::new(TenantLifecycleService::new(
            tenant_repo.clone(),
            envelope_vault.clone(),
        ));
        let authn_service = Arc::new(AuthnService::new(authn_repo.clone(), argon2));
        let passkey_service = Arc::new(PasskeyService::new(authn_repo.clone()));
        let oauth_bridge = Arc::new(ServerTenantOAuthBridge {
            tenant_repo: tenant_repo.clone(),
            envelope_vault: envelope_vault.clone(),
            issuer_base_url: config.issuer_base_url.clone(),
        });
        let oauth_service = Arc::new(OAuth21Service::new(authn_repo.clone(), oauth_bridge));

        let bot_defense: Arc<dyn BotDefensePort> = Arc::new(BotDefenseService::new(
            hmac_authority,
            Arc::new(SlidingWindowRateLimiter::new(16_384)),
            replay_store,
            device_registry.clone(),
            risk_policy_repo.clone(),
            None,
            Arc::new(Tier2CircuitBreaker::new(3, 30)),
        ));

        let authz_engine = Arc::new(AuthzEngine::new(
            authz_repo,
            Arc::new(ZookieDecisionCache::new(8_192)),
            outbox.clone(),
        ));
        let dir_bridge = Arc::new(ServerDirectoryOffboardingBridge {
            authn_repo: authn_repo.clone(),
            authz_engine: authz_engine.clone(),
            audit_repo: audit_repo.clone(),
        });
        let upstream_verifier = Arc::new(DeterministicUpstreamVerifier::new());
        let federation_service = Arc::new(FederationService::new(
            fed_repo.clone(),
            upstream_verifier.clone(),
            dir_bridge.clone(),
        ));
        let scim_service = Arc::new(ScimProvisioningService::new(
            fed_repo,
            dir_bridge,
            outbox.clone(),
        ));

        Ok(Arc::new(Self {
            config,
            kat_report,
            suite_registry: CryptoSuiteRegistry::sovereign_default(false),
            metrics,
            pg_pool,
            secret_store,
            envelope_vault,
            outbox,
            tenant_repo,
            tenant_service,
            authn_repo,
            authn_service,
            passkey_service,
            oauth_service,
            bot_defense,
            device_registry,
            risk_policy_repo,
            upstream_verifier,
            federation_service,
            scim_service,
            authz_engine,
            audit_repo,
        }))
    }
}
