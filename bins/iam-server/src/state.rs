use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use bc_audit_worm::{
    AuditLedgerRepository, InMemoryAuditLedgerRepository, PgAuditLedgerRepository,
};
use bc_authn_oidc::{
    Argon2Bulkhead, AuthenticatedPrincipalView, AuthnRepository, AuthnService,
    AuthorizationCodeRecord, InMemoryAuthnRepository, NewPasskeyCredential, NewPhantomSession,
    NewPrincipalInput, OAuth21Service, OidcConsentRecord, ParRequestRecord,
    PasskeyCredentialRecord, PasskeyService, PgAuthnRepository, PhantomSessionRecord,
    PrincipalRecord, PrincipalStatus, RefreshRotationOutcome, RefreshTokenRecord,
    RotateRefreshInput, TokenFormat,
};
use bc_authz_zanzibar::{
    AuthzEngine, AuthzRepository, CompiledSchemaIr, InMemoryAuthzRepository, ObjectRef,
    PostgresAuthzRepository, PublishedSchemaRecord, RelationTuple, WriteTuplesInput,
    WriteTuplesOutcome, ZookieDecisionCache,
};
use bc_bot_defense::{
    BotDefensePort, BotDefenseService, DeviceKeyRegistryPort, HmacChallengeAuthority,
    InMemoryDeviceKeyRegistry, InMemoryNonceReplayStore, InMemoryRiskPolicyStore,
    NonceReplayStorePort, PgDefenseRepository, PostgresDistributedRateLimiter, RateLimiterPort,
    RiskPolicyRepositoryPort, SharedMemoryDistributedRateLimiter, SlidingWindowRateLimiter,
    Tier2CircuitBreaker,
};
use bc_federation_scim::{
    DeterministicUpstreamVerifier, FederationRepository, FederationService,
    InMemoryFederationRepository, PostgresFederationRepository, ScimProvisioningService,
};
use bc_tenants::{
    InMemoryTenantRepository, PgTenantRepository, TenantLifecycleService, TenantRepository,
};
use chrono::{DateTime, Utc};
use kernel_observability::PrometheusMetricsRegistry;
use kernel_outbox::{InMemoryOutboxRepository, OutboxPort, PostgresOutboxRepository};
use kernel_pqc::{CryptoSuiteRegistry, KatReport, verify_nist_kats};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId, Zookie};
use kernel_vault::{PqcEnvelopeVault, SecretStorePort};
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth_dpop::{DPOP_JTI_CACHE_MAX_ENTRIES, DPOP_JTI_TTL_SECS, DpopJtiReplayCache};
use crate::bridges::{ServerDirectoryOffboardingBridge, ServerTenantOAuthBridge};
pub use crate::config::IamServerConfig;
use crate::state_vault::{
    ConfiguredRiskPolicyAdapter, build_envelope_vault_and_worm_pub_with_previous,
    build_secret_store, derive_csrf_secret,
};
use crate::ui::ParPreviewCache;

/// Shared persistence & distributed rate-limit backing for simulating N independent stateless
/// `IamAppState` replicas behind a round-robin Load Balancer in deterministic in-memory HA tests.
#[derive(Clone)]
pub struct SharedInMemoryClusterBacking {
    pub outbox: Arc<InMemoryOutboxRepository>,
    pub tenant_repo: Arc<InMemoryTenantRepository>,
    pub authn_repo: Arc<InMemoryAuthnRepository>,
    pub replay_store: Arc<InMemoryNonceReplayStore>,
    pub device_registry: Arc<InMemoryDeviceKeyRegistry>,
    pub risk_policy_repo: Arc<InMemoryRiskPolicyStore>,
    pub fed_repo: Arc<InMemoryFederationRepository>,
    pub authz_repo: Arc<InMemoryAuthzRepository>,
    pub audit_repo: Arc<InMemoryAuditLedgerRepository>,
    pub rate_limiter: Arc<dyn RateLimiterPort>,
}

impl Default for SharedInMemoryClusterBacking {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedInMemoryClusterBacking {
    #[must_use]
    pub fn new() -> Self {
        Self {
            outbox: Arc::new(InMemoryOutboxRepository::new()),
            tenant_repo: Arc::new(InMemoryTenantRepository::new()),
            authn_repo: Arc::new(InMemoryAuthnRepository::new()),
            replay_store: Arc::new(InMemoryNonceReplayStore::new()),
            device_registry: Arc::new(InMemoryDeviceKeyRegistry::new()),
            risk_policy_repo: Arc::new(InMemoryRiskPolicyStore::new()),
            fed_repo: Arc::new(InMemoryFederationRepository::new()),
            authz_repo: Arc::new(InMemoryAuthzRepository::new()),
            audit_repo: Arc::new(InMemoryAuditLedgerRepository::new()),
            rate_limiter: Arc::new(SharedMemoryDistributedRateLimiter::new(16_384)),
        }
    }
}

/// Shared application state injected into Axum (`:8460`, `:8462`) and gRPC (`:8461`).
/// Zero `SLH-DSA` WORM private signing key lives here (`AD-10`, `[F-04]`).
pub struct IamAppState {
    pub config: IamServerConfig,
    pub kat_report: KatReport,
    pub suite_registry: CryptoSuiteRegistry,
    pub worm_slh_dsa_pub_b64u: String,
    pub metrics: Arc<PrometheusMetricsRegistry>,
    pub pg_pool: Option<PgPool>,
    pub read_pg_pool: Option<PgPool>,
    pub argon2: Arc<Argon2Bulkhead>,
    pub dpop_replay: Arc<DpopJtiReplayCache>,
    pub par_previews: Arc<ParPreviewCache>,
    pub csrf_secret: Arc<Zeroizing<[u8; 32]>>,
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
    pub fn new_in_memory(
        issuer_base_url: &str,
        rp_id: &str,
        rp_origin: &str,
    ) -> Result<Arc<Self>, KernelError> {
        let cfg = IamServerConfig::for_test(issuer_base_url, rp_id, rp_origin);
        Self::new_in_memory_with_config(cfg)
    }

    pub fn new_in_memory_with_config(cfg: IamServerConfig) -> Result<Arc<Self>, KernelError> {
        let argon2 = Self::build_argon2_bulkhead(&cfg)?;
        let rate_limiter: Arc<dyn RateLimiterPort> =
            Arc::new(SlidingWindowRateLimiter::new(16_384));
        Self::assemble(
            cfg,
            None,
            None,
            argon2,
            rate_limiter,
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

    pub fn new_in_memory_with_shared_backing(
        cfg: IamServerConfig,
        backing: &SharedInMemoryClusterBacking,
    ) -> Result<Arc<Self>, KernelError> {
        let argon2 = Self::build_argon2_bulkhead(&cfg)?;
        Self::assemble(
            cfg,
            None,
            None,
            argon2,
            backing.rate_limiter.clone(),
            backing.outbox.clone(),
            backing.tenant_repo.clone(),
            backing.authn_repo.clone(),
            backing.replay_store.clone(),
            backing.device_registry.clone(),
            backing.risk_policy_repo.clone(),
            backing.fed_repo.clone(),
            backing.authz_repo.clone(),
            backing.audit_repo.clone(),
        )
    }

    pub fn from_postgres(cfg: IamServerConfig, pool: PgPool) -> Result<Arc<Self>, KernelError> {
        Self::from_postgres_with_read_replica(cfg, pool, None)
    }

    pub fn from_postgres_with_read_replica(
        cfg: IamServerConfig,
        pool: PgPool,
        read_pool: Option<PgPool>,
    ) -> Result<Arc<Self>, KernelError> {
        let pg_def = Arc::new(PgDefenseRepository::new(pool.clone()));
        let argon2 = Self::build_argon2_bulkhead(&cfg)?;
        let rate_limiter: Arc<dyn RateLimiterPort> =
            if cfg.rate_limit_backend.eq_ignore_ascii_case("memory") {
                Arc::new(SlidingWindowRateLimiter::new(16_384))
            } else {
                Arc::new(PostgresDistributedRateLimiter::new(pool.clone()))
            };

        let authn_repo: Arc<dyn AuthnRepository> = match read_pool.as_ref() {
            Some(ro) => Arc::new(ReadWriteSplitAuthnRepository {
                writer: PgAuthnRepository::new(pool.clone()),
                reader: PgAuthnRepository::new(ro.clone()),
            }),
            None => Arc::new(PgAuthnRepository::new(pool.clone())),
        };

        let authz_repo: Arc<dyn AuthzRepository> = match read_pool.as_ref() {
            Some(ro) => Arc::new(ReadWriteSplitAuthzRepository::new(
                PostgresAuthzRepository::new(pool.clone()),
                PostgresAuthzRepository::new(ro.clone()),
            )),
            None => Arc::new(PostgresAuthzRepository::new(pool.clone())),
        };

        Self::assemble(
            cfg,
            Some(pool.clone()),
            read_pool,
            argon2,
            rate_limiter,
            Arc::new(PostgresOutboxRepository::new(pool.clone())),
            Arc::new(PgTenantRepository::new(pool.clone())),
            authn_repo,
            pg_def.clone(),
            pg_def.clone(),
            pg_def,
            Arc::new(PostgresFederationRepository::new(pool.clone())),
            authz_repo,
            Arc::new(PgAuditLedgerRepository::new(pool)),
        )
    }

    fn build_argon2_bulkhead(cfg: &IamServerConfig) -> Result<Arc<Argon2Bulkhead>, KernelError> {
        if cfg.is_test() {
            Ok(Arc::new(Argon2Bulkhead::fast_test_default(
                cfg.argon2_max_concurrent,
                cfg.argon2_acquire_timeout_ms,
            )?))
        } else {
            Ok(Arc::new(Argon2Bulkhead::new(
                cfg.argon2_max_concurrent,
                cfg.argon2_acquire_timeout_ms,
                cfg.argon2_memory_kib,
                cfg.argon2_iterations,
            )?))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        config: IamServerConfig,
        pg_pool: Option<PgPool>,
        read_pg_pool: Option<PgPool>,
        argon2: Arc<Argon2Bulkhead>,
        rate_limiter: Arc<dyn RateLimiterPort>,
        outbox: Arc<dyn OutboxPort>,
        tenant_repo: Arc<dyn TenantRepository>,
        authn_repo: Arc<dyn AuthnRepository>,
        replay_store: Arc<dyn NonceReplayStorePort>,
        device_registry: Arc<dyn DeviceKeyRegistryPort>,
        raw_risk_policy_repo: Arc<dyn RiskPolicyRepositoryPort>,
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

        let (envelope_vault, worm_slh_dsa_pub_b64u) =
            build_envelope_vault_and_worm_pub_with_previous(
                &config,
                config
                    .pqc_master_seed_previous_hex
                    .as_deref()
                    .map(String::as_str),
            )?;
        let secret_store = build_secret_store(&config, envelope_vault.clone())?;

        let raw_hmac = config.resolve_hmac_secret()?;
        let hmac_authority = match raw_hmac.as_ref() {
            Some(secret) => Arc::new(HmacChallengeAuthority::from_secret(secret)?),
            None if config.is_test() => Arc::new(HmacChallengeAuthority::generate()),
            None => {
                return Err(KernelError::ServiceUnavailable(
                    "IAM_BOT_DEFENSE_HMAC_SECRET must be configured outside IAM_ENV=test"
                        .to_owned(),
                ));
            }
        };
        let csrf_secret = derive_csrf_secret(raw_hmac.as_deref().map(Vec::as_slice))?;

        let plain_http_nonprod = !config.is_production()
            && !config.is_test()
            && !config.tls_enabled
            && !config.trust_proxy_headers;
        let risk_policy_repo: Arc<dyn RiskPolicyRepositoryPort> =
            Arc::new(ConfiguredRiskPolicyAdapter {
                inner: raw_risk_policy_repo,
                tier0_rps_override: config.bot_tier0_rps_limit,
                tier2_timeout_override: config.bot_tier2_timeout_ms,
                disable_pqc_tls_on_plain_http_nonprod: plain_http_nonprod,
            });

        let authz_engine = Arc::new(AuthzEngine::new(
            authz_repo,
            Arc::new(ZookieDecisionCache::new(8_192)),
            outbox.clone(),
        ));
        let tenant_service = Arc::new(
            TenantLifecycleService::new(tenant_repo.clone(), envelope_vault.clone())
                .with_allow_http_redirect_uris(!config.is_production()),
        );
        let authn_service = Arc::new(AuthnService::new(authn_repo.clone(), argon2.clone()));
        let passkey_service = Arc::new(PasskeyService::new(authn_repo.clone()));
        let oauth_bridge = Arc::new(ServerTenantOAuthBridge {
            tenant_repo: tenant_repo.clone(),
            authn_repo: authn_repo.clone(),
            authz_engine: authz_engine.clone(),
            argon2: argon2.clone(),
            envelope_vault: envelope_vault.clone(),
            issuer_base_url: config.issuer_base_url.clone(),
        });
        let oauth_service = Arc::new(OAuth21Service::new(authn_repo.clone(), oauth_bridge));
        let bot_defense: Arc<dyn BotDefensePort> =
            Arc::new(BotDefenseService::with_distributed_rate_limiter(
                hmac_authority,
                rate_limiter,
                replay_store,
                device_registry.clone(),
                risk_policy_repo.clone(),
                None,
                Arc::new(Tier2CircuitBreaker::new(3, 30)),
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
            worm_slh_dsa_pub_b64u,
            metrics,
            pg_pool,
            read_pg_pool,
            argon2,
            dpop_replay: Arc::new(DpopJtiReplayCache::new(
                DPOP_JTI_CACHE_MAX_ENTRIES,
                DPOP_JTI_TTL_SECS,
            )),
            par_previews: Arc::new(ParPreviewCache::new(16_384)),
            csrf_secret,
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

/// Zookie-aware read/write splitting adapter for Zanzibar `AuthzRepository`.
/// Routes writes to `writer` (`pg_pool`) and read queries to `reader` (`read_pg_pool`)
/// once `reader` has caught up to the latest local write `Zookie`, falling back to `writer`
/// automatically on replication lag or read-replica unavailability (`0` New Enemy Problem).
struct ReadWriteSplitAuthzRepository {
    writer: PostgresAuthzRepository,
    reader: PostgresAuthzRepository,
    last_write_zookie: AtomicU64,
    reader_caught_up_zookie: AtomicU64,
}

impl ReadWriteSplitAuthzRepository {
    const fn new(writer: PostgresAuthzRepository, reader: PostgresAuthzRepository) -> Self {
        Self {
            writer,
            reader,
            last_write_zookie: AtomicU64::new(0),
            reader_caught_up_zookie: AtomicU64::new(0),
        }
    }

    async fn select_read_target(&self, tenant_id: TenantId) -> &PostgresAuthzRepository {
        let required = self.last_write_zookie.load(Ordering::Acquire);
        if required == 0 || self.reader_caught_up_zookie.load(Ordering::Acquire) >= required {
            return &self.reader;
        }
        if let Ok(rz) = self.reader.current_zookie(tenant_id).await
            && rz.as_u64() >= required
        {
            self.reader_caught_up_zookie
                .fetch_max(rz.as_u64(), Ordering::Release);
            return &self.reader;
        }
        &self.writer
    }
}

#[async_trait]
impl AuthzRepository for ReadWriteSplitAuthzRepository {
    async fn publish_schema(
        &self,
        tenant_id: TenantId,
        dsl_source: String,
        compiled: CompiledSchemaIr,
        published_by: Option<Uuid>,
    ) -> Result<PublishedSchemaRecord, KernelError> {
        let rec = self
            .writer
            .publish_schema(tenant_id, dsl_source, compiled, published_by)
            .await?;
        if let Ok(z) = self.writer.current_zookie(tenant_id).await {
            self.last_write_zookie
                .fetch_max(z.as_u64(), Ordering::Release);
        }
        Ok(rec)
    }

    async fn get_active_schema(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<(PublishedSchemaRecord, CompiledSchemaIr)>, KernelError> {
        let target = self.select_read_target(tenant_id).await;
        match target.get_active_schema(tenant_id).await {
            Ok(Some(found)) => Ok(Some(found)),
            _ if std::ptr::eq(target, &self.reader) => {
                self.writer.get_active_schema(tenant_id).await
            }
            other => other,
        }
    }

    async fn current_zookie(&self, tenant_id: TenantId) -> Result<Zookie, KernelError> {
        let required = self.last_write_zookie.load(Ordering::Acquire);
        if let Ok(rz) = self.reader.current_zookie(tenant_id).await
            && rz.as_u64() >= required
        {
            self.reader_caught_up_zookie
                .fetch_max(rz.as_u64(), Ordering::Release);
            return Ok(rz);
        }
        self.writer.current_zookie(tenant_id).await
    }

    async fn write_tuples(
        &self,
        input: WriteTuplesInput,
    ) -> Result<WriteTuplesOutcome, KernelError> {
        let out = self.writer.write_tuples(input).await?;
        self.last_write_zookie
            .fetch_max(out.zookie.as_u64(), Ordering::Release);
        Ok(out)
    }

    async fn find_direct_tuple(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<RelationTuple>, KernelError> {
        let target = self.select_read_target(tenant_id).await;
        match target
            .find_direct_tuple(tenant_id, object, relation, subject_type, subject_id, now)
            .await
        {
            Ok(res) => Ok(res),
            Err(_) if std::ptr::eq(target, &self.reader) => {
                self.writer
                    .find_direct_tuple(tenant_id, object, relation, subject_type, subject_id, now)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    async fn list_tuples_for_object_relation(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError> {
        let target = self.select_read_target(tenant_id).await;
        match target
            .list_tuples_for_object_relation(tenant_id, object, relation, now)
            .await
        {
            Ok(res) => Ok(res),
            Err(_) if std::ptr::eq(target, &self.reader) => {
                self.writer
                    .list_tuples_for_object_relation(tenant_id, object, relation, now)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    async fn list_candidate_object_ids(
        &self,
        tenant_id: TenantId,
        object_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError> {
        let target = self.select_read_target(tenant_id).await;
        match target
            .list_candidate_object_ids(tenant_id, object_type, now)
            .await
        {
            Ok(res) => Ok(res),
            Err(_) if std::ptr::eq(target, &self.reader) => {
                self.writer
                    .list_candidate_object_ids(tenant_id, object_type, now)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    async fn list_candidate_subject_ids(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError> {
        let target = self.select_read_target(tenant_id).await;
        match target
            .list_candidate_subject_ids(tenant_id, subject_type, now)
            .await
        {
            Ok(res) => Ok(res),
            Err(_) if std::ptr::eq(target, &self.reader) => {
                self.writer
                    .list_candidate_subject_ids(tenant_id, subject_type, now)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    async fn delete_all_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
    ) -> Result<u64, KernelError> {
        let count = self
            .writer
            .delete_all_tuples_for_subject(tenant_id, subject_type, subject_id)
            .await?;
        if let Ok(z) = self.writer.current_zookie(tenant_id).await {
            self.last_write_zookie
                .fetch_max(z.as_u64(), Ordering::Release);
        }
        Ok(count)
    }

    async fn list_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError> {
        let target = self.select_read_target(tenant_id).await;
        match target
            .list_tuples_for_subject(tenant_id, subject_type, subject_id, now)
            .await
        {
            Ok(res) => Ok(res),
            Err(_) if std::ptr::eq(target, &self.reader) => {
                self.writer
                    .list_tuples_for_subject(tenant_id, subject_type, subject_id, now)
                    .await
            }
            Err(e) => Err(e),
        }
    }
}

/// Read/write splitting adapter for `AuthnRepository`.
/// Read-only lookups use `reader` (`read_pg_pool`) with read-after-write fallback to `writer`,
/// while mutations, single-use token consumptions, and JTI revocations strictly hit `writer`.
struct ReadWriteSplitAuthnRepository {
    writer: PgAuthnRepository,
    reader: PgAuthnRepository,
}

#[async_trait]
impl AuthnRepository for ReadWriteSplitAuthnRepository {
    async fn create_principal(
        &self,
        input: NewPrincipalInput,
    ) -> Result<PrincipalRecord, KernelError> {
        self.writer.create_principal(input).await
    }

    async fn find_principal_with_hash(
        &self,
        tenant_id: TenantId,
        email_normalized: &str,
    ) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError> {
        if let Ok(Some(found)) = self
            .reader
            .find_principal_with_hash(tenant_id, email_normalized)
            .await
        {
            return Ok(Some(found));
        }
        self.writer
            .find_principal_with_hash(tenant_id, email_normalized)
            .await
    }

    async fn find_principal_by_id(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<PrincipalRecord>, KernelError> {
        if let Ok(Some(found)) = self
            .reader
            .find_principal_by_id(tenant_id, principal_id)
            .await
        {
            return Ok(Some(found));
        }
        self.writer
            .find_principal_by_id(tenant_id, principal_id)
            .await
    }

    async fn list_principals(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<PrincipalRecord>, u64), KernelError> {
        match self.reader.list_principals(tenant_id, page, limit).await {
            Ok(res) => Ok(res),
            Err(_) => self.writer.list_principals(tenant_id, page, limit).await,
        }
    }

    async fn update_principal_admin(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        display_name: Option<String>,
        status: Option<PrincipalStatus>,
        password_argon2id_hash: Option<String>,
    ) -> Result<PrincipalRecord, KernelError> {
        self.writer
            .update_principal_admin(
                tenant_id,
                principal_id,
                display_name,
                status,
                password_argon2id_hash,
            )
            .await
    }

    async fn record_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        max_attempts: i16,
        lockout_seconds: i64,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.writer
            .record_failed_login(tenant_id, principal_id, max_attempts, lockout_seconds, now)
            .await
    }

    async fn reset_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.writer
            .reset_failed_login(tenant_id, principal_id, now)
            .await
    }

    async fn try_claim_totp_step(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        step: i64,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError> {
        self.writer
            .try_claim_totp_step(tenant_id, principal_id, step, now)
            .await
    }

    async fn configure_principal_totp(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        encrypted_seed: Option<Vec<u8>>,
    ) -> Result<(), KernelError> {
        self.writer
            .configure_principal_totp(tenant_id, principal_id, encrypted_seed)
            .await
    }

    async fn create_phantom_session(
        &self,
        input: NewPhantomSession,
    ) -> Result<PhantomSessionRecord, KernelError> {
        self.writer.create_phantom_session(input).await
    }

    async fn find_active_session_by_hash(
        &self,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthenticatedPrincipalView>, KernelError> {
        if let Ok(Some(found)) = self
            .reader
            .find_active_session_by_hash(token_sha256, now)
            .await
        {
            return Ok(Some(found));
        }
        self.writer
            .find_active_session_by_hash(token_sha256, now)
            .await
    }

    async fn revoke_session(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), KernelError> {
        self.writer.revoke_session(tenant_id, session_id).await
    }

    async fn save_webauthn_credential(
        &self,
        cred: NewPasskeyCredential,
    ) -> Result<PasskeyCredentialRecord, KernelError> {
        self.writer.save_webauthn_credential(cred).await
    }

    async fn list_webauthn_credentials(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Vec<PasskeyCredentialRecord>, KernelError> {
        match self
            .reader
            .list_webauthn_credentials(tenant_id, principal_id)
            .await
        {
            Ok(res) => Ok(res),
            Err(_) => {
                self.writer
                    .list_webauthn_credentials(tenant_id, principal_id)
                    .await
            }
        }
    }

    async fn find_webauthn_credential_by_b64u(
        &self,
        tenant_id: TenantId,
        credential_id_b64u: &str,
    ) -> Result<Option<PasskeyCredentialRecord>, KernelError> {
        if let Ok(Some(found)) = self
            .reader
            .find_webauthn_credential_by_b64u(tenant_id, credential_id_b64u)
            .await
        {
            return Ok(Some(found));
        }
        self.writer
            .find_webauthn_credential_by_b64u(tenant_id, credential_id_b64u)
            .await
    }

    async fn update_webauthn_sign_count(
        &self,
        tenant_id: TenantId,
        credential_id: &[u8],
        new_count: u32,
    ) -> Result<(), KernelError> {
        self.writer
            .update_webauthn_sign_count(tenant_id, credential_id, new_count)
            .await
    }

    async fn store_par_request(&self, par: ParRequestRecord) -> Result<(), KernelError> {
        self.writer.store_par_request(par).await
    }

    async fn consume_par_request(
        &self,
        tenant_id: TenantId,
        request_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ParRequestRecord>, KernelError> {
        self.writer
            .consume_par_request(tenant_id, request_uri, now)
            .await
    }

    async fn store_auth_code(&self, code: AuthorizationCodeRecord) -> Result<(), KernelError> {
        self.writer.store_auth_code(code).await
    }

    async fn consume_auth_code(
        &self,
        tenant_id: TenantId,
        code_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthorizationCodeRecord>, KernelError> {
        self.writer
            .consume_auth_code(tenant_id, code_sha256, now)
            .await
    }

    async fn store_refresh_token(&self, token: RefreshTokenRecord) -> Result<(), KernelError> {
        self.writer.store_refresh_token(token).await
    }

    async fn rotate_refresh_token(
        &self,
        input: RotateRefreshInput,
    ) -> Result<RefreshRotationOutcome, KernelError> {
        self.writer.rotate_refresh_token(input).await
    }

    async fn revoke_refresh_token_by_hash(
        &self,
        tenant_id: TenantId,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError> {
        self.writer
            .revoke_refresh_token_by_hash(tenant_id, token_sha256, now)
            .await
    }

    async fn revoke_jti(
        &self,
        tenant_id: TenantId,
        jti: Uuid,
        principal_id: Option<PrincipalId>,
        format: TokenFormat,
        reason: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.writer
            .revoke_jti(tenant_id, jti, principal_id, format, reason, expires_at)
            .await
    }

    async fn is_jti_revoked(&self, tenant_id: TenantId, jti: Uuid) -> Result<bool, KernelError> {
        self.writer.is_jti_revoked(tenant_id, jti).await
    }

    async fn revoke_all_for_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        reason: &str,
    ) -> Result<u64, KernelError> {
        self.writer
            .revoke_all_for_principal(tenant_id, principal_id, reason)
            .await
    }

    async fn get_oidc_consent(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        client_id: &str,
    ) -> Result<Option<OidcConsentRecord>, KernelError> {
        if let Ok(Some(found)) = self
            .reader
            .get_oidc_consent(tenant_id, principal_id, client_id)
            .await
        {
            return Ok(Some(found));
        }
        self.writer
            .get_oidc_consent(tenant_id, principal_id, client_id)
            .await
    }

    async fn upsert_oidc_consent(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        client_id: &str,
        granted_scopes: &str,
    ) -> Result<OidcConsentRecord, KernelError> {
        self.writer
            .upsert_oidc_consent(tenant_id, principal_id, client_id, granted_scopes)
            .await
    }
}
