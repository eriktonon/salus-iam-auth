use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use kernel_pqc::{
    CbomDocument, CbomKeyAsset, CryptoSuiteRegistry, HybridSigner, KatReport, PqcJwksDocument,
    StandardJwksDocument, SuiteStatus, fill_os_random, generate_cyclonedx_cbom,
};
use kernel_types::{
    AppId, CorrelationId, KernelError, PaginationQuery, TenantId, validate_tenant_slug,
};
use kernel_vault::PqcEnvelopeVault;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::application::key_lifecycle::{
    build_pqc_jwks, build_standard_jwks, hash_client_secret_argon2id, seal_tenant_hybrid_signer,
};
use crate::domain::models::{
    AppKind, ClientAppRecord, NewClientApp, NewTenantWithKeys, RotateTenantKeysInput,
    TenantBotDefenseMode, TenantRecord, UpdateClientAppInput, default_access_token_ttl,
    default_true, validate_access_token_ttl, validate_allowed_audiences, validate_allowed_scopes,
    validate_client_status, validate_new_client_app_with_mode,
};
use crate::domain::ports::TenantRepository;

#[derive(Debug, Clone)]
pub struct ProvisionTenantRequest {
    pub slug: String,
    pub org_name: String,
    pub display_name: String,
    pub is_root_tenant: bool,
    pub allow_self_registration: bool,
    pub session_ttl_seconds: i32,
    pub bot_defense_mode: TenantBotDefenseMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterClientAppRequest {
    pub tenant_id: TenantId,
    pub name: String,
    pub app_kind: AppKind,
    pub pkce_required: bool,
    pub pkce_challenge_method: String,
    pub redirect_uris: Vec<String>,
    pub allowed_grant_types: Vec<String>,
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl_seconds: i32,
    pub require_pqc_token_exchange: bool,
    #[serde(default)]
    pub require_dpop: bool,
    #[serde(default = "default_true")]
    pub first_party_skip_consent: bool,
    #[serde(default)]
    pub allow_http_redirect_uris: bool,
}

#[derive(Debug, Clone)]
pub struct ClientAppProvisioned {
    pub app: ClientAppRecord,
    pub client_secret_once: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone)]
pub struct ClientSecretRotated {
    pub app: ClientAppRecord,
    pub client_secret_once: Zeroizing<String>,
    pub rotated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRotationOutcome {
    pub tenant_id: TenantId,
    pub new_active_key_id: String,
    pub retiring_key_id: String,
    pub rotated_at: DateTime<Utc>,
}

/// Application use-case orchestrator for multi-tenant onboarding, OAuth 2.1 apps, and PQC key rotation.
pub struct TenantLifecycleService {
    repo: Arc<dyn TenantRepository>,
    envelope_vault: Arc<PqcEnvelopeVault>,
    allow_http_redirect_uris: bool,
}

impl TenantLifecycleService {
    #[must_use]
    pub fn new(repo: Arc<dyn TenantRepository>, envelope_vault: Arc<PqcEnvelopeVault>) -> Self {
        Self {
            repo,
            envelope_vault,
            allow_http_redirect_uris: false,
        }
    }

    #[must_use]
    pub const fn with_allow_http_redirect_uris(mut self, allow: bool) -> Self {
        self.allow_http_redirect_uris = allow;
        self
    }

    pub async fn provision_tenant(
        &self,
        req: ProvisionTenantRequest,
    ) -> Result<TenantRecord, KernelError> {
        let slug = validate_tenant_slug(&req.slug)?;
        if self.repo.find_tenant_by_slug(&slug).await?.is_some() {
            return Err(KernelError::Conflict(format!(
                "tenant slug '{slug}' already exists"
            )));
        }

        let tenant_id = TenantId::new();
        let active_kid = format!("{slug}-sig-01");
        let next_kid = format!("{slug}-sig-02");

        let active_signer = HybridSigner::generate(&active_kid)?;
        let next_signer = HybridSigner::generate(&next_kid)?;

        let sealed_active = seal_tenant_hybrid_signer(
            &self.envelope_vault,
            tenant_id,
            "token_signing",
            &active_signer,
            SuiteStatus::Active,
        )?;
        let sealed_next = seal_tenant_hybrid_signer(
            &self.envelope_vault,
            tenant_id,
            "token_signing",
            &next_signer,
            SuiteStatus::Next,
        )?;

        let new_tenant = NewTenantWithKeys {
            id: tenant_id,
            slug,
            org_name: req.org_name,
            display_name: req.display_name,
            is_root_tenant: req.is_root_tenant,
            allow_self_registration: req.allow_self_registration,
            session_ttl_seconds: req.session_ttl_seconds,
            bot_defense_mode: req.bot_defense_mode,
            key_grace_window_seconds: 3600,
            initial_keys: vec![sealed_active, sealed_next],
        };
        new_tenant.validate()?;
        self.repo.create_tenant_with_keys(new_tenant).await
    }

    pub async fn register_client_app(
        &self,
        req: RegisterClientAppRequest,
    ) -> Result<ClientAppProvisioned, KernelError> {
        let mut cid_rand = [0u8; 12];
        fill_os_random(&mut cid_rand);
        let client_id = format!("siam_{}", URL_SAFE_NO_PAD.encode(cid_rand));

        let (client_secret_once, client_secret_hash) = match req.app_kind {
            AppKind::PublicSpaMobile => (None, None),
            AppKind::ConfidentialWeb | AppKind::S2sPqcService => {
                let mut sec_bytes = Zeroizing::new([0u8; 32]);
                fill_os_random(sec_bytes.as_mut());
                let raw =
                    Zeroizing::new(format!("siam_sec_{}", URL_SAFE_NO_PAD.encode(*sec_bytes)));
                let hash = hash_client_secret_argon2id(&raw)?;
                (Some(raw), Some(hash))
            }
        };

        let allowed_scopes = validate_allowed_scopes(&req.allowed_scopes)?;
        let allowed_audiences = validate_allowed_audiences(&req.allowed_audiences)?;
        let access_token_ttl_seconds = validate_access_token_ttl(req.access_token_ttl_seconds)?;

        let allow_http = self.allow_http_redirect_uris || req.allow_http_redirect_uris;
        let new_app = NewClientApp {
            id: AppId::new(),
            tenant_id: req.tenant_id,
            client_id,
            name: req.name,
            app_kind: req.app_kind,
            client_secret_hash,
            client_secret_vault_ref: None,
            pkce_required: req.pkce_required,
            pkce_challenge_method: req.pkce_challenge_method,
            redirect_uris: req.redirect_uris,
            allowed_grant_types: req.allowed_grant_types,
            allowed_scopes,
            allowed_audiences,
            access_token_ttl_seconds,
            require_pqc_token_exchange: req.require_pqc_token_exchange,
            require_dpop: req.require_dpop,
            first_party_skip_consent: req.first_party_skip_consent,
            allow_http_redirect_uris: allow_http,
        };
        validate_new_client_app_with_mode(&new_app, allow_http)?;
        let app = self.repo.create_client_app(new_app).await?;
        Ok(ClientAppProvisioned {
            app,
            client_secret_once,
        })
    }

    pub async fn update_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        input: UpdateClientAppInput,
    ) -> Result<ClientAppRecord, KernelError> {
        let status = input
            .status
            .as_deref()
            .map(validate_client_status)
            .transpose()?;
        let allowed_scopes = input
            .allowed_scopes
            .as_deref()
            .map(validate_allowed_scopes)
            .transpose()?;
        let allowed_audiences = input
            .allowed_audiences
            .as_deref()
            .map(validate_allowed_audiences)
            .transpose()?;
        let access_token_ttl_seconds = input
            .access_token_ttl_seconds
            .map(validate_access_token_ttl)
            .transpose()?;

        self.repo
            .update_client_app(
                tenant_id,
                client_id,
                UpdateClientAppInput {
                    status,
                    allowed_scopes,
                    allowed_audiences,
                    access_token_ttl_seconds,
                },
            )
            .await
    }

    pub async fn delete_client_app(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<(), KernelError> {
        let deleted = self.repo.delete_client_app(tenant_id, client_id).await?;
        if !deleted {
            return Err(KernelError::NotFound(format!(
                "client app '{client_id}' not found"
            )));
        }
        Ok(())
    }

    /// Generates a fresh CSPRNG `siam_sec_…` secret hashed with Argon2id and immediately
    /// replaces the previous hash, invalidating the old secret upon completion.
    pub async fn rotate_client_app_secret(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<ClientSecretRotated, KernelError> {
        let existing = self
            .repo
            .find_client_app(tenant_id, client_id)
            .await?
            .ok_or_else(|| KernelError::NotFound(format!("client app '{client_id}' not found")))?;
        if existing.app_kind == AppKind::PublicSpaMobile {
            return Err(KernelError::unprocessable_code(
                "PUBLIC_CLIENT_NO_SECRET",
                "public SPA/mobile clients do not have a client_secret to rotate",
                None,
            ));
        }
        let mut sec_bytes = Zeroizing::new([0u8; 32]);
        fill_os_random(sec_bytes.as_mut());
        let raw = Zeroizing::new(format!("siam_sec_{}", URL_SAFE_NO_PAD.encode(*sec_bytes)));
        let hash = hash_client_secret_argon2id(&raw)?;
        let app = self
            .repo
            .update_client_app_secret_hash(tenant_id, client_id, hash)
            .await?;
        Ok(ClientSecretRotated {
            app,
            client_secret_once: raw,
            rotated_at: Utc::now(),
        })
    }

    /// Rotates tenant keys zero-downtime (`active -> retiring`, `next -> active`, fresh `next`).
    pub async fn rotate_tenant_keys(
        &self,
        tenant_id: TenantId,
        correlation_id: CorrelationId,
    ) -> Result<KeyRotationOutcome, KernelError> {
        let tenant = self
            .repo
            .find_tenant_by_id(tenant_id)
            .await?
            .ok_or_else(|| KernelError::NotFound(format!("tenant {tenant_id} not found")))?;

        let mut rand_suffix = [0u8; 4];
        fill_os_random(&mut rand_suffix);
        let next_kid = format!(
            "{}-sig-{}",
            tenant.slug,
            URL_SAFE_NO_PAD.encode(rand_suffix)
        );
        let replacement_signer = HybridSigner::generate(&next_kid)?;
        let replacement_next_key = seal_tenant_hybrid_signer(
            &self.envelope_vault,
            tenant_id,
            "token_signing",
            &replacement_signer,
            SuiteStatus::Next,
        )?;

        let metas = self
            .repo
            .rotate_signing_keys(RotateTenantKeysInput {
                tenant_id,
                key_purpose: "token_signing".to_owned(),
                grace_window_seconds: tenant.key_grace_window_seconds,
                replacement_next_key,
                correlation_id,
            })
            .await?;

        let new_active = metas
            .iter()
            .find(|k| k.status == SuiteStatus::Active)
            .map(|k| k.kid.clone())
            .ok_or_else(|| KernelError::Internal("missing active key post-rotation".to_owned()))?;
        let retiring = metas
            .iter()
            .find(|k| k.status == SuiteStatus::Retiring)
            .map_or_else(|| tenant.active_key_id.clone(), |k| k.kid.clone());

        Ok(KeyRotationOutcome {
            tenant_id,
            new_active_key_id: new_active,
            retiring_key_id: retiring,
            rotated_at: Utc::now(),
        })
    }

    pub async fn serve_standard_jwks(
        &self,
        slug: &str,
    ) -> Result<StandardJwksDocument, KernelError> {
        let t = self
            .repo
            .find_tenant_by_slug(slug)
            .await?
            .ok_or_else(|| KernelError::NotFound(format!("tenant '{slug}' not found")))?;
        Ok(build_standard_jwks(
            &self.repo.list_verifying_keys(t.id).await?,
        ))
    }

    pub async fn serve_pqc_jwks(&self, slug: &str) -> Result<PqcJwksDocument, KernelError> {
        let t = self
            .repo
            .find_tenant_by_slug(slug)
            .await?
            .ok_or_else(|| KernelError::NotFound(format!("tenant '{slug}' not found")))?;
        Ok(build_pqc_jwks(&self.repo.list_verifying_keys(t.id).await?))
    }

    pub async fn export_cbom(
        &self,
        registry: &CryptoSuiteRegistry,
        kat_report: &KatReport,
    ) -> Result<CbomDocument, KernelError> {
        let (tenants, _) = self
            .repo
            .list_tenants(PaginationQuery {
                page: 1,
                limit: 100,
            })
            .await?;
        let mut assets = Vec::new();
        for t in tenants {
            for k in self.repo.list_verifying_keys(t.id).await? {
                assets.push(CbomKeyAsset {
                    bom_ref: format!("tenant-{}-{}", t.slug, k.kid),
                    key_id: k.kid,
                    algorithm: k.suite_id,
                    status: k.status,
                    not_before: k.not_before,
                    expires_at: k.expires_at,
                });
            }
        }
        Ok(generate_cyclonedx_cbom(registry, kat_report, &assets))
    }
}
