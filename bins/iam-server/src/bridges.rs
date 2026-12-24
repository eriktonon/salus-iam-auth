use std::sync::Arc;

use async_trait::async_trait;
use bc_audit_worm::{AuditEventCategory, AuditLedgerRepository, AuditOutcome, NewAuditEvent};
use bc_authn_oidc::{
    AuthnRepository, NewPrincipalInput, OAuthClientContext, PrincipalKind, PrincipalStatus,
    TenantOAuthContextPort,
};
use bc_authz_zanzibar::AuthzEngine;
use bc_federation_scim::{OffboardBridgeSummary, PrincipalDirectoryBridgePort};
use bc_tenants::{
    AppKind, TenantRepository, build_pqc_jwks, build_standard_jwks, unseal_tenant_hybrid_signer,
    verify_client_secret_argon2id,
};
use chrono::Utc;
use kernel_pqc::{HybridSigner, PqcJwksDocument, StandardJwksDocument};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};
use kernel_vault::PqcEnvelopeVault;

/// Composition Root bridge implementing `TenantOAuthContextPort` for `bc-authn-oidc`
/// without creating a `bc-authn-oidc -> bc-tenants` crate edge (`AD-01`).
pub struct ServerTenantOAuthBridge {
    pub tenant_repo: Arc<dyn TenantRepository>,
    pub envelope_vault: Arc<PqcEnvelopeVault>,
    pub issuer_base_url: String,
}

#[async_trait]
impl TenantOAuthContextPort for ServerTenantOAuthBridge {
    async fn resolve_client_and_verify_secret(
        &self,
        tenant_slug: &str,
        client_id: &str,
        client_secret: Option<&str>,
    ) -> Result<OAuthClientContext, KernelError> {
        let tenant = self
            .tenant_repo
            .find_tenant_by_slug(tenant_slug)
            .await?
            .ok_or_else(|| KernelError::NotFound(format!("tenant '{tenant_slug}' not found")))?;
        let app = self
            .tenant_repo
            .find_client_app(tenant.id, client_id)
            .await?
            .ok_or_else(|| KernelError::Unauthorized("unknown OAuth client_id".to_owned()))?;
        if app.status != "active" {
            return Err(KernelError::Forbidden(
                "OAuth client app is disabled".to_owned(),
            ));
        }
        let is_confidential = matches!(
            app.app_kind,
            AppKind::ConfidentialWeb | AppKind::S2sPqcService
        );
        if is_confidential {
            let provided = client_secret.ok_or_else(|| {
                KernelError::Unauthorized("confidential client requires client_secret".to_owned())
            })?;
            let hash = app.client_secret_hash.as_deref().ok_or_else(|| {
                KernelError::Internal("confidential client missing secret hash".to_owned())
            })?;
            if !verify_client_secret_argon2id(provided, hash) {
                return Err(KernelError::Unauthorized(
                    "invalid client_secret".to_owned(),
                ));
            }
        }
        Ok(OAuthClientContext {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug.clone(),
            issuer_url: format!(
                "{}/t/{}",
                self.issuer_base_url.trim_end_matches('/'),
                tenant.slug
            ),
            client_id: app.client_id,
            is_confidential,
            redirect_uris: app.redirect_uris,
            allowed_grant_types: app.allowed_grant_types,
            allowed_scopes: app.allowed_scopes,
            access_token_ttl_seconds: i64::from(app.access_token_ttl_seconds),
            refresh_token_ttl_seconds: i64::from(tenant.refresh_token_ttl_seconds),
            require_pqc_token_exchange: app.require_pqc_token_exchange,
        })
    }

    async fn resolve_client_metadata(
        &self,
        tenant_slug: &str,
        client_id: &str,
    ) -> Result<OAuthClientContext, KernelError> {
        let tenant = self
            .tenant_repo
            .find_tenant_by_slug(tenant_slug)
            .await?
            .ok_or_else(|| KernelError::NotFound(format!("tenant '{tenant_slug}' not found")))?;
        let app = self
            .tenant_repo
            .find_client_app(tenant.id, client_id)
            .await?
            .ok_or_else(|| KernelError::Unauthorized("unknown OAuth client_id".to_owned()))?;
        if app.status != "active" {
            return Err(KernelError::Forbidden(
                "OAuth client app is disabled".to_owned(),
            ));
        }
        Ok(OAuthClientContext {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug.clone(),
            issuer_url: format!(
                "{}/t/{}",
                self.issuer_base_url.trim_end_matches('/'),
                tenant.slug
            ),
            client_id: app.client_id,
            is_confidential: matches!(
                app.app_kind,
                AppKind::ConfidentialWeb | AppKind::S2sPqcService
            ),
            redirect_uris: app.redirect_uris,
            allowed_grant_types: app.allowed_grant_types,
            allowed_scopes: app.allowed_scopes,
            access_token_ttl_seconds: i64::from(app.access_token_ttl_seconds),
            refresh_token_ttl_seconds: i64::from(tenant.refresh_token_ttl_seconds),
            require_pqc_token_exchange: app.require_pqc_token_exchange,
        })
    }

    async fn resolve_tenant_issuer_and_id(
        &self,
        tenant_slug: &str,
    ) -> Result<(TenantId, String, i64), KernelError> {
        let tenant = self
            .tenant_repo
            .find_tenant_by_slug(tenant_slug)
            .await?
            .ok_or_else(|| KernelError::NotFound(format!("tenant '{tenant_slug}' not found")))?;
        let issuer = format!(
            "{}/t/{}",
            self.issuer_base_url.trim_end_matches('/'),
            tenant.slug
        );
        Ok((
            tenant.id,
            issuer,
            i64::from(tenant.access_token_ttl_seconds),
        ))
    }

    async fn load_active_hybrid_signer(
        &self,
        tenant_id: TenantId,
    ) -> Result<Arc<HybridSigner>, KernelError> {
        let sealed = self
            .tenant_repo
            .find_active_sealed_key(tenant_id, "token_signing")
            .await?
            .ok_or_else(|| {
                KernelError::NotFound("active tenant signing key not found".to_owned())
            })?;
        let signer = unseal_tenant_hybrid_signer(&self.envelope_vault, tenant_id, &sealed)?;
        Ok(Arc::new(signer))
    }

    async fn load_verifying_jwks(
        &self,
        tenant_id: TenantId,
    ) -> Result<(StandardJwksDocument, PqcJwksDocument), KernelError> {
        let keys = self.tenant_repo.list_verifying_keys(tenant_id).await?;
        Ok((build_standard_jwks(&keys), build_pqc_jwks(&keys)))
    }
}

/// Composition Root bridge coordinating atomic SCIM 2.0 offboarding across
/// `bc-federation-scim`, `bc-authn-oidc`, `bc-authz-zanzibar`, and `bc-audit-worm` (`AD-01`, `AD-07`).
pub struct ServerDirectoryOffboardingBridge {
    pub authn_repo: Arc<dyn AuthnRepository>,
    pub authz_engine: Arc<AuthzEngine>,
    pub audit_repo: Arc<dyn AuditLedgerRepository>,
}

#[async_trait]
impl PrincipalDirectoryBridgePort for ServerDirectoryOffboardingBridge {
    async fn find_principal_by_email(
        &self,
        tenant_id: TenantId,
        email_normalized: &str,
    ) -> Result<Option<PrincipalId>, KernelError> {
        Ok(self
            .authn_repo
            .find_principal_with_hash(tenant_id, email_normalized)
            .await?
            .map(|(p, _)| p.id))
    }

    async fn get_principal_profile(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<(String, Option<String>, bool)>, KernelError> {
        Ok(self
            .authn_repo
            .find_principal_by_id(tenant_id, principal_id)
            .await?
            .map(|p| {
                (
                    p.email,
                    Some(p.display_name),
                    p.status == PrincipalStatus::Active,
                )
            }))
    }

    async fn provision_federated_principal(
        &self,
        tenant_id: TenantId,
        email: &str,
        display_name: Option<&str>,
    ) -> Result<PrincipalId, KernelError> {
        let norm = email.trim().to_ascii_lowercase();
        let display = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&norm)
            .to_owned();
        let rec = self
            .authn_repo
            .create_principal(NewPrincipalInput {
                id: PrincipalId::new(),
                tenant_id,
                principal_kind: PrincipalKind::Human,
                email: norm.clone(),
                email_normalized: norm,
                email_verified: true,
                display_name: display,
                password_argon2id_hash: None,
            })
            .await?;
        Ok(rec.id)
    }

    async fn offboard_principal_atomically(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        reason: &str,
        correlation_id: CorrelationId,
    ) -> Result<OffboardBridgeSummary, KernelError> {
        let revoked_artifacts = self
            .authn_repo
            .revoke_all_for_principal(tenant_id, principal_id, reason)
            .await?;
        let removed_tuples = self
            .authz_engine
            .purge_principal_tuples(tenant_id, principal_id.as_uuid())
            .await?;
        let _ = self
            .audit_repo
            .append_chained_event(NewAuditEvent {
                tenant_id,
                event_category: AuditEventCategory::FederationScim,
                event_action: "scim.principal.offboarded".to_owned(),
                outcome: AuditOutcome::Allow,
                actor_principal_id: None,
                actor_client_id: Some("scim-v2-connector".to_owned()),
                target_type: Some("principal".to_owned()),
                target_id: Some(principal_id.to_string()),
                client_ip: None,
                transport_pqc_suite: None,
                correlation_id,
                traceparent: None,
                event_payload: serde_json::json!({
                    "reason": reason,
                    "revoked_artifacts": revoked_artifacts,
                    "removed_tuples": removed_tuples,
                }),
                occurred_at: Utc::now(),
            })
            .await?;
        Ok(OffboardBridgeSummary {
            revoked_artifacts,
            removed_tuples,
        })
    }
}
