use std::sync::Arc;

use chrono::Utc;
use kernel_types::{KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::domain::models::{
    CreateIdentityProviderInput, FederatedAuthOutcome, FederatedExchangeInput,
    IdentityProviderRecord, LinkedIdentityRecord, ProviderKind, ProvisioningSource,
    UpstreamVerifiedSubject,
};
use crate::domain::ports::{
    FederationRepository, PrincipalDirectoryBridgePort, UpstreamIdpVerifierPort,
};

/// Application service orchestrating Upstream Federation Broker with strict Anti-Auto-Merge (`AD-07`).
#[derive(Clone)]
pub struct FederationService {
    repo: Arc<dyn FederationRepository>,
    verifier: Arc<dyn UpstreamIdpVerifierPort>,
    directory: Arc<dyn PrincipalDirectoryBridgePort>,
}

impl FederationService {
    #[must_use]
    pub fn new(
        repo: Arc<dyn FederationRepository>,
        verifier: Arc<dyn UpstreamIdpVerifierPort>,
        directory: Arc<dyn PrincipalDirectoryBridgePort>,
    ) -> Self {
        Self {
            repo,
            verifier,
            directory,
        }
    }

    /// Validates and persists a new upstream IdP, rejecting `auto_merge_by_email = true` (`422`).
    ///
    /// # Errors
    /// Returns `KernelError::Unprocessable` (`422`), `KernelError::Validation` (`400`), or `Conflict` (`409`).
    pub async fn register_idp(
        &self,
        input: CreateIdentityProviderInput,
    ) -> Result<IdentityProviderRecord, KernelError> {
        let immutable_claim = input.validate()?;
        let scopes = if input.scopes.is_empty() {
            vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ]
        } else {
            input.scopes
        };
        let record = IdentityProviderRecord {
            id: Uuid::now_v7(),
            tenant_id: input.tenant_id,
            provider_kind: input.provider_kind,
            name: input.name.trim().to_owned(),
            enabled: input.enabled,
            issuer_or_ldaps_url: input.issuer_or_ldaps_url.trim().to_owned(),
            client_id_or_bind_dn: input.client_id_or_bind_dn.trim().to_owned(),
            base_dn: input.base_dn.map(|s| s.trim().to_owned()),
            ldap_user_filter_template: input.ldap_user_filter_template.map(|s| s.trim().to_owned()),
            hosted_domain: input.hosted_domain.map(|s| s.trim().to_ascii_lowercase()),
            require_email_verified: input.require_email_verified,
            allowed_github_orgs: input.allowed_github_orgs,
            scopes,
            pkce_s256_required: input.pkce_s256_required,
            immutable_subject_claim: immutable_claim,
            auto_merge_by_email: false,
            secret_vault_ref: input.secret_vault_ref.trim().to_owned(),
            scim_bearer_vault_ref: input.scim_bearer_vault_ref,
            created_at: Utc::now(),
        };
        self.repo.create_idp(record).await
    }

    /// Lists configured upstream IdPs for a tenant.
    pub async fn list_idps(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<IdentityProviderRecord>, u64), KernelError> {
        self.repo
            .list_idps(tenant_id, page.max(1), limit.clamp(1, 100))
            .await
    }

    /// Explicitly links an already-authenticated principal to an upstream `(idp_id, issuer, immutable_sub)`.
    pub async fn link_existing_principal_explicitly(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
        principal_id: PrincipalId,
        issuer: &str,
        immutable_sub: &str,
        external_email: Option<String>,
    ) -> Result<LinkedIdentityRecord, KernelError> {
        let now = Utc::now();
        let rec = LinkedIdentityRecord {
            id: Uuid::now_v7(),
            tenant_id,
            idp_id,
            principal_id,
            issuer: issuer.trim().to_owned(),
            immutable_sub: immutable_sub.trim().to_owned(),
            scim_external_id: None,
            external_username: None,
            external_email,
            external_display_name: None,
            provisioning_source: ProvisioningSource::ExplicitLink.as_str().to_owned(),
            active: true,
            last_authenticated_at: Some(now),
            deprovisioned_at: None,
            created_at: now,
        };
        self.repo
            .save_linked_identity(rec, serde_json::json!({"linked_via": "explicit_link"}))
            .await
    }

    /// Exchanges an upstream OIDC PKCE code or AD LDAPS `:636` assertion without holding PG16 connections
    /// across network I/O and strictly enforcing Anti-Auto-Merge (`AD-07`).
    pub async fn exchange_federated_assertion(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
        input: FederatedExchangeInput,
    ) -> Result<FederatedAuthOutcome, KernelError> {
        // Phase 1: Fast read of IdP config, immediately releasing any DB connection.
        let idp = self.repo.get_idp(tenant_id, idp_id).await?.ok_or_else(|| {
            KernelError::NotFound("upstream identity provider not found".to_owned())
        })?;
        if !idp.enabled {
            return Err(KernelError::Forbidden(
                "upstream identity provider is disabled".to_owned(),
            ));
        }

        // Phase 2: External I/O verification strictly outside any DB transaction.
        let verified = self.verifier.verify_upstream(&idp, &input).await?;
        validate_upstream_subject_claims(&idp, &verified)?;

        let now = Utc::now();
        // Phase 3: Short DB lookup by canonical immutable key `(tenant_id, idp_id, issuer, immutable_sub)`.
        if let Some(existing_link) = self
            .repo
            .find_linked_identity_by_subject(
                tenant_id,
                idp.id,
                &verified.issuer,
                &verified.immutable_sub,
            )
            .await?
        {
            if !existing_link.active {
                return Err(KernelError::Locked(
                    "federated identity has been offboarded via SCIM 2.0".to_owned(),
                ));
            }
            let (email, display_name, principal_active) = self
                .directory
                .get_principal_profile(tenant_id, existing_link.principal_id)
                .await?
                .ok_or_else(|| KernelError::NotFound("linked principal not found".to_owned()))?;
            if !principal_active {
                return Err(KernelError::Locked(
                    "principal account is locked or offboarded".to_owned(),
                ));
            }
            self.repo
                .touch_linked_identity_auth(tenant_id, existing_link.id, now)
                .await?;
            return Ok(FederatedAuthOutcome {
                tenant_id,
                idp_id: idp.id,
                principal_id: existing_link.principal_id,
                linked_identity_id: existing_link.id,
                email,
                display_name,
                amr: vec!["fed".to_owned(), idp.provider_kind.as_str().to_owned()],
                newly_provisioned: false,
            });
        }

        // Phase 4: Unlinked immutable subject. Check email collision — NEVER auto-merge!
        let email = verified
            .email
            .clone()
            .unwrap_or_else(|| format!("{}@federated.local", verified.immutable_sub));
        let email_norm = email.trim().to_ascii_lowercase();
        if self
            .directory
            .find_principal_by_email(tenant_id, &email_norm)
            .await?
            .is_some()
        {
            return Err(KernelError::Conflict(
                "EMAIL_COLLISION_EXPLICIT_LINK_REQUIRED: existing principal with this email will never be auto-merged (AD-07)".to_owned(),
            ));
        }

        let principal_id = self
            .directory
            .provision_federated_principal(tenant_id, &email_norm, verified.display_name.as_deref())
            .await?;
        let link = LinkedIdentityRecord {
            id: Uuid::now_v7(),
            tenant_id,
            idp_id: idp.id,
            principal_id,
            issuer: verified.issuer.trim().to_owned(),
            immutable_sub: verified.immutable_sub.trim().to_owned(),
            scim_external_id: None,
            external_username: verified.username,
            external_email: Some(email_norm.clone()),
            external_display_name: verified.display_name.clone(),
            provisioning_source: ProvisioningSource::FederationJit.as_str().to_owned(),
            active: true,
            last_authenticated_at: Some(now),
            deprovisioned_at: None,
            created_at: now,
        };
        let saved = self
            .repo
            .save_linked_identity(link, verified.raw_claims)
            .await?;
        Ok(FederatedAuthOutcome {
            tenant_id,
            idp_id: idp.id,
            principal_id,
            linked_identity_id: saved.id,
            email: email_norm,
            display_name: verified.display_name,
            amr: vec!["fed".to_owned(), idp.provider_kind.as_str().to_owned()],
            newly_provisioned: true,
        })
    }
}

fn validate_upstream_subject_claims(
    idp: &IdentityProviderRecord,
    verified: &UpstreamVerifiedSubject,
) -> Result<(), KernelError> {
    if verified.issuer.trim().len() < 3 || verified.immutable_sub.trim().is_empty() {
        return Err(KernelError::Unauthorized(
            "upstream assertion missing issuer or immutable subject claim".to_owned(),
        ));
    }
    if idp.require_email_verified && verified.email.is_some() && !verified.email_verified {
        return Err(KernelError::Unauthorized(
            "upstream email_verified=true is required by IdP policy".to_owned(),
        ));
    }
    if idp.provider_kind == ProviderKind::GoogleOidc {
        let expected_hd = idp.hosted_domain.as_deref().unwrap_or_default();
        let actual_hd = verified.hosted_domain.as_deref().unwrap_or_default();
        if !verified.email_verified || !actual_hd.eq_ignore_ascii_case(expected_hd) {
            return Err(KernelError::Forbidden(
                "Google Workspace hosted_domain (hd) or email_verified mismatch".to_owned(),
            ));
        }
    }
    if idp.provider_kind == ProviderKind::GithubOidc && !idp.allowed_github_orgs.is_empty() {
        let org_ok = verified.github_orgs.iter().any(|org| {
            idp.allowed_github_orgs
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(org))
        });
        if !org_ok {
            return Err(KernelError::Forbidden(
                "GitHub user is not a member of allowed_github_orgs".to_owned(),
            ));
        }
    }
    Ok(())
}
