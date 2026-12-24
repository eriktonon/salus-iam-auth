use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Supported upstream Identity Provider kinds (`AD-07` & `V5__federation_idps_and_scim.sql`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    EntraOidcScim,
    AdLdaps,
    GithubOidc,
    GoogleOidc,
    GenericOidc,
}

impl ProviderKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntraOidcScim => "entra_oidc_scim",
            Self::AdLdaps => "ad_ldaps",
            Self::GithubOidc => "github_oidc",
            Self::GoogleOidc => "google_oidc",
            Self::GenericOidc => "generic_oidc",
        }
    }

    #[must_use]
    pub const fn default_immutable_claim(self) -> &'static str {
        match self {
            Self::EntraOidcScim => "oid",
            Self::AdLdaps => "objectGUID",
            Self::GithubOidc => "id",
            Self::GoogleOidc | Self::GenericOidc => "sub",
        }
    }

    /// Parses a provider kind string.
    ///
    /// # Errors
    /// Returns `KernelError::Validation` on unknown kind.
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "entra_oidc_scim" => Ok(Self::EntraOidcScim),
            "ad_ldaps" => Ok(Self::AdLdaps),
            "github_oidc" => Ok(Self::GithubOidc),
            "google_oidc" => Ok(Self::GoogleOidc),
            "generic_oidc" => Ok(Self::GenericOidc),
            _ => Err(KernelError::validation(format!(
                "unsupported provider_kind: {raw}"
            ))),
        }
    }
}

/// Source of a federated identity binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisioningSource {
    FederationJit,
    ScimV2,
    ExplicitLink,
}

impl ProvisioningSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FederationJit => "federation_jit",
            Self::ScimV2 => "scim_v2",
            Self::ExplicitLink => "explicit_link",
        }
    }
}

/// Input to create an upstream OIDC / LDAPS `:636` / SCIM Identity Provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateIdentityProviderInput {
    pub tenant_id: TenantId,
    pub provider_kind: ProviderKind,
    pub name: String,
    pub enabled: bool,
    pub issuer_or_ldaps_url: String,
    pub client_id_or_bind_dn: String,
    pub base_dn: Option<String>,
    pub ldap_user_filter_template: Option<String>,
    pub hosted_domain: Option<String>,
    pub require_email_verified: bool,
    pub allowed_github_orgs: Vec<String>,
    pub scopes: Vec<String>,
    pub pkce_s256_required: bool,
    pub immutable_subject_claim: Option<String>,
    pub auto_merge_by_email: bool,
    pub secret_vault_ref: String,
    pub scim_bearer_vault_ref: Option<String>,
    pub tls_ca_bundle_vault_ref: Option<String>,
}

impl CreateIdentityProviderInput {
    /// Validates all `AD-07` & `V5` constraints, strictly rejecting `auto_merge_by_email = true`.
    ///
    /// # Errors
    /// Returns `KernelError::Unprocessable` (`422`) or `KernelError::Validation` (`400`).
    pub fn validate(&self) -> Result<String, KernelError> {
        if self.auto_merge_by_email {
            return Err(KernelError::unprocessable_code(
                "AUTO_MERGE_FORBIDDEN",
                "auto_merge_by_email is strictly prohibited (AD-07)",
                None,
            ));
        }
        let trimmed_name = self.name.trim();
        if !(2..=80).contains(&trimmed_name.len()) {
            return Err(KernelError::validation(
                "IdP name must be between 2 and 80 characters",
            ));
        }
        if self.secret_vault_ref.trim().len() < 8 {
            return Err(KernelError::validation(
                "secret_vault_ref must reference a Vault secret (>= 8 chars)",
            ));
        }
        let claim = self
            .immutable_subject_claim
            .as_deref()
            .unwrap_or_else(|| self.provider_kind.default_immutable_claim());
        if claim != self.provider_kind.default_immutable_claim()
            && !matches!(claim, "oid" | "objectGUID" | "id" | "sub")
        {
            return Err(KernelError::Unprocessable(format!(
                "invalid immutable_subject_claim '{claim}' for {:?}",
                self.provider_kind
            )));
        }
        match self.provider_kind {
            ProviderKind::AdLdaps => {
                if !self.issuer_or_ldaps_url.starts_with("ldaps://") {
                    return Err(KernelError::Unprocessable(
                        "AD LDAPS connector must use encrypted ldaps:// (:636) URL".to_owned(),
                    ));
                }
                if self.base_dn.as_deref().map_or(0, |d| d.trim().len()) < 3 {
                    return Err(KernelError::validation(
                        "AD LDAPS connector requires non-empty base_dn",
                    ));
                }
            }
            ProviderKind::GoogleOidc => {
                if !self.pkce_s256_required || !self.require_email_verified {
                    return Err(KernelError::Unprocessable(
                        "Google OIDC requires pkce_s256_required=true and require_email_verified=true".to_owned(),
                    ));
                }
                if self.hosted_domain.as_deref().map_or(0, |d| d.trim().len()) < 3 {
                    return Err(KernelError::Unprocessable(
                        "Google Workspace OIDC requires hosted_domain (hd) restriction".to_owned(),
                    ));
                }
            }
            _ => {
                if !self.pkce_s256_required {
                    return Err(KernelError::Unprocessable(
                        "OIDC federation requires pkce_s256_required=true".to_owned(),
                    ));
                }
            }
        }
        Ok(claim.to_owned())
    }
}

/// Persisted upstream Identity Provider (`federation.identity_providers`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityProviderRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub provider_kind: ProviderKind,
    pub name: String,
    pub enabled: bool,
    pub issuer_or_ldaps_url: String,
    pub client_id_or_bind_dn: String,
    pub base_dn: Option<String>,
    pub ldap_user_filter_template: Option<String>,
    pub hosted_domain: Option<String>,
    pub require_email_verified: bool,
    pub allowed_github_orgs: Vec<String>,
    pub scopes: Vec<String>,
    pub pkce_s256_required: bool,
    pub immutable_subject_claim: String,
    pub auto_merge_by_email: bool,
    pub secret_vault_ref: String,
    pub scim_bearer_vault_ref: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Persisted immutable federated subject binding (`federation.linked_identities`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkedIdentityRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub idp_id: Uuid,
    pub principal_id: PrincipalId,
    pub issuer: String,
    pub immutable_sub: String,
    pub scim_external_id: Option<String>,
    pub external_username: Option<String>,
    pub external_email: Option<String>,
    pub external_display_name: Option<String>,
    pub provisioning_source: String,
    pub active: bool,
    pub last_authenticated_at: Option<DateTime<Utc>>,
    pub deprovisioned_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Request payload for `POST /t/{slug}/federation/{idp_id}/exchange`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FederatedExchangeInput {
    pub authorization_code: Option<String>,
    pub code_verifier: Option<String>,
    pub redirect_uri: Option<String>,
    pub ldap_username: Option<String>,
    pub ldap_password: Option<String>,
}

/// Verified upstream subject returned by `UpstreamIdpVerifierPort` outside DB TX.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamVerifiedSubject {
    pub issuer: String,
    pub immutable_sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub hosted_domain: Option<String>,
    pub github_orgs: Vec<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub raw_claims: serde_json::Value,
}

/// Outcome of a successful federated exchange ready for Phantom session issuance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedAuthOutcome {
    pub tenant_id: TenantId,
    pub idp_id: Uuid,
    pub principal_id: PrincipalId,
    pub linked_identity_id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub amr: Vec<String>,
    pub newly_provisioned: bool,
}
