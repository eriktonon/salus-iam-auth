use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::models::{
    FederatedExchangeInput, IdentityProviderRecord, LinkedIdentityRecord, UpstreamVerifiedSubject,
};
use crate::domain::scim_models::{ScimGroupResource, ScimTokenRecord};

/// Summary returned by the Composition Root bridge when SCIM offboarding revokes sessions/tokens/tuples.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OffboardBridgeSummary {
    pub revoked_artifacts: u64,
    pub removed_tuples: u64,
}

/// Driven port verifying upstream OIDC PKCE assertions or AD LDAPS `:636` credentials
/// strictly OUTSIDE any `sqlx` transaction.
#[async_trait]
pub trait UpstreamIdpVerifierPort: Send + Sync {
    async fn verify_upstream(
        &self,
        idp: &IdentityProviderRecord,
        input: &FederatedExchangeInput,
    ) -> Result<UpstreamVerifiedSubject, KernelError>;
}

/// Driven port bridged in the Composition Root (`iam-server`) to lookup/provision principals
/// and execute atomic multi-BC session/token/tuple offboarding without `bc -> bc` crate coupling.
#[async_trait]
pub trait PrincipalDirectoryBridgePort: Send + Sync {
    /// Looks up an existing principal by normalized email within `tenant_id` (to enforce anti-auto-merge).
    async fn find_principal_by_email(
        &self,
        tenant_id: TenantId,
        email_normalized: &str,
    ) -> Result<Option<PrincipalId>, KernelError>;

    /// Looks up a principal summary `(email, display_name, active)` by `PrincipalId`.
    async fn get_principal_profile(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<(String, Option<String>, bool)>, KernelError>;

    /// Creates a passwordless federated/SCIM principal inside `authn.principals`.
    async fn provision_federated_principal(
        &self,
        tenant_id: TenantId,
        email: &str,
        display_name: Option<&str>,
    ) -> Result<PrincipalId, KernelError>;

    /// Atomically marks principal `offboarded`, kills all Phantom sessions, Refresh families, JTIs,
    /// and deletes subject tuples (`AD-07`).
    async fn offboard_principal_atomically(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        reason: &str,
        correlation_id: CorrelationId,
    ) -> Result<OffboardBridgeSummary, KernelError>;
}

/// Repository port for `federation` schema (`V5__federation_idps_and_scim.sql`).
#[async_trait]
pub trait FederationRepository: Send + Sync {
    async fn create_idp(
        &self,
        idp: IdentityProviderRecord,
    ) -> Result<IdentityProviderRecord, KernelError>;

    async fn get_idp(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
    ) -> Result<Option<IdentityProviderRecord>, KernelError>;

    async fn list_idps(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<IdentityProviderRecord>, u64), KernelError>;

    async fn find_linked_identity_by_subject(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
        issuer: &str,
        immutable_sub: &str,
    ) -> Result<Option<LinkedIdentityRecord>, KernelError>;

    async fn find_linked_identity_by_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<LinkedIdentityRecord>, KernelError>;

    async fn list_linked_identities(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<LinkedIdentityRecord>, u64), KernelError>;

    async fn save_linked_identity(
        &self,
        record: LinkedIdentityRecord,
        raw_claims: serde_json::Value,
    ) -> Result<LinkedIdentityRecord, KernelError>;

    async fn touch_linked_identity_auth(
        &self,
        tenant_id: TenantId,
        link_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError>;

    async fn deactivate_linked_identities_for_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<u64, KernelError>;

    async fn store_scim_token(&self, token: ScimTokenRecord) -> Result<(), KernelError>;

    async fn find_active_scim_token(
        &self,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ScimTokenRecord>, KernelError>;

    async fn save_scim_group(
        &self,
        tenant_id: TenantId,
        idp_id: Option<Uuid>,
        group: ScimGroupResource,
    ) -> Result<ScimGroupResource, KernelError>;

    async fn get_scim_group(
        &self,
        tenant_id: TenantId,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupResource>, KernelError>;

    async fn list_scim_groups(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<ScimGroupResource>, u64), KernelError>;

    async fn delete_scim_group(
        &self,
        tenant_id: TenantId,
        group_id: Uuid,
    ) -> Result<bool, KernelError>;
}
