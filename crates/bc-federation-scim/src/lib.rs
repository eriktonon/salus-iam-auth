#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Upstream Federation Broker (Entra ID, AD LDAPS `:636`, GitHub, Google Workspace, Generic OIDC)
//! with strict anti-auto-merge invariants (`AD-07`) and SCIM 2.0 atomic offboarding.

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::deterministic_verifier::{
    DeterministicUpstreamVerifier, SimulatedUpstreamAssertion,
};
pub use adapters::memory_repo::InMemoryFederationRepository;
pub use adapters::pg_repo::PostgresFederationRepository;
pub use application::federation_service::FederationService;
pub use application::scim_service::ScimProvisioningService;
pub use domain::ldap_escape::{
    build_safe_ldap_user_filter, escape_ldap_dn_value, escape_ldap_filter_value,
};
pub use domain::models::{
    CreateIdentityProviderInput, FederatedAuthOutcome, FederatedExchangeInput,
    IdentityProviderRecord, LinkedIdentityRecord, ProviderKind, ProvisioningSource,
    UpstreamVerifiedSubject,
};
pub use domain::ports::{
    FederationRepository, OffboardBridgeSummary, PrincipalDirectoryBridgePort,
    UpstreamIdpVerifierPort,
};
pub use domain::scim_models::{
    IssuedScimBearerToken, SCIM_CORE_GROUP_SCHEMA, SCIM_CORE_USER_SCHEMA,
    SCIM_LIST_RESPONSE_SCHEMA, SCIM_PATCH_OP_SCHEMA, ScimGroupMemberDto, ScimGroupResource,
    ScimListResponse, ScimPatchOp, ScimPatchRequest, ScimTokenRecord, ScimUserResource,
};
