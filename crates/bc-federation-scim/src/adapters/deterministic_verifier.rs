use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use kernel_types::KernelError;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::domain::ldap_escape::{build_safe_ldap_user_filter, escape_ldap_dn_value};
use crate::domain::models::{
    FederatedExchangeInput, IdentityProviderRecord, ProviderKind, UpstreamVerifiedSubject,
};
use crate::domain::ports::UpstreamIdpVerifierPort;

/// Pre-registered upstream OIDC or LDAPS `:636` assertion entry for deterministic testing & local simulation.
#[derive(Debug, Clone)]
pub struct SimulatedUpstreamAssertion {
    pub idp_id: Uuid,
    pub lookup_key: String,
    pub expected_secret_or_verifier: String,
    pub subject: UpstreamVerifiedSubject,
}

/// Deterministic `UpstreamIdpVerifierPort` adapter executing with zero `PgPool` dependency
/// and enforcing PKCE `code_verifier` and RFC 4514/4515 LDAP escaping on AD LDAPS `:636` exchanges.
#[derive(Default)]
pub struct DeterministicUpstreamVerifier {
    assertions: RwLock<HashMap<(Uuid, String), SimulatedUpstreamAssertion>>,
    last_ldap_filters: RwLock<Vec<(String, String)>>,
}

impl DeterministicUpstreamVerifier {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an expected upstream OIDC authorization code or LDAPS username/password entry.
    ///
    /// # Errors
    /// Returns `KernelError::Internal` if the internal lock is poisoned.
    pub fn register_assertion(&self, entry: SimulatedUpstreamAssertion) -> Result<(), KernelError> {
        let mut g = self
            .assertions
            .write()
            .map_err(|_| KernelError::Internal("upstream verifier lock poisoned".to_owned()))?;
        g.insert((entry.idp_id, entry.lookup_key.clone()), entry);
        Ok(())
    }

    /// Returns recorded `(escaped_dn_rdn, escaped_filter)` tuples built during LDAPS exchanges.
    pub fn recorded_ldap_queries(&self) -> Result<Vec<(String, String)>, KernelError> {
        let g = self
            .last_ldap_filters
            .read()
            .map_err(|_| KernelError::Internal("ldap query log lock poisoned".to_owned()))?;
        Ok(g.clone())
    }
}

#[async_trait]
impl UpstreamIdpVerifierPort for DeterministicUpstreamVerifier {
    async fn verify_upstream(
        &self,
        idp: &IdentityProviderRecord,
        input: &FederatedExchangeInput,
    ) -> Result<UpstreamVerifiedSubject, KernelError> {
        if idp.provider_kind == ProviderKind::AdLdaps {
            let username = input
                .ldap_username
                .as_deref()
                .ok_or_else(|| KernelError::validation("AD LDAPS requires ldap_username"))?;
            let password = input
                .ldap_password
                .as_deref()
                .ok_or_else(|| KernelError::validation("AD LDAPS requires ldap_password"))?;
            let template = idp
                .ldap_user_filter_template
                .as_deref()
                .unwrap_or("(&(objectClass=user)(sAMAccountName={username}))");
            let safe_filter = build_safe_ldap_user_filter(template, username)?;
            let safe_rdn = format!(
                "CN={},{}",
                escape_ldap_dn_value(username),
                idp.base_dn.as_deref().unwrap_or("DC=local")
            );
            {
                let mut log = self.last_ldap_filters.write().map_err(|_| {
                    KernelError::Internal("ldap query log lock poisoned".to_owned())
                })?;
                log.push((safe_rdn, safe_filter));
            }
            let entry = {
                let g = self.assertions.read().map_err(|_| {
                    KernelError::Internal("upstream verifier lock poisoned".to_owned())
                })?;
                g.get(&(idp.id, username.to_owned())).cloned()
            }
            .ok_or_else(|| KernelError::Unauthorized("LDAPS bind failed".to_owned()))?;
            if entry
                .expected_secret_or_verifier
                .as_bytes()
                .ct_eq(password.as_bytes())
                .unwrap_u8()
                != 1
            {
                return Err(KernelError::Unauthorized("LDAPS bind failed".to_owned()));
            }
            return Ok(entry.subject);
        }

        let code = input
            .authorization_code
            .as_deref()
            .ok_or_else(|| KernelError::validation("OIDC exchange requires authorization_code"))?;
        let verifier = input.code_verifier.as_deref().ok_or_else(|| {
            KernelError::Unprocessable("OIDC exchange requires PKCE code_verifier".to_owned())
        })?;
        if verifier.len() < 43 {
            return Err(KernelError::Unprocessable(
                "PKCE code_verifier must be >= 43 characters".to_owned(),
            ));
        }
        let entry = {
            let g = self
                .assertions
                .read()
                .map_err(|_| KernelError::Internal("upstream verifier lock poisoned".to_owned()))?;
            g.get(&(idp.id, code.to_owned())).cloned()
        }
        .ok_or_else(|| {
            KernelError::Unauthorized("invalid upstream authorization_code".to_owned())
        })?;
        if entry
            .expected_secret_or_verifier
            .as_bytes()
            .ct_eq(verifier.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(KernelError::Unauthorized(
                "invalid upstream PKCE code_verifier".to_owned(),
            ));
        }
        Ok(entry.subject)
    }
}
