use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_pqc::{HybridSigner, PqcJwksDocument, StandardJwksDocument};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use uuid::Uuid;

use crate::domain::models::{
    AuthenticatedPrincipalView, NewPasskeyCredential, NewPhantomSession, NewPrincipalInput,
    OidcPrincipalClaims, PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord,
    PrincipalStatus,
};
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, OAuthClientContext, OidcConsentRecord, ParRequestRecord,
    RefreshRotationOutcome, RefreshTokenRecord, RotateRefreshInput, TokenFormat,
};

/// Hexagonal persistence port for `schema: authn` (`sovereign-iam-api-contract.md` §4, `V4`, `V9`).
#[async_trait]
pub trait AuthnRepository: Send + Sync {
    async fn create_principal(
        &self,
        input: NewPrincipalInput,
    ) -> Result<PrincipalRecord, KernelError>;

    async fn find_principal_with_hash(
        &self,
        tenant_id: TenantId,
        email_normalized: &str,
    ) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError>;

    async fn find_principal_by_id(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<PrincipalRecord>, KernelError>;

    async fn list_principals(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<(Vec<PrincipalRecord>, u64), KernelError>;

    async fn update_principal_admin(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        display_name: Option<String>,
        status: Option<PrincipalStatus>,
        password_argon2id_hash: Option<String>,
    ) -> Result<PrincipalRecord, KernelError>;

    async fn record_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        max_attempts: i16,
        lockout_seconds: i64,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError>;

    async fn reset_failed_login(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError>;

    /// Atomically claims a monotonic RFC 6238 30s TOTP step (`authn.principals.totp_last_used_step`, `V9` / `F-15`).
    async fn try_claim_totp_step(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        step: i64,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError>;

    /// Configures or disables TOTP MFA secret seed for a principal.
    async fn configure_principal_totp(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        encrypted_seed: Option<Vec<u8>>,
    ) -> Result<(), KernelError>;

    async fn create_phantom_session(
        &self,
        input: NewPhantomSession,
    ) -> Result<PhantomSessionRecord, KernelError>;

    async fn find_active_session_by_hash(
        &self,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthenticatedPrincipalView>, KernelError>;

    async fn revoke_session(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), KernelError>;

    async fn save_webauthn_credential(
        &self,
        cred: NewPasskeyCredential,
    ) -> Result<PasskeyCredentialRecord, KernelError>;

    async fn list_webauthn_credentials(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Vec<PasskeyCredentialRecord>, KernelError>;

    async fn find_webauthn_credential_by_b64u(
        &self,
        tenant_id: TenantId,
        credential_id_b64u: &str,
    ) -> Result<Option<PasskeyCredentialRecord>, KernelError>;

    async fn update_webauthn_sign_count(
        &self,
        tenant_id: TenantId,
        credential_id: &[u8],
        new_count: u32,
    ) -> Result<(), KernelError>;

    async fn store_par_request(&self, par: ParRequestRecord) -> Result<(), KernelError>;

    async fn consume_par_request(
        &self,
        tenant_id: TenantId,
        request_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ParRequestRecord>, KernelError>;

    async fn store_auth_code(&self, code: AuthorizationCodeRecord) -> Result<(), KernelError>;

    async fn consume_auth_code(
        &self,
        tenant_id: TenantId,
        code_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AuthorizationCodeRecord>, KernelError>;

    async fn store_refresh_token(&self, token: RefreshTokenRecord) -> Result<(), KernelError>;

    /// If `consumed_at.is_some()`, atomically kills the entire `family_id` + associated Phantom session!
    async fn rotate_refresh_token(
        &self,
        input: RotateRefreshInput,
    ) -> Result<RefreshRotationOutcome, KernelError>;

    async fn revoke_refresh_token_by_hash(
        &self,
        tenant_id: TenantId,
        token_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, KernelError>;

    async fn revoke_jti(
        &self,
        tenant_id: TenantId,
        jti: Uuid,
        principal_id: Option<PrincipalId>,
        format: TokenFormat,
        reason: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), KernelError>;

    async fn is_jti_revoked(&self, tenant_id: TenantId, jti: Uuid) -> Result<bool, KernelError>;

    async fn revoke_all_for_principal(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        reason: &str,
    ) -> Result<u64, KernelError>;

    async fn get_oidc_consent(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        client_id: &str,
    ) -> Result<Option<OidcConsentRecord>, KernelError>;

    async fn upsert_oidc_consent(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        client_id: &str,
        granted_scopes: &str,
    ) -> Result<OidcConsentRecord, KernelError>;
}

/// Driven port bridged in `iam-server` so `bc-authn-oidc` never imports `bc-tenants` (`AD-01`).
#[async_trait]
pub trait TenantOAuthContextPort: Send + Sync {
    async fn resolve_client_and_verify_secret(
        &self,
        tenant_slug: &str,
        client_id: &str,
        client_secret: Option<&str>,
    ) -> Result<OAuthClientContext, KernelError>;

    async fn resolve_client_metadata(
        &self,
        tenant_slug: &str,
        client_id: &str,
    ) -> Result<OAuthClientContext, KernelError> {
        self.resolve_client_and_verify_secret(tenant_slug, client_id, None)
            .await
    }

    async fn resolve_tenant_issuer_and_id(
        &self,
        tenant_slug: &str,
    ) -> Result<(TenantId, String, i64), KernelError>;

    async fn load_active_hybrid_signer(
        &self,
        tenant_id: TenantId,
    ) -> Result<Arc<HybridSigner>, KernelError>;

    async fn load_verifying_jwks(
        &self,
        tenant_id: TenantId,
    ) -> Result<(StandardJwksDocument, PqcJwksDocument), KernelError>;

    async fn resolve_principal_oidc_claims(
        &self,
        _tenant_id: TenantId,
        _principal_id: PrincipalId,
        _scope: &str,
    ) -> Result<OidcPrincipalClaims, KernelError> {
        Ok(OidcPrincipalClaims::default())
    }
}
