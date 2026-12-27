use chrono::{DateTime, Utc};
use kernel_pqc::JwtConfirmationClaim;
use kernel_types::{PrincipalId, SessionId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientContext {
    pub tenant_id: TenantId,
    pub tenant_slug: String,
    pub issuer_url: String,
    pub client_id: String,
    pub is_confidential: bool,
    pub redirect_uris: Vec<String>,
    pub allowed_grant_types: Vec<String>,
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
    pub access_token_ttl_seconds: i64,
    pub refresh_token_ttl_seconds: i64,
    pub require_pqc_token_exchange: bool,
    #[serde(default)]
    pub require_dpop: bool,
    #[serde(default = "default_true")]
    pub first_party_skip_consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParRequestInput {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParRequestRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub client_id: String,
    pub request_uri: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    pub state: Option<String>,
    pub oidc_nonce: Option<String>,
    pub code_challenge_s256: String,
    pub code_challenge_method: String,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    pub expires_at: DateTime<Utc>,
}

pub type ParRecord = ParRequestRecord;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParCreatedOutput {
    pub request_uri: String,
    pub expires_in: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeCodeInput {
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub session_id: Option<SessionId>,
    pub amr: Vec<String>,
    pub client_id: String,
    pub request_uri: Option<String>,
    pub response_type: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub oidc_nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizeCodeIssued {
    pub code: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub expires_in: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCodeRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub session_id: Option<SessionId>,
    pub client_id: String,
    pub code_sha256: String,
    pub redirect_uri: String,
    pub scope: String,
    pub oidc_nonce: Option<String>,
    pub amr: Vec<String>,
    pub code_challenge_s256: String,
    pub code_challenge_method: String,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    pub expires_at: DateTime<Utc>,
}

pub type AuthCodeRecord = AuthorizationCodeRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub session_id: Option<SessionId>,
    pub family_id: Uuid,
    pub parent_token_id: Option<Uuid>,
    pub client_id: String,
    pub token_sha256: String,
    pub scope: String,
    pub amr: Vec<String>,
    pub rotation_generation: i32,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RotateRefreshInput {
    pub tenant_id: TenantId,
    pub client_id: String,
    pub presented_token_sha256: String,
    pub presented_dpop_jkt: Option<String>,
    pub require_dpop: bool,
    pub new_token_id: Uuid,
    pub new_token_sha256: String,
    pub ttl_seconds: i64,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum RefreshRotationOutcome {
    Rotated(RefreshTokenRecord),
    ReuseDetectedFamilyKilled {
        family_id: Uuid,
        principal_id: PrincipalId,
        revoked_count: u64,
    },
    DpopMismatch,
    NotFoundOrExpired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenFormat {
    PhantomOpaque,
    OidcEddsa,
    HybridPqcMldsa65,
}

impl TokenFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PhantomOpaque => "phantom_opaque",
            Self::OidcEddsa => "oidc_eddsa",
            Self::HybridPqcMldsa65 => "hybrid_pqc_mldsa65",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenGrantInput {
    pub grant_type: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub requested_token_type: Option<String>,
    pub audience: Option<String>,
    pub scope: Option<String>,
    pub ttl_seconds: Option<i64>,
    pub delegation_id: Option<Uuid>,
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenIssuedOutput {
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
    pub token_type: String,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suite_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntrospectionOutput {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<TenantId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suite_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<JwtConfirmationClaim>,
}

impl IntrospectionOutput {
    #[must_use]
    pub const fn inactive() -> Self {
        Self {
            active: false,
            token_format: None,
            sub: None,
            tenant_id: None,
            scope: None,
            amr: Vec::new(),
            exp: None,
            suite_id: None,
            artifact_sha256: None,
            cnf: None,
        }
    }
}

/// Remembered per-principal OIDC scope consent grant (`authn.oidc_consents`, `V9` / `AD-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcConsentRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub client_id: String,
    pub granted_scopes: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
