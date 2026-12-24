use chrono::{DateTime, Utc};
use kernel_pqc::{PqcCompositeJwk, StandardOidcJwk, SuiteStatus};
use kernel_types::{AppId, CorrelationId, KernelError, TenantId, validate_tenant_slug};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const ALLOWED_OAUTH21_GRANTS: &[&str] = &[
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantBotDefenseMode {
    SovereignLanOffline,
    AdaptiveWanTier2Fallback,
    StrictWanFailClosed,
}

impl TenantBotDefenseMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SovereignLanOffline => "sovereign_lan_offline",
            Self::AdaptiveWanTier2Fallback => "adaptive_wan_tier2_fallback",
            Self::StrictWanFailClosed => "strict_wan_fail_closed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "sovereign_lan_offline" => Ok(Self::SovereignLanOffline),
            "adaptive_wan_tier2_fallback" => Ok(Self::AdaptiveWanTier2Fallback),
            "strict_wan_fail_closed" => Ok(Self::StrictWanFailClosed),
            _ => Err(KernelError::validation_field(
                "bot_defense_mode",
                "invalid bot_defense_mode",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    PublicSpaMobile,
    ConfidentialWeb,
    S2sPqcService,
}

impl AppKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicSpaMobile => "public_spa_mobile",
            Self::ConfidentialWeb => "confidential_web",
            Self::S2sPqcService => "s2s_pqc_service",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "public_spa_mobile" => Ok(Self::PublicSpaMobile),
            "confidential_web" => Ok(Self::ConfidentialWeb),
            "s2s_pqc_service" => Ok(Self::S2sPqcService),
            _ => Err(KernelError::validation_field(
                "app_kind",
                "invalid app_kind",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    pub id: TenantId,
    pub slug: String,
    pub org_name: String,
    pub display_name: String,
    pub status: String,
    pub is_root_tenant: bool,
    pub allow_self_registration: bool,
    pub session_ttl_seconds: i32,
    pub access_token_ttl_seconds: i32,
    pub refresh_token_ttl_seconds: i32,
    pub mfa_policy: String,
    pub bot_defense_mode: TenantBotDefenseMode,
    pub key_grace_window_seconds: i32,
    pub active_key_id: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SealedSigningKeyRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub kid: String,
    pub key_purpose: String,
    pub suite_id: String,
    pub kem_envelope_suite: String,
    pub status: SuiteStatus,
    pub ed25519_pub_b64u: Option<String>,
    pub mldsa65_pub_b64u: Option<String>,
    pub slh_dsa_pub_b64u: Option<String>,
    pub public_jwk_classical: Option<StandardOidcJwk>,
    pub public_jwk_pqc: PqcCompositeJwk,
    pub vault_kek_ref: String,
    pub kem_encapsulated_key: Vec<u8>,
    pub aes_gcm_nonce: [u8; 12],
    pub encrypted_private_material: Vec<u8>,
    pub aad_fingerprint_sha256: String,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyMeta {
    pub tenant_id: TenantId,
    pub kid: String,
    pub key_purpose: String,
    pub suite_id: String,
    pub status: SuiteStatus,
    pub public_jwk_classical: Option<StandardOidcJwk>,
    pub public_jwk_pqc: PqcCompositeJwk,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewTenantWithKeys {
    pub id: TenantId,
    pub slug: String,
    pub org_name: String,
    pub display_name: String,
    pub is_root_tenant: bool,
    pub allow_self_registration: bool,
    pub session_ttl_seconds: i32,
    pub bot_defense_mode: TenantBotDefenseMode,
    pub key_grace_window_seconds: i32,
    pub initial_keys: Vec<SealedSigningKeyRecord>,
}

impl NewTenantWithKeys {
    pub fn validate(&self) -> Result<(), KernelError> {
        validate_tenant_slug(&self.slug)?;
        if !(2..=120).contains(&self.org_name.trim().len()) {
            return Err(KernelError::validation_field(
                "org_name",
                "must be 2..=120 chars",
            ));
        }
        if !(2..=120).contains(&self.display_name.trim().len()) {
            return Err(KernelError::validation_field(
                "display_name",
                "must be 2..=120 chars",
            ));
        }
        if !(300..=86_400).contains(&self.session_ttl_seconds) {
            return Err(KernelError::validation_field(
                "session_ttl_seconds",
                "must be between 300 and 86400",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct NewClientApp {
    pub id: AppId,
    pub tenant_id: TenantId,
    pub client_id: String,
    pub name: String,
    pub app_kind: AppKind,
    pub client_secret_hash: Option<String>,
    pub client_secret_vault_ref: Option<String>,
    pub pkce_required: bool,
    pub pkce_challenge_method: String,
    pub redirect_uris: Vec<String>,
    pub allowed_grant_types: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub access_token_ttl_seconds: i32,
    pub require_pqc_token_exchange: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAppRecord {
    pub id: AppId,
    pub tenant_id: TenantId,
    pub client_id: String,
    pub name: String,
    pub app_kind: AppKind,
    pub status: String,
    pub client_secret_hash: Option<String>,
    pub pkce_required: bool,
    pub pkce_challenge_method: String,
    pub redirect_uris: Vec<String>,
    pub allowed_grant_types: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub access_token_ttl_seconds: i32,
    pub require_pqc_token_exchange: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RotateTenantKeysInput {
    pub tenant_id: TenantId,
    pub key_purpose: String,
    pub grace_window_seconds: i32,
    pub replacement_next_key: SealedSigningKeyRecord,
    pub correlation_id: CorrelationId,
}

/// Enforces OAuth 2.1 strict PKCE `S256` and blocks legacy `implicit`/`password` grants (`AD-06`).
pub fn validate_new_client_app(app: &NewClientApp) -> Result<(), KernelError> {
    if !app.pkce_required || app.pkce_challenge_method != "S256" {
        return Err(KernelError::unprocessable_code(
            "PKCE_S256_MANDATORY",
            "OAuth 2.1 strictly mandates pkce_required=true and pkce_challenge_method=S256",
            None,
        ));
    }
    if !(2..=80).contains(&app.name.trim().len()) {
        return Err(KernelError::validation_field(
            "name",
            "must be 2..=80 chars",
        ));
    }
    if app.allowed_grant_types.is_empty() {
        return Err(KernelError::validation_field(
            "allowed_grant_types",
            "must contain at least one grant type",
        ));
    }
    for grant in &app.allowed_grant_types {
        if !ALLOWED_OAUTH21_GRANTS.contains(&grant.as_str()) {
            return Err(KernelError::unprocessable_code(
                "UNSUPPORTED_OAUTH21_GRANT",
                format!("legacy or unsupported grant_type '{grant}' forbidden under OAuth 2.1"),
                None,
            ));
        }
    }
    let uses_auth_code = app
        .allowed_grant_types
        .iter()
        .any(|g| g == "authorization_code");
    if uses_auth_code && app.redirect_uris.is_empty() {
        return Err(KernelError::validation_field(
            "redirect_uris",
            "authorization_code grant requires at least one registered redirect_uri",
        ));
    }
    for uri in &app.redirect_uris {
        let u = uri.trim();
        let valid_scheme = u.starts_with("https://")
            || u.starts_with("http://127.0.0.1")
            || u.starts_with("http://localhost")
            || u.starts_with("http://[::1]");
        if !valid_scheme || u.contains('#') {
            return Err(KernelError::validation_field(
                "redirect_uris",
                "redirect_uri must use https:// or RFC 8252 loopback http:// without fragments",
            ));
        }
    }
    match app.app_kind {
        AppKind::PublicSpaMobile if app.client_secret_hash.is_some() => {
            return Err(KernelError::validation_field(
                "client_secret",
                "public SPA/mobile clients must not store a static client_secret",
            ));
        }
        AppKind::ConfidentialWeb | AppKind::S2sPqcService
            if app.client_secret_hash.is_none() && app.client_secret_vault_ref.is_none() =>
        {
            return Err(KernelError::validation_field(
                "client_secret",
                "confidential and S2S apps require a hashed secret or VaultRef",
            ));
        }
        _ => {}
    }
    Ok(())
}
