use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Cookie name for 256-bit opaque Phantom Reference Sessions (`AD-04`, `<= 180 B` total `Set-Cookie`).
pub const PHANTOM_SESSION_COOKIE_NAME: &str = "sovereign_iam_sid";

#[must_use]
pub fn sha256_hex_digest(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Builds a `HttpOnly; [Secure;] SameSite=Lax` Phantom cookie header (`F-13`, top-level OIDC SSO compatible).
#[must_use]
pub fn build_phantom_set_cookie_header_with_policy(
    raw_token: &str,
    max_age_seconds: i64,
    secure: bool,
) -> String {
    let clamped_age = max_age_seconds.clamp(0, 86_400);
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{PHANTOM_SESSION_COOKIE_NAME}={raw_token}; Path=/; Max-Age={clamped_age}; HttpOnly{secure_attr}; SameSite=Lax"
    )
}

/// Builds a strict `HttpOnly; Secure; SameSite=Lax` Phantom cookie header (`~117 B`, zero PQC bloat).
pub fn build_phantom_set_cookie_header(
    raw_token_43chars: &str,
    max_age_seconds: i64,
) -> Result<String, KernelError> {
    let header =
        build_phantom_set_cookie_header_with_policy(raw_token_43chars, max_age_seconds, true);
    if header.len() > 180 {
        return Err(KernelError::Internal(format!(
            "Phantom Set-Cookie exceeded 180-byte budget ({} B)",
            header.len()
        )));
    }
    Ok(header)
}

/// Extracts `sovereign_iam_sid` raw 43-char Base64URL token from an HTTP `Cookie` header.
#[must_use]
pub fn extract_phantom_cookie_token(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("sovereign_iam_sid=")
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalStatus {
    Active,
    Locked,
    Offboarded,
}

impl PrincipalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Locked => "locked",
            Self::Offboarded => "offboarded",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "active" => Ok(Self::Active),
            "locked" => Ok(Self::Locked),
            "offboarded" => Ok(Self::Offboarded),
            _ => Err(KernelError::validation("invalid principal status")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    ServiceAccount,
    AutonomousAgent,
}

impl PrincipalKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::ServiceAccount => "service_account",
            Self::AutonomousAgent => "autonomous_agent",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewPrincipalInput {
    pub id: PrincipalId,
    pub tenant_id: TenantId,
    pub principal_kind: PrincipalKind,
    pub email: String,
    pub email_normalized: String,
    pub email_verified: bool,
    pub display_name: String,
    pub password_argon2id_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRecord {
    pub id: PrincipalId,
    pub tenant_id: TenantId,
    pub principal_kind: String,
    pub email: String,
    pub email_normalized: String,
    pub email_verified: bool,
    pub display_name: String,
    pub mfa_totp_enabled: bool,
    pub totp_encrypted_seed: Option<Vec<u8>>,
    pub status: PrincipalStatus,
    pub failed_login_count: i16,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewPhantomSession {
    pub id: SessionId,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub token_sha256: String,
    pub amr: Vec<String>,
    pub scopes: Vec<String>,
    pub transport_pqc_suite: String,
    pub client_ip: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhantomSessionRecord {
    pub id: SessionId,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub amr: Vec<String>,
    pub scopes: Vec<String>,
    pub transport_pqc_suite: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct IssuedPhantomCookie {
    pub raw_token: String,
    pub set_cookie_header: String,
    pub session: PhantomSessionRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedPrincipalView {
    pub session_id: SessionId,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub email: String,
    pub display_name: String,
    pub principal_status: PrincipalStatus,
    pub amr: Vec<String>,
    pub scopes: Vec<String>,
    pub transport_pqc_suite: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewPasskeyCredential {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub credential_id: Vec<u8>,
    pub credential_id_b64u: String,
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
    pub rp_id: String,
    pub user_verified: bool,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredentialRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub credential_id: Vec<u8>,
    pub credential_id_b64u: String,
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
    pub rp_id: String,
    pub user_verified: bool,
    pub label: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

/// OIDC Core §5.1 / §5.4 standard profile, email, and directory group/role claims (`F-14`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcPrincipalClaims {
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
}
