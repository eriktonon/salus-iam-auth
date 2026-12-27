use std::collections::HashSet;
use std::net::Ipv4Addr;

use kernel_types::KernelError;

use crate::domain::models::{ALLOWED_OAUTH21_GRANTS, AppKind, NewClientApp};

pub const MAX_ALLOWED_AUDIENCES: usize = 16;
pub const MIN_ACCESS_TOKEN_TTL_SECONDS: i32 = 60;
pub const MAX_ACCESS_TOKEN_TTL_SECONDS: i32 = 900;
pub const DEFAULT_ACCESS_TOKEN_TTL_SECONDS: i32 = 300;

pub const fn default_true() -> bool {
    true
}

pub const fn default_access_token_ttl() -> i32 {
    DEFAULT_ACCESS_TOKEN_TTL_SECONDS
}

/// Validates and deduplicates `allowed_audiences` (max 16 items, safe audience identifier grammar).
/// Allowed grammar: `^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$` without `..` path-traversal sequences.
pub fn validate_allowed_audiences(audiences: &[String]) -> Result<Vec<String>, KernelError> {
    if audiences.len() > MAX_ALLOWED_AUDIENCES {
        return Err(KernelError::validation_field(
            "allowed_audiences",
            format!("must contain at most {MAX_ALLOWED_AUDIENCES} audiences"),
        ));
    }
    let mut normalized = Vec::with_capacity(audiences.len());
    let mut seen = HashSet::with_capacity(audiences.len());
    for raw in audiences {
        let trimmed = raw.trim();
        if !is_valid_audience_identifier(trimmed) {
            return Err(KernelError::validation_field(
                "allowed_audiences",
                "each audience must match ^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$ without '..'",
            ));
        }
        if seen.insert(trimmed.to_owned()) {
            normalized.push(trimmed.to_owned());
        }
    }
    Ok(normalized)
}

fn is_valid_audience_identifier(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 || value.contains("..") {
        return false;
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Validates `access_token_ttl_seconds` within the Salus OAuth 2.1 hard bounds (`60..=900`).
pub fn validate_access_token_ttl(ttl: i32) -> Result<i32, KernelError> {
    if !(MIN_ACCESS_TOKEN_TTL_SECONDS..=MAX_ACCESS_TOKEN_TTL_SECONDS).contains(&ttl) {
        return Err(KernelError::validation_field(
            "access_token_ttl_seconds",
            format!(
                "must be between {MIN_ACCESS_TOKEN_TTL_SECONDS} and {MAX_ACCESS_TOKEN_TTL_SECONDS}"
            ),
        ));
    }
    Ok(ttl)
}

/// Validates mutable client app status (`active` or `disabled`).
pub fn validate_client_status(raw: &str) -> Result<String, KernelError> {
    match raw.trim() {
        "active" => Ok("active".to_owned()),
        "disabled" => Ok("disabled".to_owned()),
        _ => Err(KernelError::validation_field(
            "status",
            "status must be 'active' or 'disabled'",
        )),
    }
}

/// Validates `allowed_scopes` entries (non-empty, safe scope tokens without whitespace).
pub fn validate_allowed_scopes(scopes: &[String]) -> Result<Vec<String>, KernelError> {
    let mut normalized = Vec::with_capacity(scopes.len());
    let mut seen = HashSet::with_capacity(scopes.len());
    for raw in scopes {
        let trimmed = raw.trim();
        let valid = !trimmed.is_empty()
            && trimmed.len() <= 128
            && trimmed.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-' | b'*')
            });
        if !valid {
            return Err(KernelError::validation_field(
                "allowed_scopes",
                "each scope must be 1..=128 ASCII chars [a-zA-Z0-9._:*-]",
            ));
        }
        if seen.insert(trimmed.to_owned()) {
            normalized.push(trimmed.to_owned());
        }
    }
    Ok(normalized)
}

/// Enforces OAuth 2.1 strict PKCE `S256` and blocks legacy `implicit`/`password` grants (`AD-06`).
/// Uses strict `https://` + RFC 8252 loopback rule by default unless `app.allow_http_redirect_uris` is explicitly enabled.
pub fn validate_new_client_app(app: &NewClientApp) -> Result<(), KernelError> {
    validate_new_client_app_with_mode(app, app.allow_http_redirect_uris)
}

/// Validates an OAuth 2.1 client application with an explicit `allow_http_redirect_uris` policy
/// for non-prod/quickstart RFC 1918, `.internal`/`.local`, and Docker Compose service hostnames.
pub fn validate_new_client_app_with_mode(
    app: &NewClientApp,
    allow_http_redirect_uris: bool,
) -> Result<(), KernelError> {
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
        validate_redirect_uri(uri, allow_http_redirect_uris)?;
    }
    let _ = validate_allowed_scopes(&app.allowed_scopes)?;
    let _ = validate_allowed_audiences(&app.allowed_audiences)?;
    let _ = validate_access_token_ttl(app.access_token_ttl_seconds)?;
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

pub fn validate_redirect_uri(raw_uri: &str, allow_dev_http: bool) -> Result<(), KernelError> {
    let u = raw_uri.trim();
    if u.is_empty() || u.contains('#') || u.chars().any(char::is_whitespace) {
        return Err(KernelError::validation_field(
            "redirect_uris",
            "redirect_uri must not be empty, contain whitespace, or include '#' fragments",
        ));
    }
    if let Some(rest) = u.strip_prefix("https://") {
        let host = extract_host_from_authority(rest)?;
        if host.is_empty() {
            return Err(KernelError::validation_field(
                "redirect_uris",
                "https:// redirect_uri requires a valid host",
            ));
        }
        return Ok(());
    }
    if let Some(rest) = u.strip_prefix("http://") {
        let host = extract_host_from_authority(rest)?;
        if is_loopback_host(&host) || (allow_dev_http && is_allowed_dev_http_host(&host)) {
            return Ok(());
        }
    }
    Err(KernelError::validation_field(
        "redirect_uris",
        "redirect_uri must use https:// or RFC 8252 loopback http:// without fragments",
    ))
}

fn extract_host_from_authority(rest: &str) -> Result<String, KernelError> {
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(KernelError::validation_field(
            "redirect_uris",
            "invalid redirect_uri authority",
        ));
    }
    let lower = authority.to_ascii_lowercase();
    if lower.starts_with('[') {
        let end = lower.find(']').ok_or_else(|| {
            KernelError::validation_field("redirect_uris", "malformed IPv6 literal in redirect_uri")
        })?;
        return Ok(lower[..=end].to_owned());
    }
    Ok(lower.split(':').next().unwrap_or("").to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host == "127.0.0.1"
        || host == "[::1]"
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_allowed_dev_http_host(host: &str) -> bool {
    if is_loopback_host(host) {
        return true;
    }
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        return ipv4.is_private() || ipv4.is_loopback();
    }
    if host.ends_with(".internal")
        || host.ends_with(".local")
        || host.ends_with(".localhost")
        || host.ends_with(".test")
    {
        return host.len() > 7;
    }
    // Single-label Docker Compose service hostname (e.g. `demo-rp`, `salus_app`)
    !host.is_empty()
        && !host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
