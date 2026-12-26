use std::net::Ipv4Addr;

use kernel_types::KernelError;

use crate::domain::models::{ALLOWED_OAUTH21_GRANTS, AppKind, NewClientApp};

pub const fn default_true() -> bool {
    true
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
