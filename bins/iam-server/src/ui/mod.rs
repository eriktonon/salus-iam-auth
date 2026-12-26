pub mod docs_catalog_a;
pub mod docs_catalog_b;
pub mod docs_portal;
pub mod docs_snippets;
pub mod docs_styles;
pub mod hosted_html;
pub mod hosted_styles;

use std::collections::HashMap;
use std::sync::Mutex;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use kernel_pqc::fill_os_random;
use kernel_types::{KernelError, TenantId};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const HOSTED_CSRF_TTL_SECS: i64 = 900;

/// Non-consuming preview metadata for Hosted Login & OIDC Consent SSR UI (`300s` TTL).
#[derive(Debug, Clone)]
pub struct ParPreview {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub expires_at_ts: i64,
}

pub struct ParPreviewCache {
    entries: Mutex<HashMap<(TenantId, String), ParPreview>>,
    max_entries: usize,
}

impl ParPreviewCache {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    pub fn insert(
        &self,
        tenant_id: TenantId,
        request_uri: String,
        preview: ParPreview,
        now_ts: i64,
    ) {
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.max_entries {
                guard.retain(|_, p| p.expires_at_ts > now_ts);
            }
            if guard.len() < self.max_entries {
                guard.insert((tenant_id, request_uri), preview);
            }
        }
    }

    #[must_use]
    pub fn get(&self, tenant_id: TenantId, request_uri: &str, now_ts: i64) -> Option<ParPreview> {
        let guard = self.entries.lock().ok()?;
        guard
            .get(&(tenant_id, request_uri.to_owned()))
            .filter(|p| p.expires_at_ts > now_ts)
            .cloned()
    }
}

/// Strictly HTML-escapes every dynamic character to prevent reflected/stored XSS (`AD-14`).
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Generates a fresh 128-bit CSPRNG CSP nonce encoded as Base64URL (`22` chars).
#[must_use]
pub fn generate_csp_nonce() -> String {
    let mut bytes = [0u8; 16];
    fill_os_random(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Builds a Zero-CDN HTML response protected by a 128-bit per-response CSP nonce (`AD-14`).
pub fn build_csp_html_response(status: StatusCode, nonce: &str, html_body: String) -> Response {
    let csp = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; \
         img-src 'self' data:; connect-src 'self'; form-action 'self'; \
         base-uri 'none'; frame-ancestors 'none'"
    );
    let mut resp = (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        html_body,
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&csp) {
        resp.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, hv);
    }
    resp
}

/// Mints a stateless HMAC-SHA-256 CSRF token bound to `(purpose, tenant_id, subject_key, request_uri)`.
pub fn mint_hosted_csrf_token(
    secret: &[u8; 32],
    purpose: &str,
    tenant_id: TenantId,
    subject_key: &str,
    request_uri: &str,
    now_ts: i64,
) -> Result<String, KernelError> {
    let tag = compute_csrf_tag(secret, purpose, tenant_id, subject_key, request_uri, now_ts)?;
    Ok(format!("{now_ts}.{tag}"))
}

pub fn verify_hosted_csrf_token(
    secret: &[u8; 32],
    token: &str,
    purpose: &str,
    tenant_id: TenantId,
    subject_key: &str,
    request_uri: &str,
    now_ts: i64,
) -> Result<(), KernelError> {
    let Some((ts_str, tag_b64u)) = token.trim().split_once('.') else {
        return Err(KernelError::Forbidden("malformed CSRF token".to_owned()));
    };
    let issued_ts = ts_str
        .parse::<i64>()
        .map_err(|_| KernelError::Forbidden("invalid CSRF timestamp".to_owned()))?;
    if issued_ts > now_ts.saturating_add(60)
        || now_ts.saturating_sub(issued_ts) > HOSTED_CSRF_TTL_SECS
    {
        return Err(KernelError::Forbidden("CSRF token expired".to_owned()));
    }
    let expected = compute_csrf_tag(
        secret,
        purpose,
        tenant_id,
        subject_key,
        request_uri,
        issued_ts,
    )?;
    if !bool::from(tag_b64u.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(KernelError::Forbidden(
            "CSRF token verification failed".to_owned(),
        ));
    }
    Ok(())
}

fn compute_csrf_tag(
    secret: &[u8; 32],
    purpose: &str,
    tenant_id: TenantId,
    subject_key: &str,
    request_uri: &str,
    ts: i64,
) -> Result<String, KernelError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| KernelError::Internal(format!("CSRF HMAC init: {e}")))?;
    let transcript =
        format!("salus-hosted-csrf-v1|{purpose}|{tenant_id}|{subject_key}|{request_uri}|{ts}");
    mac.update(transcript.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

/// Safely builds an OAuth 2.1 + RFC 9207 `Location` callback URL without query/header injection (`F-22`).
pub fn build_oauth_callback_location(
    redirect_uri: &str,
    code: &str,
    state_param: Option<&str>,
    issuer_url: &str,
) -> Result<String, KernelError> {
    let mut parsed = url::Url::parse(redirect_uri).map_err(|e| {
        KernelError::validation_field("redirect_uri", format!("invalid redirect_uri URL: {e}"))
    })?;
    {
        let mut qp = parsed.query_pairs_mut();
        qp.append_pair("code", code);
        if let Some(st) = state_param {
            qp.append_pair("state", st);
        }
        qp.append_pair("iss", issuer_url);
    }
    Ok(parsed.into())
}

pub fn build_oauth_error_location(
    redirect_uri: &str,
    oauth_error: &str,
    state_param: Option<&str>,
    issuer_url: &str,
) -> Result<String, KernelError> {
    let mut parsed = url::Url::parse(redirect_uri).map_err(|e| {
        KernelError::validation_field("redirect_uri", format!("invalid redirect_uri URL: {e}"))
    })?;
    {
        let mut qp = parsed.query_pairs_mut();
        qp.append_pair("error", oauth_error);
        if let Some(st) = state_param {
            qp.append_pair("state", st);
        }
        qp.append_pair("iss", issuer_url);
    }
    Ok(parsed.into())
}

#[must_use]
pub fn build_relative_ui_url(path: &str, client_id: &str, request_uri: &str) -> String {
    let qs = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client_id)
        .append_pair("request_uri", request_uri)
        .finish();
    format!("{path}?{qs}")
}
