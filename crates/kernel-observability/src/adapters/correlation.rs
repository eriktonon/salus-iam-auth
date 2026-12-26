use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use http::{HeaderValue, header};
use kernel_types::CorrelationId;
use uuid::Uuid;

use crate::domain::trace::{RequestTraceContext, generate_traceparent, is_valid_traceparent};

pub const CORRELATION_ID_HEADER: &str = "x-correlation-id";
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Optional Axum request extension allowing runtime listeners to signal explicit TLS vs. plain-HTTP transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTlsActive(pub bool);

fn is_no_store_sensitive_path(path: &str) -> bool {
    path.starts_with("/api/v1/")
        || path.contains("/authn/")
        || path.contains("/oauth2/")
        || path.contains("/federation/")
        || path.contains("/scim/")
}

/// Determines whether `Strict-Transport-Security` should be emitted (RFC 6797 §7.2).
/// Suppresses HSTS when explicit plain-HTTP scheme, `X-Forwarded-Proto: http`, or `TransportTlsActive(false)`
/// (without `X-Forwarded-Proto: https`) is detected, while preserving HSTS on HTTPS and relative-URI router tests.
#[must_use]
pub fn should_emit_hsts(req: &Request) -> bool {
    if let Some(tls_ext) = req.extensions().get::<TransportTlsActive>() {
        if !tls_ext.0 {
            return req
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .and_then(|p| p.split(',').next())
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));
        }
        return true;
    }
    if let Some(proto) = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|p| p.split(',').next())
    {
        return proto.trim().eq_ignore_ascii_case("https");
    }
    match req.uri().scheme_str() {
        Some(scheme) => scheme.eq_ignore_ascii_case("https"),
        None => true,
    }
}

/// Propagates `X-Correlation-Id` / W3C `traceparent` and enforces mandatory OWASP HTTP security headers (`[F-05]`).
pub async fn correlation_middleware(mut req: Request, next: Next) -> Response {
    let sensitive_no_store = is_no_store_sensitive_path(req.uri().path());
    let emit_hsts = should_emit_hsts(&req);
    let correlation_id = req
        .headers()
        .get(CORRELATION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .map_or_else(CorrelationId::new, CorrelationId::from_uuid);

    let traceparent = req
        .headers()
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| is_valid_traceparent(s))
        .map_or_else(generate_traceparent, str::to_owned);

    let ctx = RequestTraceContext {
        correlation_id,
        traceparent: traceparent.clone(),
    };
    req.extensions_mut().insert(ctx);

    let mut resp = next.run(req).await;
    let hdrs = resp.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&correlation_id.to_string()) {
        hdrs.insert(CORRELATION_ID_HEADER, hv);
    }
    if let Ok(tv) = HeaderValue::from_str(&traceparent) {
        hdrs.insert(TRACEPARENT_HEADER, tv);
    }
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !hdrs.contains_key(header::X_FRAME_OPTIONS) {
        hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !hdrs.contains_key(header::CONTENT_SECURITY_POLICY) {
        hdrs.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
    if emit_hsts && !hdrs.contains_key(header::STRICT_TRANSPORT_SECURITY) {
        hdrs.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
    }
    if sensitive_no_store && !hdrs.contains_key(header::CACHE_CONTROL) {
        hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        hdrs.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    resp
}
