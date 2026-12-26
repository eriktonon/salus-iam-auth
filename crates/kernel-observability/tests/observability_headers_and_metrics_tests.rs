#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::body::Body;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::get;
use http::{HeaderValue, Request, StatusCode, header};
use kernel_observability::{
    LogFormat, PrometheusMetricsRegistry, TransportTlsActive, correlation_middleware,
    resolve_tracing_config,
};
use tower::ServiceExt;

async fn default_handler() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn custom_csp_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; form-action 'self'"),
        )],
        "consent-ui",
    )
}

#[tokio::test]
async fn correlation_preserves_handler_csp_and_gates_hsts_on_https() {
    let app = Router::new()
        .route("/api/v1/ping", get(default_handler))
        .route("/oauth2/consent", get(custom_csp_handler))
        .layer(middleware::from_fn(correlation_middleware));

    // 1. Handler-provided CSP is preserved, while HSTS is emitted on HTTPS request
    let req_csp = Request::builder()
        .uri("https://iam.salus.internal:8460/oauth2/consent")
        .body(Body::empty())
        .unwrap();
    let resp_csp = app.clone().oneshot(req_csp).await.unwrap();
    assert_eq!(
        resp_csp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'self'; form-action 'self'"
    );
    assert!(
        resp_csp
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY)
    );

    // 2. Default strict CSP is applied when handler omits CSP; plain HTTP suppresses HSTS
    let req_plain = Request::builder()
        .uri("http://localhost:8460/api/v1/ping")
        .body(Body::empty())
        .unwrap();
    let resp_plain = app.clone().oneshot(req_plain).await.unwrap();
    assert_eq!(
        resp_plain
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'none'; frame-ancestors 'none'"
    );
    assert!(
        !resp_plain
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY)
    );

    // 3. TransportTlsActive(false) suppresses HSTS unless X-Forwarded-Proto: https
    let mut req_no_tls = Request::builder()
        .uri("/api/v1/ping")
        .body(Body::empty())
        .unwrap();
    req_no_tls
        .extensions_mut()
        .insert(TransportTlsActive(false));
    let resp_no_tls = app.oneshot(req_no_tls).await.unwrap();
    assert!(
        !resp_no_tls
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY)
    );
}

#[test]
fn tracing_honors_iam_log_level_and_format_and_metrics_expose_all_alert_series() {
    let vars_default: HashMap<&str, &str> = HashMap::new();
    let (f_def, fmt_def) = resolve_tracing_config("iam-server", |k| {
        vars_default.get(k).map(|v| (*v).to_owned())
    });
    assert_eq!(fmt_def, LogFormat::Json);
    assert_eq!(f_def.to_string(), "info");

    let vars_pretty = HashMap::from([("IAM_LOG_LEVEL", "debug"), ("IAM_LOG_FORMAT", "pretty")]);
    let (f_dbg, fmt_pretty) = resolve_tracing_config("iam-server", |k| {
        vars_pretty.get(k).map(|v| (*v).to_owned())
    });
    assert_eq!(fmt_pretty, LogFormat::Pretty);
    assert_eq!(f_dbg.to_string(), "debug");

    let metrics = PrometheusMetricsRegistry::new();
    metrics.pqc_kat_verified.store(true, Ordering::Relaxed);
    metrics
        .db_pool_connections_wait_ms
        .store(12, Ordering::Relaxed);
    metrics
        .tls_certificate_not_after_timestamp_seconds
        .store(1_893_456_000, Ordering::Relaxed);
    metrics.record_refresh_token_reuse_detected();
    metrics.observe_authz_check_duration_seconds(0.000_8);
    metrics.observe_authz_check_duration_seconds(0.004);

    let rendered = metrics.render_prometheus_text();
    assert!(rendered.contains("iam_refresh_token_reuse_detected_total 1"));
    assert!(
        rendered.contains("iam_security_events_total{event=\"REFRESH_TOKEN_REUSE_DETECTED\"} 1")
    );
    assert!(rendered.contains("iam_tls_certificate_not_after_timestamp_seconds 1893456000"));
    assert!(rendered.contains("iam_db_pool_connections_wait_ms 12"));
    assert!(
        rendered.contains("iam_authz_check_duration_seconds_bucket{path=\"check\",le=\"0.001\"} 1")
    );
    assert!(
        rendered.contains("iam_authz_check_duration_seconds_bucket{path=\"check\",le=\"0.005\"} 2")
    );
    assert!(
        rendered.contains("iam_authz_check_duration_seconds_bucket{path=\"check\",le=\"+Inf\"} 2")
    );
    assert!(rendered.contains("iam_authz_check_duration_seconds_count{path=\"check\"} 2"));
}
