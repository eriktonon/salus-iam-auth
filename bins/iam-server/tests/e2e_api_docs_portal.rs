#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use http::{Method, StatusCode, header};

use crate::common::{make_test_state, send_raw};

fn extract_csp_nonce(csp: &str) -> &str {
    csp.split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap()
}

#[tokio::test]
async fn e2e_docs_portal_renders_strict_csp_wcag_zero_cdn_and_live_issuer() {
    let (_state, app) = make_test_state();

    let (status, headers, html) = send_raw(&app, Method::GET, "/docs", &[], Body::empty()).await;
    assert_eq!(status, StatusCode::OK);

    let ct = headers[header::CONTENT_TYPE].to_str().unwrap();
    assert!(ct.starts_with("text/html"));
    assert_eq!(headers[header::CACHE_CONTROL].to_str().unwrap(), "no-store");

    let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("nonce-"));
    assert!(!csp.contains("unsafe-inline"));

    let nonce = extract_csp_nonce(csp);
    assert!(nonce.len() >= 22);
    assert!(html.contains(&format!(r#"<style nonce="{nonce}">"#)));
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">"#)));

    // Verify per-request CSPRNG nonce rotation
    let (_, headers_2, _) = send_raw(&app, Method::GET, "/docs", &[], Body::empty()).await;
    let nonce_2 = extract_csp_nonce(headers_2[header::CONTENT_SECURITY_POLICY].to_str().unwrap());
    assert_ne!(nonce, nonce_2);

    // WCAG 2.1 AA landmarks, interactive tabs, live search & dynamic issuer interpolation
    assert!(html.contains(r#"<html lang="pt-BR">"#));
    assert!(html.contains(r##"href="#main-content""##));
    assert!(html.contains("<main"));
    assert!(html.contains(r#"role="tablist""#));
    assert!(html.contains(r#"type="search""#));
    for expected in [
        "Node.js",
        "Python",
        "Go",
        "Rust",
        "salus",
        "/oauth2/authorize",
        "/oauth2/userinfo",
        "/authz/check",
        "/api/v1/bootstrap",
        "Some(expected_jkt)",
        "token_use",
        "https://iam.salus.internal:8460",
    ] {
        assert!(
            html.contains(expected),
            "missing expected token: {expected}"
        );
    }

    // Zero-CDN & Strict-CSP hygiene
    for forbidden in [
        "https://cdn",
        "googleapis",
        "gstatic",
        "jsdelivr",
        "unpkg",
        "cdnjs",
        "onclick=",
    ] {
        assert!(
            !html.contains(forbidden),
            "forbidden external/inline pattern found: {forbidden}"
        );
    }
}

#[tokio::test]
async fn e2e_docs_portal_supports_bilingual_query_and_accept_language() {
    let (_state, app) = make_test_state();

    let (st_en, _, html_en) =
        send_raw(&app, Method::GET, "/docs?lang=en", &[], Body::empty()).await;
    assert_eq!(st_en, StatusCode::OK);
    assert!(html_en.contains(r#"<html lang="en">"#));
    assert!(html_en.contains("Which Flow Should You Choose in 30 Seconds?"));
    assert!(html_en.contains("Plug In Within 5 Minutes"));

    let (st_hdr_en, _, html_hdr_en) = send_raw(
        &app,
        Method::GET,
        "/docs",
        &[("accept-language", "en-US,en;q=0.9")],
        Body::empty(),
    )
    .await;
    assert_eq!(st_hdr_en, StatusCode::OK);
    assert!(html_hdr_en.contains(r#"<html lang="en">"#));

    let (st_hdr_pt, _, html_hdr_pt) = send_raw(
        &app,
        Method::GET,
        "/docs",
        &[("accept-language", "pt-BR,pt;q=0.9,en-US;q=0.8")],
        Body::empty(),
    )
    .await;
    assert_eq!(st_hdr_pt, StatusCode::OK);
    assert!(html_hdr_pt.contains(r#"<html lang="pt-BR">"#));
    assert!(html_hdr_pt.contains("Qual Fluxo Escolher em 30 Segundos?"));
}

#[tokio::test]
async fn e2e_openapi_yaml_routes_return_canonical_3_1_contract() {
    let (_state, app) = make_test_state();

    for route in ["/openapi.yaml", "/api/v1/openapi.yaml"] {
        let (status, headers, body) = send_raw(&app, Method::GET, route, &[], Body::empty()).await;
        assert_eq!(status, StatusCode::OK, "failed on {route}");
        let ct = headers[header::CONTENT_TYPE].to_str().unwrap();
        assert!(
            ct.starts_with("application/yaml"),
            "unexpected content-type {ct}"
        );
        assert_eq!(headers[header::CACHE_CONTROL].to_str().unwrap(), "no-store");
        assert!(
            body.starts_with("openapi: 3.1.0"),
            "OpenAPI spec on {route} did not start with openapi: 3.1.0"
        );
    }
}
