#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use iam_server::{IamAppState, PeerClientIp, build_rest_router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

pub fn make_test_state() -> (Arc<IamAppState>, Router) {
    let state = IamAppState::new_in_memory(
        "https://iam.salus.internal:8460",
        "iam.salus.internal",
        "https://iam.salus.internal:8460",
    )
    .unwrap();
    let app = build_rest_router(state.clone());
    (state, app)
}

pub async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    send_json_with_peer(app, method, uri, headers, body, None).await
}

pub async fn send_json_with_peer(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
    peer_ip: Option<IpAddr>,
) -> (StatusCode, http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let mut req = builder.body(req_body).unwrap();
    if let Some(ip) = peer_ip {
        req.extensions_mut().insert(PeerClientIp(ip));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, hdrs, parsed)
}

pub async fn send_raw(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> (StatusCode, http::HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let (st, hdrs) = (resp.status(), resp.headers().clone());
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    (st, hdrs, String::from_utf8_lossy(&raw).into_owned())
}

pub fn extract_hidden_input(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    html.split(&marker)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

pub async fn get_json(
    app: &Router,
    uri: &str,
    hdrs: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, Value) {
    send_json(app, Method::GET, uri, hdrs, None).await
}

pub async fn post_json(
    app: &Router,
    uri: &str,
    hdrs: &[(&str, &str)],
    body: Value,
) -> (StatusCode, http::HeaderMap, Value) {
    send_json(app, Method::POST, uri, hdrs, Some(body)).await
}

pub async fn post_form(
    app: &Router,
    uri: &str,
    extra_hdrs: &[(&str, &str)],
    pairs: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, String) {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    let mut hdrs = Vec::with_capacity(extra_hdrs.len() + 1);
    hdrs.push(("content-type", "application/x-www-form-urlencoded"));
    hdrs.extend_from_slice(extra_hdrs);
    send_raw(app, Method::POST, uri, &hdrs, Body::from(ser.finish())).await
}

pub async fn bootstrap_and_login(app: &Router, slug: &str, email: &str) -> (String, String) {
    let (st, _, boot) = send_json(
        app,
        Method::POST,
        "/api/v1/bootstrap",
        &[],
        Some(json!({
            "org_name": "Sovereign Enterprise",
            "tenant_slug": slug,
            "admin_email": email,
            "admin_password": "Sovereign-PQC-Password-2026!",
            "admin_display_name": "Root PQC Admin"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tenant_id = boot["tenant_id"].as_str().unwrap().to_owned();

    let (st_login, hdrs, _) = send_json(
        app,
        Method::POST,
        &format!("/t/{slug}/authn/login"),
        &[],
        Some(json!({
            "email": email,
            "password": "Sovereign-PQC-Password-2026!"
        })),
    )
    .await;
    assert_eq!(st_login, StatusCode::OK);
    let set_cookie = hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.len() <= 180);
    assert!(set_cookie.contains("HttpOnly; Secure; SameSite=Lax"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
    (tenant_id, cookie_pair)
}

/// Mints a Control Plane `EdDSA` or `HybridPQC` Bearer token for an authenticated admin session via PKCE S256.
pub async fn mint_control_plane_token(
    app: &Router,
    tenant_id: &str,
    slug: &str,
    admin_cookie: &str,
    scope: &str,
    hybrid_pqc: bool,
) -> String {
    let allowed: Vec<&str> = scope.split_whitespace().collect();
    let (st, _, client) = send_json(
        app,
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/apps"),
        &[("cookie", admin_cookie)],
        Some(json!({
            "name": "Control Plane CLI",
            "app_kind": "confidential_web",
            "redirect_uris": ["https://iam.salus.internal:8460/cb"],
            "allowed_grant_types": [
                "authorization_code",
                "urn:ietf:params:oauth:grant-type:token-exchange"
            ],
            "allowed_scopes": allowed
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let cid = client["client_id"].as_str().unwrap().to_owned();
    let csec = client["client_secret_once"].as_str().unwrap().to_owned();
    let verifier = "pkce_s256_control_plane_verifier_quantum_safe_2026_ok";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let (_, _, par) = send_json(
        app,
        Method::POST,
        &format!("/t/{slug}/oauth2/par"),
        &[],
        Some(json!({
            "client_id": cid,
            "client_secret": csec,
            "redirect_uri": "https://iam.salus.internal:8460/cb",
            "response_type": "code",
            "scope": scope,
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        })),
    )
    .await;
    let req_uri = par["request_uri"].as_str().unwrap();
    let (_, hdrs, _) = send_json(
        app,
        Method::GET,
        &format!("/t/{slug}/oauth2/authorize?client_id={cid}&request_uri={req_uri}"),
        &[("cookie", admin_cookie)],
        None,
    )
    .await;
    let loc = hdrs.get(header::LOCATION).unwrap().to_str().unwrap();
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let (_, _, tok) = send_json(
        app,
        Method::POST,
        &format!("/t/{slug}/oauth2/token"),
        &[],
        Some(json!({
            "grant_type": "authorization_code",
            "client_id": cid,
            "client_secret": csec,
            "code": code,
            "redirect_uri": "https://iam.salus.internal:8460/cb",
            "code_verifier": verifier
        })),
    )
    .await;
    let eddsa = tok["access_token"].as_str().unwrap().to_owned();
    if !hybrid_pqc {
        return eddsa;
    }
    let (_, _, htok) = send_json(
        app,
        Method::POST,
        &format!("/t/{slug}/oauth2/token"),
        &[],
        Some(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": cid,
            "client_secret": csec,
            "subject_token": eddsa,
            "requested_token_type": "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt",
            "audience": "sovereign-iam-api",
            "scope": scope
        })),
    )
    .await;
    htok["access_token"].as_str().unwrap().to_owned()
}
