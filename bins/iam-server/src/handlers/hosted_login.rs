use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_authn_oidc::{LoginInput, build_phantom_set_cookie_header_with_policy};
use bc_bot_defense::ProtectedAction;
use bc_tenants::{ClientAppRecord, TenantRecord};
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError};
use serde::Deserialize;

use crate::auth_client::parse_oauth_form_or_json;
use crate::auth_extract::{
    PeerClientIp, enforce_bot_defense_gate, extract_client_ip, extract_correlation_id,
};
use crate::auth_rbac::is_principal_tenant_admin;
use crate::handlers::authn::resolve_tenant;
use crate::handlers::hosted_consent::principal_needs_consent;
use crate::handlers::hosted_par::load_active_oidc_client;
use crate::handlers::oauth21::{AuthorizeQueryDto, complete_authorize_redirect};
use crate::state::IamAppState;
use crate::ui::hosted_html::{HostedLoginView, render_hosted_login_html};
use crate::ui::{
    build_csp_html_response, build_relative_ui_url, generate_csp_nonce, mint_hosted_csrf_token,
    verify_hosted_csrf_token,
};

#[derive(Debug, Deserialize)]
pub struct HostedUiQueryDto {
    pub client_id: String,
    pub request_uri: String,
}

#[derive(Debug, Deserialize)]
pub struct HostedLoginFormDto {
    pub client_id: String,
    pub request_uri: String,
    pub csrf_token: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
}

pub async fn get_hosted_login(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Query(q): Query<HostedUiQueryDto>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let app = load_active_oidc_client(&state, &tenant, &q.client_id, &q.request_uri, cid).await?;
    render_login_page(
        &state,
        &tenant,
        &app,
        &q.request_uri,
        "",
        None,
        StatusCode::OK,
        cid,
    )
}

pub async fn post_hosted_login(
    State(state): State<Arc<IamAppState>>,
    peer: Option<Extension<PeerClientIp>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    body: Bytes,
) -> Result<Response, HttpApiError> {
    let peer_ip = peer.map(|Extension(p)| p);
    let cid = extract_correlation_id(None, &headers);
    let form: HostedLoginFormDto =
        parse_oauth_form_or_json(&headers, &body).map_err(|e| HttpApiError::new(e, cid))?;
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let app =
        load_active_oidc_client(&state, &tenant, &form.client_id, &form.request_uri, cid).await?;

    verify_hosted_csrf_token(
        &state.csrf_secret,
        &form.csrf_token,
        "hosted_login",
        tenant.id,
        &app.client_id,
        &form.request_uri,
        Utc::now().timestamp(),
    )
    .map_err(|e| HttpApiError::new(e, cid))?;

    enforce_bot_defense_gate(
        &state,
        peer_ip,
        &headers,
        tenant.id,
        &tenant.slug,
        ProtectedAction::AuthnLogin,
        Some(&form.email),
        cid,
    )
    .await?;

    let totp = form
        .totp_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let login_res = state
        .authn_service
        .login_password(LoginInput {
            tenant_id: tenant.id,
            email: form.email.clone(),
            password: form.password,
            totp_code: totp,
            session_ttl_seconds: i64::from(tenant.session_ttl_seconds),
            lockout_max_attempts: 5,
            lockout_window_seconds: 900,
            client_ip: Some(extract_client_ip(peer_ip, &headers, &state.config).to_string()),
            now: Utc::now(),
        })
        .await;

    let outcome = match login_res {
        Ok(ok) => ok,
        Err(KernelError::Unauthorized(msg)) => {
            return render_login_page(
                &state,
                &tenant,
                &app,
                &form.request_uri,
                &form.email,
                Some(&msg),
                StatusCode::UNAUTHORIZED,
                cid,
            );
        }
        Err(KernelError::Locked(msg)) => {
            return render_login_page(
                &state,
                &tenant,
                &app,
                &form.request_uri,
                &form.email,
                Some(&msg),
                StatusCode::LOCKED,
                cid,
            );
        }
        Err(e) => return Err(HttpApiError::new(e, cid)),
    };

    finalize_hosted_login_session(&state, &tenant, &app, form.request_uri, outcome, cid).await
}

async fn finalize_hosted_login_session(
    state: &IamAppState,
    tenant: &TenantRecord,
    app: &ClientAppRecord,
    request_uri: String,
    outcome: bc_authn_oidc::LoginOutcome,
    cid: CorrelationId,
) -> Result<Response, HttpApiError> {
    let set_cookie = build_phantom_set_cookie_header_with_policy(
        &outcome.cookie.raw_token,
        i64::from(tenant.session_ttl_seconds),
        state.config.cookie_secure(),
    );
    let needs_consent = principal_needs_consent(
        state,
        tenant.id,
        outcome.principal.id,
        app,
        Some(&request_uri),
        None,
    )
    .await
    .map_err(|e| HttpApiError::new(e, cid))?;

    let mut resp = if needs_consent {
        let loc = build_relative_ui_url(
            &format!("/t/{}/consent", tenant.slug),
            &app.client_id,
            &request_uri,
        );
        (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response()
    } else {
        let is_admin =
            is_principal_tenant_admin(state, tenant.id, &tenant.slug, outcome.principal.id)
                .await
                .map_err(|e| HttpApiError::new(e, cid))?;
        complete_authorize_redirect(
            state,
            tenant,
            outcome.principal.id,
            Some(outcome.cookie.session.id),
            outcome.cookie.session.amr,
            is_admin,
            AuthorizeQueryDto::from_par(app.client_id.clone(), request_uri),
            cid,
        )
        .await?
    };

    if let Ok(hv) = HeaderValue::from_str(&set_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
fn render_login_page(
    state: &IamAppState,
    tenant: &TenantRecord,
    app: &ClientAppRecord,
    request_uri: &str,
    prefill_email: &str,
    error_message: Option<&str>,
    status: StatusCode,
    cid: CorrelationId,
) -> Result<Response, HttpApiError> {
    let nonce = generate_csp_nonce();
    let csrf = mint_hosted_csrf_token(
        &state.csrf_secret,
        "hosted_login",
        tenant.id,
        &app.client_id,
        request_uri,
        Utc::now().timestamp(),
    )
    .map_err(|e| HttpApiError::new(e, cid))?;
    let html = render_hosted_login_html(&HostedLoginView {
        nonce: &nonce,
        tenant_slug: &tenant.slug,
        tenant_display_name: &tenant.display_name,
        app_name: &app.name,
        client_id: &app.client_id,
        request_uri,
        csrf_token: &csrf,
        prefill_email,
        error_message,
    });
    Ok(build_csp_html_response(status, &nonce, html))
}
