use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_tenants::ClientAppRecord;
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_types::{KernelError, PrincipalId, TenantId};
use serde::Deserialize;

use crate::auth_client::parse_oauth_form_or_json;
use crate::auth_extract::{authenticate_request, extract_correlation_id};
use crate::auth_rbac::is_principal_tenant_admin;
use crate::handlers::authn::resolve_tenant;
use crate::handlers::hosted_login::HostedUiQueryDto;
use crate::handlers::hosted_par::load_active_oidc_client;
use crate::handlers::oauth21::{AuthorizeQueryDto, complete_authorize_redirect};
use crate::state::IamAppState;
use crate::ui::hosted_html::{HostedConsentView, render_hosted_consent_html};
use crate::ui::{
    build_csp_html_response, build_oauth_error_location, generate_csp_nonce,
    mint_hosted_csrf_token, verify_hosted_csrf_token,
};

#[derive(Debug, Deserialize)]
pub struct HostedConsentFormDto {
    pub client_id: String,
    pub request_uri: String,
    pub csrf_token: String,
    pub decision: String,
}

#[must_use]
pub fn consent_covers_scopes(granted: &str, requested: &str) -> bool {
    let granted_list: Vec<&str> = granted.split_whitespace().collect();
    requested
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .all(|req| granted_list.contains(&req))
}

pub(crate) fn resolve_requested_scope_preview(
    state: &IamAppState,
    tenant_id: TenantId,
    app: &ClientAppRecord,
    request_uri: Option<&str>,
    query_scope: Option<&str>,
) -> String {
    if let Some(uri) = request_uri
        && let Some(prev) = state
            .par_previews
            .get(tenant_id, uri, Utc::now().timestamp())
    {
        return prev.scope;
    }
    if let Some(qs) = query_scope.filter(|s| !s.trim().is_empty()) {
        return qs.to_owned();
    }
    if app.allowed_scopes.is_empty() {
        "openid".to_owned()
    } else {
        app.allowed_scopes.join(" ")
    }
}

pub(crate) async fn principal_needs_consent(
    state: &IamAppState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    app: &ClientAppRecord,
    request_uri: Option<&str>,
    query_scope: Option<&str>,
) -> Result<bool, KernelError> {
    if app.first_party_skip_consent {
        return Ok(false);
    }
    let req_scope =
        resolve_requested_scope_preview(state, tenant_id, app, request_uri, query_scope);
    let existing = state
        .authn_repo
        .get_oidc_consent(tenant_id, principal_id, &app.client_id)
        .await?;
    Ok(!existing.is_some_and(|c| consent_covers_scopes(&c.granted_scopes, &req_scope)))
}

pub async fn get_hosted_consent(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Query(q): Query<HostedUiQueryDto>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    let pid = caller.principal_id.ok_or_else(|| {
        HttpApiError::new(
            KernelError::Unauthorized("Phantom session required for consent".to_owned()),
            cid,
        )
    })?;
    let app = load_active_oidc_client(&state, &tenant, &q.client_id, &q.request_uri, cid).await?;
    let principal = state
        .authn_repo
        .find_principal_by_id(tenant.id, pid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(KernelError::NotFound("principal not found".to_owned()), cid)
        })?;

    let now_ts = Utc::now().timestamp();
    let preview = state.par_previews.get(tenant.id, &q.request_uri, now_ts);
    let scope_str = preview.as_ref().map_or_else(
        || {
            if app.allowed_scopes.is_empty() {
                "openid".to_owned()
            } else {
                app.allowed_scopes.join(" ")
            }
        },
        |p| p.scope.clone(),
    );
    let redirect_origin = preview
        .as_ref()
        .map(|p| p.redirect_uri.as_str())
        .or_else(|| app.redirect_uris.first().map(String::as_str))
        .and_then(|u| url::Url::parse(u).ok())
        .map_or_else(
            || app.client_id.clone(),
            |u| u.origin().ascii_serialization(),
        );
    let scopes: Vec<String> = scope_str.split_whitespace().map(str::to_owned).collect();

    let nonce = generate_csp_nonce();
    let subj_key = format!("{pid}:{}", app.client_id);
    let csrf = mint_hosted_csrf_token(
        &state.csrf_secret,
        "hosted_consent",
        tenant.id,
        &subj_key,
        &q.request_uri,
        now_ts,
    )
    .map_err(|e| HttpApiError::new(e, cid))?;
    let html = render_hosted_consent_html(&HostedConsentView {
        nonce: &nonce,
        tenant_slug: &tenant.slug,
        tenant_display_name: &tenant.display_name,
        app_name: &app.name,
        principal_email: &principal.email,
        client_id: &app.client_id,
        request_uri: &q.request_uri,
        csrf_token: &csrf,
        redirect_origin: &redirect_origin,
        scopes: &scopes,
    });
    Ok(build_csp_html_response(StatusCode::OK, &nonce, html))
}

pub async fn post_hosted_consent(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    body: Bytes,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let form: HostedConsentFormDto =
        parse_oauth_form_or_json(&headers, &body).map_err(|e| HttpApiError::new(e, cid))?;
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    let pid = caller.principal_id.ok_or_else(|| {
        HttpApiError::new(
            KernelError::Unauthorized("Phantom session required for consent".to_owned()),
            cid,
        )
    })?;
    let app =
        load_active_oidc_client(&state, &tenant, &form.client_id, &form.request_uri, cid).await?;

    let subj_key = format!("{pid}:{}", app.client_id);
    let now = Utc::now();
    verify_hosted_csrf_token(
        &state.csrf_secret,
        &form.csrf_token,
        "hosted_consent",
        tenant.id,
        &subj_key,
        &form.request_uri,
        now.timestamp(),
    )
    .map_err(|e| HttpApiError::new(e, cid))?;

    let issuer_url = format!(
        "{}/t/{}",
        state.config.issuer_base_url.trim_end_matches('/'),
        tenant.slug
    );
    if !form.decision.trim().eq_ignore_ascii_case("approve") {
        let par = state
            .authn_repo
            .consume_par_request(tenant.id, &form.request_uri, now)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?
            .ok_or_else(|| {
                HttpApiError::new(
                    KernelError::Unauthorized("PAR request_uri expired or consumed".to_owned()),
                    cid,
                )
            })?;
        let loc = build_oauth_error_location(
            &par.redirect_uri,
            "access_denied",
            par.state.as_deref(),
            &issuer_url,
        )
        .map_err(|e| HttpApiError::new(e, cid))?;
        return Ok((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response());
    }

    let granted_scopes =
        resolve_requested_scope_preview(&state, tenant.id, &app, Some(&form.request_uri), None);
    state
        .authn_repo
        .upsert_oidc_consent(tenant.id, pid, &app.client_id, &granted_scopes)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;

    let is_admin = is_principal_tenant_admin(&state, tenant.id, &tenant.slug, pid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    complete_authorize_redirect(
        &state,
        &tenant,
        pid,
        caller.session_id,
        caller.amr,
        is_admin,
        AuthorizeQueryDto::from_par(app.client_id, form.request_uri),
        cid,
    )
    .await
}
