use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_authn_oidc::{AuthorizeCodeInput, ParCreatedOutput, ParRequestInput, sha256_hex_digest};
use bc_tenants::TenantRecord;
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError, PrincipalId, SessionId};
use serde::Deserialize;

use crate::auth_client::{merge_client_credentials, parse_oauth_form_or_json};
use crate::auth_dpop::verify_optional_token_endpoint_dpop;
use crate::auth_extract::{authenticate_request, extract_correlation_id};
use crate::auth_rbac::is_principal_tenant_admin;
use crate::handlers::authn::resolve_tenant;
use crate::handlers::hosted_consent::principal_needs_consent;
use crate::handlers::hosted_par::ensure_validated_300s_par;
pub use crate::handlers::oauth21_tokens::{handle_introspect, handle_revoke, handle_token};
use crate::state::IamAppState;
use crate::ui::{ParPreview, build_oauth_callback_location, build_relative_ui_url};

#[derive(Debug, Deserialize)]
pub struct AuthorizeQueryDto {
    pub client_id: String,
    pub request_uri: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

impl AuthorizeQueryDto {
    #[must_use]
    pub fn from_par(client_id: String, request_uri: String) -> Self {
        Self {
            client_id,
            request_uri: Some(request_uri),
            redirect_uri: None,
            response_type: None,
            scope: None,
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ParReqDto {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
}

pub(crate) fn requests_privileged_scope(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|s| s.starts_with("iam:") || s.starts_with("scim:"))
}

fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| {
            let lower = a.to_ascii_lowercase();
            lower.contains("text/html") || lower.contains("application/xhtml+xml")
        })
}

pub async fn handle_par(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<ParCreatedOutput>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let mut dto: ParReqDto =
        parse_oauth_form_or_json(&headers, &body).map_err(|e| HttpApiError::new(e, cid))?;
    merge_client_credentials(&headers, &mut dto.client_id, &mut dto.client_secret)
        .map_err(|e| HttpApiError::new(e, cid))?;
    let client_id = dto.client_id.ok_or_else(|| {
        HttpApiError::new(
            KernelError::validation_field("client_id", "client_id is required"),
            cid,
        )
    })?;
    let dpop_jkt = verify_optional_token_endpoint_dpop(
        &state,
        &headers,
        "POST",
        &format!("/t/{tenant_slug}/oauth2/par"),
        cid,
    )?;
    let now = Utc::now();
    let out = state
        .oauth_service
        .create_par(
            &tenant_slug,
            ParRequestInput {
                client_id: client_id.clone(),
                client_secret: dto.client_secret,
                redirect_uri: dto.redirect_uri.clone(),
                response_type: dto.response_type,
                scope: dto.scope.clone(),
                state: dto.state.clone(),
                nonce: dto.nonce,
                code_challenge: dto.code_challenge,
                code_challenge_method: dto.code_challenge_method,
                dpop_jkt,
            },
            now,
        )
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    state.par_previews.insert(
        tenant.id,
        out.request_uri.clone(),
        ParPreview {
            client_id,
            redirect_uri: dto.redirect_uri,
            scope: dto.scope,
            state: dto.state,
            expires_at_ts: now.timestamp().saturating_add(out.expires_in),
        },
        now.timestamp(),
    );
    Ok((StatusCode::CREATED, Json(out)))
}

pub async fn handle_authorize(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Query(q): Query<AuthorizeQueryDto>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let html_browser = accepts_html(&headers);

    let caller = match authenticate_request(&state, &headers, Some(tenant.id), false, cid).await {
        Ok(c) if c.principal_id.is_some() => c,
        Ok(_) => {
            if !html_browser {
                return Err(HttpApiError::new(
                    KernelError::Unauthorized(
                        "Phantom session required for /oauth2/authorize".into(),
                    ),
                    cid,
                ));
            }
            let ruri = ensure_validated_300s_par(&state, &tenant, &q, cid).await?;
            let loc =
                build_relative_ui_url(&format!("/t/{}/login", tenant.slug), &q.client_id, &ruri);
            return Ok((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response());
        }
        Err(err) => {
            if !html_browser {
                return Err(err);
            }
            let ruri = ensure_validated_300s_par(&state, &tenant, &q, cid).await?;
            let loc =
                build_relative_ui_url(&format!("/t/{}/login", tenant.slug), &q.client_id, &ruri);
            return Ok((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response());
        }
    };
    let pid = caller.principal_id.ok_or_else(|| {
        HttpApiError::new(KernelError::Unauthorized("missing principal".into()), cid)
    })?;
    let is_admin = is_principal_tenant_admin(&state, tenant.id, &tenant.slug, pid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    if !is_admin && q.scope.as_deref().is_some_and(requests_privileged_scope) {
        return Err(HttpApiError::new(
            KernelError::Forbidden(
                "non-admin principal cannot authorize privileged iam:* or scim:* scopes".into(),
            ),
            cid,
        ));
    }

    if html_browser
        && let Some(app) = state
            .tenant_repo
            .find_client_app(tenant.id, &q.client_id)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?
        && principal_needs_consent(
            &state,
            tenant.id,
            pid,
            &app,
            q.request_uri.as_deref(),
            q.scope.as_deref(),
        )
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
    {
        let ruri = ensure_validated_300s_par(&state, &tenant, &q, cid).await?;
        let loc =
            build_relative_ui_url(&format!("/t/{}/consent", tenant.slug), &q.client_id, &ruri);
        return Ok((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response());
    }

    complete_authorize_redirect(
        &state,
        &tenant,
        pid,
        caller.session_id,
        caller.amr,
        is_admin,
        q,
        cid,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn complete_authorize_redirect(
    state: &IamAppState,
    tenant: &TenantRecord,
    principal_id: PrincipalId,
    session_id: Option<SessionId>,
    amr: Vec<String>,
    is_admin: bool,
    q: AuthorizeQueryDto,
    cid: CorrelationId,
) -> Result<Response, HttpApiError> {
    let now = Utc::now();
    let issued = state
        .oauth_service
        .authorize_code(
            &tenant.slug,
            AuthorizeCodeInput {
                tenant_id: tenant.id,
                principal_id,
                session_id,
                amr,
                client_id: q.client_id,
                request_uri: q.request_uri,
                redirect_uri: q.redirect_uri,
                response_type: q.response_type,
                scope: q.scope,
                state: q.state,
                oidc_nonce: q.nonce,
                code_challenge: q.code_challenge,
                code_challenge_method: q.code_challenge_method,
                dpop_jkt: None,
            },
            now,
        )
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    if !is_admin && requests_privileged_scope(&issued.scope) {
        let _ = state
            .authn_repo
            .consume_auth_code(tenant.id, &sha256_hex_digest(&issued.code), now)
            .await;
        return Err(HttpApiError::new(
            KernelError::Forbidden(
                "non-admin principal cannot authorize privileged iam:* or scim:* scopes".into(),
            ),
            cid,
        ));
    }
    let issuer_url = format!(
        "{}/t/{}",
        state.config.issuer_base_url.trim_end_matches('/'),
        tenant.slug
    );
    let loc = build_oauth_callback_location(
        &issued.redirect_uri,
        &issued.code,
        issued.state.as_deref(),
        &issuer_url,
    )
    .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response())
}
