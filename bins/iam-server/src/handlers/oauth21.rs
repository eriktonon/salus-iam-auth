use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_authn_oidc::{
    AuthorizeCodeInput, IntrospectionOutput, ParCreatedOutput, ParRequestInput, TokenGrantInput,
    sha256_hex_digest,
};
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_types::KernelError;
use serde::Deserialize;

use crate::auth_extract::{authenticate_request, extract_correlation_id};
use crate::auth_rbac::{authorize_tenant_scope, is_principal_tenant_admin};
use crate::handlers::authn::resolve_tenant;
use crate::state::IamAppState;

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

#[derive(Debug, Deserialize)]
pub struct IntrospectReqDto {
    pub token: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeReqDto {
    pub token: String,
    #[serde(default)]
    pub token_type_hint: Option<String>,
}

fn requests_privileged_scope(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|s| s.starts_with("iam:") || s.starts_with("scim:"))
}

pub async fn handle_par(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<ParRequestInput>,
) -> Result<(StatusCode, Json<ParCreatedOutput>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let out = state
        .oauth_service
        .create_par(&tenant_slug, req, Utc::now())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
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
    let caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    let pid = caller.principal_id.ok_or_else(|| {
        HttpApiError::new(
            KernelError::Unauthorized("Phantom session required for /oauth2/authorize".to_owned()),
            cid,
        )
    })?;
    let is_admin = is_principal_tenant_admin(&state, tenant.id, &tenant.slug, pid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    if !is_admin && q.scope.as_deref().is_some_and(requests_privileged_scope) {
        return Err(HttpApiError::new(
            KernelError::Forbidden(
                "non-admin principal cannot authorize privileged iam:* or scim:* scopes".to_owned(),
            ),
            cid,
        ));
    }
    let now = Utc::now();
    let issued = state
        .oauth_service
        .authorize_code(
            &tenant_slug,
            AuthorizeCodeInput {
                tenant_id: tenant.id,
                principal_id: pid,
                session_id: caller.session_id,
                amr: caller.amr,
                client_id: q.client_id,
                request_uri: q.request_uri,
                redirect_uri: q.redirect_uri,
                response_type: q.response_type,
                scope: q.scope,
                state: q.state,
                oidc_nonce: q.nonce,
                code_challenge: q.code_challenge,
                code_challenge_method: q.code_challenge_method,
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
                "non-admin principal cannot authorize privileged iam:* or scim:* scopes".to_owned(),
            ),
            cid,
        ));
    }
    let sep = if issued.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut loc = format!("{}{}code={}", issued.redirect_uri, sep, issued.code);
    if let Some(st) = issued.state {
        loc.push_str(&format!("&state={st}"));
    }
    Ok((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response())
}

pub async fn handle_token(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    body: Bytes,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let req: TokenGrantInput = if content_type.contains("application/x-www-form-urlencoded") {
        serde_urlencoded_parse(&body).map_err(|e| HttpApiError::new(e, cid))?
    } else {
        serde_json::from_slice(&body).map_err(|e| {
            HttpApiError::new(KernelError::validation(format!("invalid JSON: {e}")), cid)
        })?
    };
    let issued = state
        .oauth_service
        .exchange_token(&tenant_slug, req, Utc::now())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(issued),
    )
        .into_response())
}

pub async fn handle_introspect(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<IntrospectReqDto>,
) -> Result<Json<IntrospectionOutput>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tenant.id,
        false,
        &["iam:admin", "iam:authz:check"],
        cid,
    )
    .await?;
    let out = state
        .oauth_service
        .introspect_token(&tenant_slug, &req.token, Utc::now())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(out))
}

pub async fn handle_revoke(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<RevokeReqDto>,
) -> Result<Json<serde_json::Value>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let _caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    let _ = req.token_type_hint;
    state
        .oauth_service
        .revoke_token(&tenant_slug, &req.token, Utc::now())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(serde_json::json!({"revoked": true})))
}

fn serde_urlencoded_parse(body: &[u8]) -> Result<TokenGrantInput, KernelError> {
    let mut map = serde_json::Map::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        if k == "ttl_seconds"
            && let Ok(num) = v.parse::<i64>()
        {
            map.insert(k.into_owned(), serde_json::Value::Number(num.into()));
        } else {
            map.insert(k.into_owned(), serde_json::Value::String(v.into_owned()));
        }
    }
    serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|e| KernelError::validation(format!("invalid form body: {e}")))
}
