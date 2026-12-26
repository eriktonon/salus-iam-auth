use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_authn_oidc::{IntrospectionOutput, TenantOAuthContextPort, TokenGrantInput};
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError};
use serde::Deserialize;

use crate::auth_client::{merge_client_credentials, parse_oauth_form_or_json};
use crate::auth_dpop::verify_optional_token_endpoint_dpop;
use crate::auth_extract::{authenticate_request, extract_correlation_id};
use crate::auth_rbac::{authorize_tenant_scope, is_principal_tenant_admin};
use crate::bridges::ServerTenantOAuthBridge;
use crate::handlers::authn::resolve_tenant;
use crate::state::IamAppState;

#[derive(Debug, Deserialize)]
pub struct ClientTokenActionDto {
    pub token: String,
    #[serde(default)]
    pub token_type_hint: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
}

pub async fn handle_token(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    body: Bytes,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let mut req: TokenGrantInput =
        parse_oauth_form_or_json(&headers, &body).map_err(|e| HttpApiError::new(e, cid))?;
    merge_client_credentials(&headers, &mut req.client_id, &mut req.client_secret)
        .map_err(|e| HttpApiError::new(e, cid))?;
    req.dpop_jkt = verify_optional_token_endpoint_dpop(
        &state,
        &headers,
        "POST",
        &format!("/t/{tenant_slug}/oauth2/token"),
        cid,
    )?;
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
    body: Bytes,
) -> Result<Json<IntrospectionOutput>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let mut req: ClientTokenActionDto =
        parse_oauth_form_or_json(&headers, &body).map_err(|e| HttpApiError::new(e, cid))?;
    if merge_client_credentials(&headers, &mut req.client_id, &mut req.client_secret)
        .map_err(|e| HttpApiError::new(e, cid))?
    {
        verify_client_for_endpoint(&state, &tenant_slug, &req, true, cid).await?;
    } else {
        let _ = authorize_tenant_scope(
            &state,
            &headers,
            tenant.id,
            false,
            &["iam:admin", "iam:authz:check"],
            cid,
        )
        .await?;
    }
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
    body: Bytes,
) -> Result<Json<serde_json::Value>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let mut req: ClientTokenActionDto =
        parse_oauth_form_or_json(&headers, &body).map_err(|e| HttpApiError::new(e, cid))?;
    let (caller_cid, caller_pid) =
        if merge_client_credentials(&headers, &mut req.client_id, &mut req.client_secret)
            .map_err(|e| HttpApiError::new(e, cid))?
        {
            verify_client_for_endpoint(&state, &tenant_slug, &req, false, cid).await?;
            (req.client_id.as_deref(), None)
        } else {
            let caller =
                authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
            let is_adm = match caller.principal_id {
                Some(pid) => is_principal_tenant_admin(&state, tenant.id, &tenant.slug, pid)
                    .await
                    .map_err(|e| HttpApiError::new(e, cid))?,
                None => caller.scopes.iter().any(|s| s == "iam:admin"),
            };
            (None, if is_adm { None } else { caller.principal_id })
        };
    let _ = req.token_type_hint;
    state
        .oauth_service
        .revoke_token_authenticated(&tenant_slug, &req.token, caller_cid, caller_pid, Utc::now())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(serde_json::json!({"revoked": true})))
}

async fn verify_client_for_endpoint(
    state: &IamAppState,
    tenant_slug: &str,
    req: &ClientTokenActionDto,
    require_confidential: bool,
    cid: CorrelationId,
) -> Result<(), HttpApiError> {
    let client_id = req.client_id.as_deref().unwrap_or("");
    let bridge = ServerTenantOAuthBridge {
        tenant_repo: state.tenant_repo.clone(),
        authn_repo: state.authn_repo.clone(),
        authz_engine: state.authz_engine.clone(),
        argon2: state.argon2.clone(),
        envelope_vault: state.envelope_vault.clone(),
        issuer_base_url: state.config.issuer_base_url.clone(),
    };
    let ctx = bridge
        .resolve_client_and_verify_secret(tenant_slug, client_id, req.client_secret.as_deref())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    if require_confidential && !ctx.is_confidential {
        return Err(HttpApiError::new(
            KernelError::Forbidden("token introspection requires confidential client".into()),
            cid,
        ));
    }
    Ok(())
}
