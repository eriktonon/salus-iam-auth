use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use kernel_observability::HttpApiError;

use crate::auth_dpop::extract_bearer_or_dpop_access_token;
use crate::auth_extract::extract_correlation_id;
use crate::state::IamAppState;

/// `GET` and `POST /t/{tenant_slug}/oauth2/userinfo` — OIDC Core §5.3 UserInfo endpoint
/// accepting both `Authorization: Bearer` and sender-constrained `Authorization: DPoP` (`F-14`, `AD-11`).
pub async fn handle_userinfo(
    State(state): State<Arc<IamAppState>>,
    method: Method,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let req_path = format!("/t/{tenant_slug}/oauth2/userinfo");
    let (raw_token, verified_dpop_jkt) = extract_bearer_or_dpop_access_token(
        &state,
        &headers,
        Some((method.as_str(), &req_path)),
        cid,
    )?;
    let claims = state
        .oauth_service
        .userinfo(
            &tenant_slug,
            &raw_token,
            verified_dpop_jkt.as_deref(),
            Utc::now(),
        )
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;

    Ok((
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(claims),
    )
        .into_response())
}
