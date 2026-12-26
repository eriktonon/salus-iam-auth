use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_authn_oidc::{
    PasskeyAuthFinishInput, PasskeyRegisterFinishInput, build_phantom_set_cookie_header_with_policy,
};
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_types::KernelError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_extract::{
    PeerClientIp, authenticate_request, extract_client_ip, extract_correlation_id,
};
use crate::handlers::authn::{LoginRespDto, SessionSummaryDto, resolve_tenant};
use crate::handlers::users_admin_roles::resolve_principal_direct_roles;
use crate::state::IamAppState;

#[derive(Debug, Serialize)]
pub struct PasskeyChallengeRespDto {
    pub ceremony_id: Uuid,
    pub options: serde_json::Value,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct PasskeyCredentialInner {
    pub credential_id_b64u: String,
    pub public_key_cose_b64u: Option<String>,
    pub client_data_json_b64u: String,
    pub authenticator_data_b64u: String,
    pub signature_b64u: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PasskeyFinishDto {
    pub ceremony_id: Uuid,
    pub label: Option<String>,
    pub credential: PasskeyCredentialInner,
}

pub async fn begin_passkey_register(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Json<PasskeyChallengeRespDto>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    let pid = caller.principal_id.ok_or_else(|| {
        HttpApiError::new(
            KernelError::Unauthorized("session required".to_owned()),
            cid,
        )
    })?;
    let issued = state
        .passkey_service
        .begin_registration(
            tenant.id,
            pid,
            &state.config.webauthn_rp_id,
            &state.config.webauthn_origin,
            Utc::now(),
        )
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(PasskeyChallengeRespDto {
        ceremony_id: issued.ceremony_id,
        options: serde_json::json!({
            "challenge": issued.challenge_b64u,
            "rp": {"id": issued.rp_id, "name": tenant.display_name},
        }),
        expires_at: issued.expires_at,
    }))
}

pub async fn finish_passkey_register(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<PasskeyFinishDto>,
) -> Result<(StatusCode, Json<serde_json::Value>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let caller = authenticate_request(&state, &headers, Some(tenant.id), false, cid).await?;
    let pid = caller.principal_id.ok_or_else(|| {
        HttpApiError::new(
            KernelError::Unauthorized("session required".to_owned()),
            cid,
        )
    })?;
    let rec = state
        .passkey_service
        .finish_registration(PasskeyRegisterFinishInput {
            ceremony_id: req.ceremony_id,
            tenant_id: tenant.id,
            principal_id: pid,
            credential_id_b64u: req.credential.credential_id_b64u,
            public_key_cose_b64u: req.credential.public_key_cose_b64u.unwrap_or_default(),
            client_data_json_b64u: req.credential.client_data_json_b64u,
            authenticator_data_b64u: req.credential.authenticator_data_b64u,
            label: req.label.unwrap_or_else(|| "Hardware Passkey".to_owned()),
            now: Utc::now(),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "credential_id_b64u": rec.credential_id_b64u,
            "label": rec.label,
            "sign_count": rec.sign_count,
            "created_at": rec.created_at,
        })),
    ))
}

pub async fn begin_passkey_auth(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Json<PasskeyChallengeRespDto>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let issued = state
        .passkey_service
        .begin_authentication(
            tenant.id,
            &state.config.webauthn_rp_id,
            &state.config.webauthn_origin,
            Utc::now(),
        )
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(PasskeyChallengeRespDto {
        ceremony_id: issued.ceremony_id,
        options: serde_json::json!({"challenge": issued.challenge_b64u, "rpId": issued.rp_id}),
        expires_at: issued.expires_at,
    }))
}

pub async fn finish_passkey_auth(
    State(state): State<Arc<IamAppState>>,
    peer: Option<Extension<PeerClientIp>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
    Json(req): Json<PasskeyFinishDto>,
) -> Result<Response, HttpApiError> {
    let peer_ip = peer.map(|Extension(p)| p);
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    let cookie = state
        .passkey_service
        .finish_authentication(PasskeyAuthFinishInput {
            ceremony_id: req.ceremony_id,
            tenant_id: tenant.id,
            credential_id_b64u: req.credential.credential_id_b64u,
            client_data_json_b64u: req.credential.client_data_json_b64u,
            authenticator_data_b64u: req.credential.authenticator_data_b64u,
            signature_b64u: req.credential.signature_b64u.unwrap_or_default(),
            session_ttl_seconds: i64::from(tenant.session_ttl_seconds),
            client_ip: Some(extract_client_ip(peer_ip, &headers, &state.config).to_string()),
            now: Utc::now(),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let p = state
        .authn_repo
        .find_principal_by_id(tenant.id, cookie.session.principal_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(KernelError::NotFound("principal not found".to_owned()), cid)
        })?;
    let direct_roles = resolve_principal_direct_roles(
        &state,
        tenant.id,
        &tenant.slug,
        p.id,
        &cookie.session.scopes,
    )
    .await
    .map_err(|e| HttpApiError::new(e, cid))?;
    let body = LoginRespDto {
        principal_id: p.id.as_uuid(),
        tenant_id: tenant.id.as_uuid(),
        email: p.email,
        display_name: p.display_name,
        mfa_totp_enabled: p.mfa_totp_enabled,
        amr: cookie.session.amr,
        direct_roles,
        session: SessionSummaryDto {
            session_id: cookie.session.id.as_uuid(),
            issued_at: cookie.session.issued_at,
            expires_at: cookie.session.expires_at,
            transport_pqc_suite: cookie.session.transport_pqc_suite,
        },
    };
    let set_cookie = build_phantom_set_cookie_header_with_policy(
        &cookie.raw_token,
        i64::from(tenant.session_ttl_seconds),
        state.config.cookie_secure(),
    );
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = http::HeaderValue::from_str(&set_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}
