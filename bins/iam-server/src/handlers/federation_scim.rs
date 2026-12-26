use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bc_authn_oidc::{
    NewPhantomSession, build_phantom_set_cookie_header_with_policy, sha256_hex_digest,
};
use bc_bot_defense::ProtectedAction;
use bc_federation_scim::{
    CreateIdentityProviderInput, FederatedExchangeInput, IdentityProviderRecord, ProviderKind,
};
use chrono::{Duration, Utc};
use kernel_observability::HttpApiError;
use kernel_pqc::{SUITE_TLS_HYBRID, fill_os_random};
use kernel_types::{PaginationQuery, SessionId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_extract::{
    PeerClientIp, enforce_bot_defense_gate, extract_client_ip, extract_correlation_id,
};
use crate::auth_rbac::authorize_tenant_scope;
use crate::handlers::authn::{LoginRespDto, SessionSummaryDto, resolve_tenant};
use crate::handlers::tenants::PaginatedResponse;
use crate::handlers::users_admin_roles::resolve_principal_direct_roles;
use crate::state::IamAppState;

#[derive(Debug, Deserialize)]
pub struct CreateUpstreamIdpDto {
    pub provider_kind: String,
    pub name: String,
    pub enabled: bool,
    pub issuer_or_ldaps_url: Option<String>,
    pub client_id_or_bind_dn: Option<String>,
    pub base_dn: Option<String>,
    pub hosted_domain: Option<String>,
    #[serde(default)]
    pub allowed_github_orgs: Vec<String>,
    pub immutable_subject_claim: Option<String>,
    pub auto_merge_by_email: bool,
    pub secret_vault_ref: String,
    pub scim_bearer_vault_ref: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UpstreamIdpSummaryDto {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider_kind: String,
    pub name: String,
    pub enabled: bool,
    pub immutable_subject_claim: String,
    pub auto_merge_by_email: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<IdentityProviderRecord> for UpstreamIdpSummaryDto {
    fn from(r: IdentityProviderRecord) -> Self {
        Self {
            id: r.id,
            tenant_id: r.tenant_id.as_uuid(),
            provider_kind: r.provider_kind.as_str().to_owned(),
            name: r.name,
            enabled: r.enabled,
            immutable_subject_claim: r.immutable_subject_claim,
            auto_merge_by_email: r.auto_merge_by_email,
            created_at: r.created_at,
        }
    }
}

pub async fn list_upstream_idps(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<PaginatedResponse<UpstreamIdpSummaryDto>>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    let p = page.validate().map_err(|e| HttpApiError::new(e, cid))?;
    let (items, total) = state
        .federation_service
        .list_idps(tid, p.page, p.limit)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(PaginatedResponse {
        data: items.into_iter().map(UpstreamIdpSummaryDto::from).collect(),
        total,
        page: p.page,
        limit: p.limit,
    }))
}

pub async fn create_upstream_idp(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<CreateUpstreamIdpDto>,
) -> Result<(StatusCode, Json<UpstreamIdpSummaryDto>), HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:tenants:write"],
        cid,
    )
    .await?;
    let kind = ProviderKind::parse(&req.provider_kind).map_err(|e| HttpApiError::new(e, cid))?;
    let created = state
        .federation_service
        .register_idp(CreateIdentityProviderInput {
            tenant_id: tid,
            provider_kind: kind,
            name: req.name,
            enabled: req.enabled,
            issuer_or_ldaps_url: req
                .issuer_or_ldaps_url
                .unwrap_or_else(|| "https://idp.corp.internal".to_owned()),
            client_id_or_bind_dn: req
                .client_id_or_bind_dn
                .unwrap_or_else(|| "sovereign-iam-rp".to_owned()),
            base_dn: req.base_dn,
            ldap_user_filter_template: None,
            hosted_domain: req.hosted_domain,
            require_email_verified: true,
            allowed_github_orgs: req.allowed_github_orgs,
            scopes: vec![],
            pkce_s256_required: true,
            immutable_subject_claim: req.immutable_subject_claim,
            auto_merge_by_email: req.auto_merge_by_email,
            secret_vault_ref: req.secret_vault_ref,
            scim_bearer_vault_ref: req.scim_bearer_vault_ref,
            tls_ca_bundle_vault_ref: None,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok((
        StatusCode::CREATED,
        Json(UpstreamIdpSummaryDto::from(created)),
    ))
}

pub async fn exchange_federated_assertion(
    State(state): State<Arc<IamAppState>>,
    peer: Option<Extension<PeerClientIp>>,
    headers: HeaderMap,
    Path((tenant_slug, idp_id)): Path<(String, Uuid)>,
    Json(req): Json<FederatedExchangeInput>,
) -> Result<Response, HttpApiError> {
    let peer_ip = peer.map(|Extension(p)| p);
    let cid = extract_correlation_id(None, &headers);
    let tenant = resolve_tenant(&state, &tenant_slug, cid).await?;
    enforce_bot_defense_gate(
        &state,
        peer_ip,
        &headers,
        tenant.id,
        &tenant.slug,
        ProtectedAction::FederationExchange,
        req.ldap_username.as_deref(),
        cid,
    )
    .await?;
    let outcome = state
        .federation_service
        .exchange_federated_assertion(tenant.id, idp_id, req)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let mut sid_bytes = [0u8; 32];
    fill_os_random(&mut sid_bytes);
    let raw_token =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, sid_bytes);
    let now = Utc::now();
    let ttl = i64::from(tenant.session_ttl_seconds);
    let sess = state
        .authn_repo
        .create_phantom_session(NewPhantomSession {
            id: SessionId::new(),
            tenant_id: tenant.id,
            principal_id: outcome.principal_id,
            token_sha256: sha256_hex_digest(&raw_token),
            amr: outcome.amr.clone(),
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            client_ip: Some(extract_client_ip(peer_ip, &headers, &state.config).to_string()),
            transport_pqc_suite: SUITE_TLS_HYBRID.to_owned(),
            issued_at: now,
            expires_at: now + Duration::seconds(ttl),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let set_cookie =
        build_phantom_set_cookie_header_with_policy(&raw_token, ttl, state.config.cookie_secure());
    let mfa_totp_enabled = state
        .authn_repo
        .find_principal_by_id(tenant.id, outcome.principal_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .is_some_and(|p| p.mfa_totp_enabled);
    let direct_roles = resolve_principal_direct_roles(
        &state,
        tenant.id,
        &tenant.slug,
        outcome.principal_id,
        &sess.scopes,
    )
    .await
    .map_err(|e| HttpApiError::new(e, cid))?;
    let body = LoginRespDto {
        principal_id: outcome.principal_id.as_uuid(),
        tenant_id: tenant.id.as_uuid(),
        email: outcome.email.clone(),
        display_name: outcome.display_name.unwrap_or(outcome.email),
        mfa_totp_enabled,
        amr: outcome.amr,
        direct_roles,
        session: SessionSummaryDto {
            session_id: sess.id.as_uuid(),
            issued_at: sess.issued_at,
            expires_at: sess.expires_at,
            transport_pqc_suite: sess.transport_pqc_suite,
        },
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = http::HeaderValue::from_str(&set_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}
