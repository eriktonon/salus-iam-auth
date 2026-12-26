use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use kernel_observability::HttpApiError;
use kernel_pqc::{
    ALG_ED25519_RFC9864, PqcJwksDocument, SUITE_SIG_HYBRID, SUITE_SIG_MLDSA65_AKP,
    SUITE_SIG_RFC10073, StandardJwksDocument,
};
use kernel_types::KernelError;
use serde::Serialize;

use crate::auth_extract::extract_correlation_id;
use crate::state::IamAppState;

/// Full OpenID Connect Discovery 1.0 + OAuth 2.1 + RFC 9449 PQC DPoP metadata (`F-14`, `AD-11`, `AD-12`).
#[derive(Debug, Serialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub pushed_authorization_request_endpoint: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
    pub jwks_uri: String,
    pub pqc_jwks_uri: String,
    pub response_types_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    pub scopes_supported: Vec<&'static str>,
    pub claims_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub dpop_signing_alg_values_supported: Vec<&'static str>,
    pub token_exchange_pqc_suites_supported: Vec<&'static str>,
    pub authorization_response_iss_parameter_supported: bool,
}

pub async fn get_oidc_discovery(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Json<OidcDiscoveryDoc>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tenant = state
        .tenant_repo
        .find_tenant_by_slug(&tenant_slug)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::NotFound(format!("tenant '{tenant_slug}' not found")),
                cid,
            )
        })?;
    let base = format!(
        "{}/t/{}",
        state.config.issuer_base_url.trim_end_matches('/'),
        tenant.slug
    );
    Ok(Json(OidcDiscoveryDoc {
        issuer: base.clone(),
        authorization_endpoint: format!("{base}/oauth2/authorize"),
        token_endpoint: format!("{base}/oauth2/token"),
        userinfo_endpoint: format!("{base}/oauth2/userinfo"),
        pushed_authorization_request_endpoint: format!("{base}/oauth2/par"),
        introspection_endpoint: format!("{base}/oauth2/introspect"),
        revocation_endpoint: format!("{base}/oauth2/revoke"),
        jwks_uri: format!("{base}/.well-known/jwks.json"),
        pqc_jwks_uri: format!("{base}/.well-known/pqc-jwks.json"),
        response_types_supported: vec!["code"],
        subject_types_supported: vec!["public"],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        grant_types_supported: vec![
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ],
        scopes_supported: vec!["openid", "profile", "email", "offline_access"],
        claims_supported: vec![
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "at_hash",
            "amr",
            "email",
            "email_verified",
            "name",
            "preferred_username",
            "groups",
            "roles",
            "cnf",
        ],
        code_challenge_methods_supported: vec!["S256"],
        id_token_signing_alg_values_supported: vec!["EdDSA", ALG_ED25519_RFC9864],
        dpop_signing_alg_values_supported: vec![
            SUITE_SIG_MLDSA65_AKP,
            SUITE_SIG_RFC10073,
            ALG_ED25519_RFC9864,
            "EdDSA",
        ],
        token_exchange_pqc_suites_supported: vec![
            SUITE_SIG_RFC10073,
            SUITE_SIG_MLDSA65_AKP,
            SUITE_SIG_HYBRID,
        ],
        authorization_response_iss_parameter_supported: true,
    }))
}

pub async fn get_standard_jwks(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Json<StandardJwksDocument>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let doc = state
        .tenant_service
        .serve_standard_jwks(&tenant_slug)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(doc))
}

pub async fn get_pqc_jwks(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_slug): Path<String>,
) -> Result<Json<PqcJwksDocument>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let doc = state
        .tenant_service
        .serve_pqc_jwks(&tenant_slug)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(doc))
}
