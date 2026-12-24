use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use bc_bot_defense::{
    ClientCapability, DefenseProof, IssueChallengeInput, ProtectedAction, VerifyProofInput,
};
use chrono::Utc;
use kernel_observability::HttpApiError;
use kernel_pqc::{PqcJwksDocument, SUITE_SIG_HYBRID, StandardJwksDocument};
use kernel_types::KernelError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_extract::{
    PeerClientIp, extract_client_ip, extract_correlation_id, extract_tls_pqc_signal,
};
use crate::state::IamAppState;

#[derive(Debug, Deserialize)]
pub struct DefenseChallengeReqDto {
    pub tenant_slug: String,
    pub action: String,
    pub client_capabilities: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DefenseChallengeRespDto {
    pub challenge_id: Uuid,
    pub required_tier: String,
    pub nonce_b64u: String,
    pub hmac_tag_b64u: String,
    pub accessible_instructions: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct DefenseProofDto {
    pub kind: String,
    pub nonce_b64u: String,
    pub hmac_tag_b64u: Option<String>,
    pub timestamp_unix: Option<i64>,
    pub device_ed25519_pub_b64u: Option<String>,
    pub device_mldsa65_pub_b64u: Option<String>,
    pub ed25519_sig_b64u: Option<String>,
    pub mldsa65_sig_b64u: Option<String>,
    pub issuer_key_id: Option<String>,
    pub token_ed25519_sig_b64u: Option<String>,
    pub token_mldsa65_sig_b64u: Option<String>,
    pub privacy_pass_token_b64u: Option<String>,
    pub external_verifier_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DefenseVerifyReqDto {
    pub challenge_id: Uuid,
    pub tenant_slug: String,
    pub action: String,
    pub proof: DefenseProofDto,
}

#[derive(Debug, Serialize)]
pub struct DefenseVerifyRespDto {
    pub attestation_token: String,
    pub verified_tier: String,
    pub single_use: bool,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub pushed_authorization_request_endpoint: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
    pub jwks_uri: String,
    pub pqc_jwks_uri: String,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub token_exchange_pqc_suites_supported: Vec<&'static str>,
}

fn parse_capability(raw: &str) -> Option<ClientCapability> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).ok()
}

pub async fn issue_defense_challenge(
    State(state): State<Arc<IamAppState>>,
    peer: Option<Extension<PeerClientIp>>,
    headers: HeaderMap,
    Json(req): Json<DefenseChallengeReqDto>,
) -> Result<Json<DefenseChallengeRespDto>, HttpApiError> {
    let peer_ip = peer.map(|Extension(p)| p);
    let cid = extract_correlation_id(None, &headers);
    let tenant = state
        .tenant_repo
        .find_tenant_by_slug(&req.tenant_slug)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::NotFound(format!("tenant '{}' not found", req.tenant_slug)),
                cid,
            )
        })?;
    let action = ProtectedAction::parse(&req.action).map_err(|e| HttpApiError::new(e, cid))?;
    let caps = req
        .client_capabilities
        .iter()
        .filter_map(|c| parse_capability(c))
        .collect();
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map_or_else(|| state.config.webauthn_origin.clone(), str::to_owned);
    let issued = state
        .bot_defense
        .issue_challenge(IssueChallengeInput {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug,
            action,
            client_ip: extract_client_ip(peer_ip, &headers, &state.config),
            identifier_sha256: None,
            tls_pqc_negotiated: extract_tls_pqc_signal(peer_ip, &headers, &state.config),
            origin,
            client_capabilities: caps,
            now: Utc::now(),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(DefenseChallengeRespDto {
        challenge_id: issued.challenge_id,
        required_tier: issued.required_tier.as_str().to_owned(),
        nonce_b64u: issued.nonce_b64u,
        hmac_tag_b64u: issued.hmac_tag_b64u,
        accessible_instructions: issued.accessible_instructions,
        expires_at: issued.expires_at,
    }))
}

pub async fn verify_defense_proof(
    State(state): State<Arc<IamAppState>>,
    peer: Option<Extension<PeerClientIp>>,
    headers: HeaderMap,
    Json(req): Json<DefenseVerifyReqDto>,
) -> Result<Json<DefenseVerifyRespDto>, HttpApiError> {
    let peer_ip = peer.map(|Extension(p)| p);
    let cid = extract_correlation_id(None, &headers);
    let tenant = state
        .tenant_repo
        .find_tenant_by_slug(&req.tenant_slug)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::NotFound(format!("tenant '{}' not found", req.tenant_slug)),
                cid,
            )
        })?;
    let action = ProtectedAction::parse(&req.action).map_err(|e| HttpApiError::new(e, cid))?;
    let now = Utc::now();
    let proof = match req.proof.kind.as_str() {
        "hmac_nonce_v1" => DefenseProof::HmacNonceV1 {
            nonce_b64u: req.proof.nonce_b64u,
            hmac_tag_b64u: req.proof.hmac_tag_b64u.unwrap_or_default(),
        },
        "pqc_device_attest_v1" => DefenseProof::PqcDeviceAttestV1 {
            nonce_b64u: req.proof.nonce_b64u,
            hmac_tag_b64u: req.proof.hmac_tag_b64u.unwrap_or_default(),
            timestamp_unix: req.proof.timestamp_unix.unwrap_or_else(|| now.timestamp()),
            device_ed25519_pub_b64u: req.proof.device_ed25519_pub_b64u.unwrap_or_default(),
            device_mldsa65_pub_b64u: req.proof.device_mldsa65_pub_b64u.unwrap_or_default(),
            ed25519_sig_b64u: req.proof.ed25519_sig_b64u.unwrap_or_default(),
            mldsa65_sig_b64u: req.proof.mldsa65_sig_b64u.unwrap_or_default(),
        },
        "privacy_pass_v1" => {
            let _ = req.proof.privacy_pass_token_b64u;
            DefenseProof::PrivacyPassV1 {
                nonce_b64u: req.proof.nonce_b64u,
                hmac_tag_b64u: req.proof.hmac_tag_b64u.unwrap_or_default(),
                issuer_key_id: req.proof.issuer_key_id.unwrap_or_default(),
                token_ed25519_sig_b64u: req.proof.token_ed25519_sig_b64u.unwrap_or_default(),
                token_mldsa65_sig_b64u: req.proof.token_mldsa65_sig_b64u.unwrap_or_default(),
            }
        }
        "external_tier2_v1" => DefenseProof::ExternalTier2V1 {
            nonce_b64u: req.proof.nonce_b64u,
            hmac_tag_b64u: req.proof.hmac_tag_b64u.unwrap_or_default(),
            external_verifier_token: req.proof.external_verifier_token.unwrap_or_default(),
        },
        other => {
            return Err(HttpApiError::new(
                KernelError::validation(format!("unsupported defense proof kind '{other}'")),
                cid,
            ));
        }
    };
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map_or_else(|| state.config.webauthn_origin.clone(), str::to_owned);
    let verified = state
        .bot_defense
        .verify_proof(VerifyProofInput {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug,
            challenge_id: req.challenge_id,
            action,
            origin,
            client_ip: extract_client_ip(peer_ip, &headers, &state.config),
            tls_pqc_negotiated: extract_tls_pqc_signal(peer_ip, &headers, &state.config),
            proof,
            now,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(DefenseVerifyRespDto {
        attestation_token: verified.attestation_token,
        verified_tier: verified.verified_tier,
        single_use: verified.single_use,
        expires_at: verified.expires_at,
    }))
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
        pushed_authorization_request_endpoint: format!("{base}/oauth2/par"),
        introspection_endpoint: format!("{base}/oauth2/introspect"),
        revocation_endpoint: format!("{base}/oauth2/revoke"),
        jwks_uri: format!("{base}/.well-known/jwks.json"),
        pqc_jwks_uri: format!("{base}/.well-known/pqc-jwks.json"),
        code_challenge_methods_supported: vec!["S256"],
        id_token_signing_alg_values_supported: vec!["EdDSA"],
        token_exchange_pqc_suites_supported: vec![SUITE_SIG_HYBRID],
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
