use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_authn_oidc::PrincipalStatus;
use bc_tenants::{build_pqc_jwks, build_standard_jwks};
use chrono::Utc;
use iam_pqc_sdk::{TokenVerificationOptions, verify_eddsa_oidc_jwt, verify_hybrid_pqc_token};
use kernel_observability::HttpApiError;
use kernel_pqc::{SUITE_SIG_EDDSA, SUITE_SIG_HYBRID};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::auth_extract::ResolvedCaller;
use crate::state::IamAppState;

pub(crate) async fn verify_bearer_caller(
    state: &IamAppState,
    raw_token: &str,
    expected_tenant: Option<TenantId>,
    require_hybrid_pqc: bool,
    cid: CorrelationId,
) -> Result<ResolvedCaller, HttpApiError> {
    let dot_count = raw_token.chars().filter(|c| *c == '.').count();
    if require_hybrid_pqc && dot_count != 3 {
        return Err(HttpApiError::new(
            KernelError::Forbidden("endpoint requires 4-part HybridPqcBearer token".to_owned()),
            cid,
        ));
    }
    let seg = raw_token.split('.').nth(1).ok_or_else(|| {
        HttpApiError::new(KernelError::Unauthorized("malformed JWT".to_owned()), cid)
    })?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(seg).map_err(|_| {
        HttpApiError::new(
            KernelError::Unauthorized("invalid JWT base64".to_owned()),
            cid,
        )
    })?;
    let val: serde_json::Value = serde_json::from_slice(&payload_bytes).map_err(|_| {
        HttpApiError::new(
            KernelError::Unauthorized("invalid JWT JSON".to_owned()),
            cid,
        )
    })?;
    let tid_uuid = val
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("missing tenant_id claim".to_owned()),
                cid,
            )
        })?;
    let tid = TenantId::from_uuid(tid_uuid);
    if let Some(exp_tid) = expected_tenant
        && tid != exp_tid
    {
        return Err(HttpApiError::new(
            KernelError::Forbidden("cross-tenant Bearer token rejected".to_owned()),
            cid,
        ));
    }
    let tenant = state
        .tenant_repo
        .find_tenant_by_id(tid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("unknown token tenant".to_owned()),
                cid,
            )
        })?;
    let base_url = state.config.issuer_base_url.trim_end_matches('/');
    let issuer = format!("{base_url}/t/{}", tenant.slug);
    let trusted_audiences = [
        state.config.control_plane_audience.as_str(),
        "sovereign-iam-api",
        "urn:sovereign:iam:api",
        base_url,
        issuer.as_str(),
    ];
    let token_auds: Vec<&str> = match val.get("aud") {
        Some(serde_json::Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str()).collect(),
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        _ => Vec::new(),
    };
    let matched_trusted_aud = if let Some(aud) = trusted_audiences
        .iter()
        .copied()
        .find(|expected| token_auds.contains(expected))
    {
        aud.to_owned()
    } else {
        let mut db_client_aud: Option<String> = None;
        for cand in &token_auds {
            if cand.starts_with("siam_")
                && let Some(app) = state
                    .tenant_repo
                    .find_client_app(tid, cand)
                    .await
                    .map_err(|e| HttpApiError::new(e, cid))?
                && app.status == "active"
            {
                db_client_aud = Some(app.client_id);
                break;
            }
        }
        db_client_aud.ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized(
                    "JWT audience is not authorized for Sovereign IAM Control Plane".to_owned(),
                ),
                cid,
            )
        })?
    };

    let keys = state
        .tenant_repo
        .list_verifying_keys(tid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let now = Utc::now();
    let opts = TokenVerificationOptions::new(issuer, matched_trusted_aud, now);

    let (claims, fmt, suite) = if dot_count == 3 {
        let pqc_jwks = build_pqc_jwks(&keys);
        let c = verify_hybrid_pqc_token(raw_token, &pqc_jwks, &opts).map_err(|e| {
            HttpApiError::new(
                KernelError::Unauthorized(format!("hybrid PQC verify failed: {e}")),
                cid,
            )
        })?;
        (c, "hybrid_pqc_mldsa65", SUITE_SIG_HYBRID)
    } else {
        let std_jwks = build_standard_jwks(&keys);
        let c = verify_eddsa_oidc_jwt(raw_token, &std_jwks, &opts).map_err(|e| {
            HttpApiError::new(
                KernelError::Unauthorized(format!("EdDSA verify failed: {e}")),
                cid,
            )
        })?;
        (c, "oidc_eddsa", SUITE_SIG_EDDSA)
    };

    if let Ok(jti) = Uuid::parse_str(&claims.jti)
        && state
            .authn_repo
            .is_jti_revoked(tid, jti)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?
    {
        return Err(HttpApiError::new(
            KernelError::Unauthorized("token JTI has been revoked".to_owned()),
            cid,
        ));
    }
    let pid = Uuid::parse_str(&claims.sub)
        .ok()
        .map(PrincipalId::from_uuid);
    if let Some(p_id) = pid
        && let Some(p) = state
            .authn_repo
            .find_principal_by_id(tid, p_id)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?
        && p.status != PrincipalStatus::Active
    {
        return Err(HttpApiError::new(
            KernelError::Locked("principal account is locked or offboarded".to_owned()),
            cid,
        ));
    }
    let scopes = claims
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    Ok(ResolvedCaller {
        tenant_id: tid,
        principal_id: pid,
        session_id: None,
        raw_phantom_token: None,
        token_format: fmt,
        scopes,
        amr: claims.amr,
        transport_suite: suite.to_owned(),
    })
}
