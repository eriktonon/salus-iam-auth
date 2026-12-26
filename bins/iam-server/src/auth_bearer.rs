use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_authn_oidc::PrincipalStatus;
use bc_tenants::{build_pqc_jwks, build_standard_jwks};
use chrono::Utc;
use iam_pqc_sdk::{TokenVerificationOptions, verify_eddsa_oidc_jwt, verify_pqc_access_token};
use kernel_observability::HttpApiError;
use kernel_pqc::{SUITE_SIG_EDDSA, SUITE_SIG_HYBRID, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};
use subtle::ConstantTimeEq;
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
    verify_token_caller(
        state,
        raw_token,
        None,
        expected_tenant,
        require_hybrid_pqc,
        cid,
    )
    .await
}

pub(crate) async fn verify_token_caller(
    state: &IamAppState,
    raw_token: &str,
    presented_dpop_jkt: Option<&str>,
    expected_tenant: Option<TenantId>,
    require_hybrid_pqc: bool,
    cid: CorrelationId,
) -> Result<ResolvedCaller, HttpApiError> {
    let segments: Vec<&str> = raw_token.split('.').collect();
    if !matches!(segments.len(), 3 | 4) {
        return Err(HttpApiError::new(
            KernelError::Unauthorized("malformed JWT segment count".to_owned()),
            cid,
        ));
    }
    let hdr_bytes = URL_SAFE_NO_PAD.decode(segments[0]).map_err(|_| {
        HttpApiError::new(
            KernelError::Unauthorized("invalid JOSE header base64".to_owned()),
            cid,
        )
    })?;
    let hdr_val: serde_json::Value = serde_json::from_slice(&hdr_bytes).map_err(|_| {
        HttpApiError::new(
            KernelError::Unauthorized("invalid JOSE header JSON".to_owned()),
            cid,
        )
    })?;
    let alg = hdr_val
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let is_pqc_token =
        segments.len() == 4 || matches!(alg, SUITE_SIG_RFC10073 | SUITE_SIG_MLDSA65_AKP);

    if require_hybrid_pqc && !is_pqc_token {
        return Err(HttpApiError::new(
            KernelError::Forbidden(
                "endpoint requires PQC access token (RFC 10073, ML-DSA-65, or SovereignHybridPQC)"
                    .to_owned(),
            ),
            cid,
        ));
    }

    let payload_bytes = URL_SAFE_NO_PAD.decode(segments[1]).map_err(|_| {
        HttpApiError::new(
            KernelError::Unauthorized("invalid JWT payload base64".to_owned()),
            cid,
        )
    })?;
    let val: serde_json::Value = serde_json::from_slice(&payload_bytes).map_err(|_| {
        HttpApiError::new(
            KernelError::Unauthorized("invalid JWT payload JSON".to_owned()),
            cid,
        )
    })?;
    if val.get("token_use").and_then(|v| v.as_str()) == Some("id") {
        return Err(HttpApiError::new(
            KernelError::Unauthorized(
                "OIDC id_token is forbidden for API authentication".to_owned(),
            ),
            cid,
        ));
    }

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
            KernelError::Forbidden("cross-tenant token rejected".to_owned()),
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
    let matched_aud = resolve_authorized_audience(state, tid, &val, base_url, &issuer, cid).await?;

    let keys = state
        .tenant_repo
        .list_verifying_keys(tid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let opts = TokenVerificationOptions::new(issuer, matched_aud, Utc::now());

    let (claims, fmt, suite) = if is_pqc_token {
        let pqc_jwks = build_pqc_jwks(&keys);
        let c = verify_pqc_access_token(raw_token, &pqc_jwks, &opts).map_err(|e| {
            HttpApiError::new(
                KernelError::Unauthorized(format!("PQC token verify failed: {e}")),
                cid,
            )
        })?;
        match alg {
            SUITE_SIG_RFC10073 => (c, "pqc_rfc10073_composite", SUITE_SIG_RFC10073),
            SUITE_SIG_MLDSA65_AKP => (c, "pqc_mldsa65_akp", SUITE_SIG_MLDSA65_AKP),
            _ => (c, "hybrid_pqc_mldsa65", SUITE_SIG_HYBRID),
        }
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

    if claims.token_use.as_deref() == Some("id") {
        return Err(HttpApiError::new(
            KernelError::Unauthorized(
                "OIDC id_token is forbidden for API authentication".to_owned(),
            ),
            cid,
        ));
    }
    enforce_dpop_cnf_binding(&claims.cnf, presented_dpop_jkt, cid)?;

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

fn enforce_dpop_cnf_binding(
    cnf: &Option<kernel_pqc::JwtConfirmationClaim>,
    presented_dpop_jkt: Option<&str>,
    cid: CorrelationId,
) -> Result<(), HttpApiError> {
    match (cnf, presented_dpop_jkt) {
        (Some(_), None) => Err(HttpApiError::new(
            KernelError::Unauthorized(
                "DPoP-bound token cannot be downgraded to Authorization: Bearer".to_owned(),
            ),
            cid,
        )),
        (Some(c), Some(jkt)) if !bool::from(c.jkt.as_bytes().ct_eq(jkt.as_bytes())) => {
            Err(HttpApiError::new(
                KernelError::Unauthorized("DPoP proof jkt mismatches token cnf.jkt".to_owned()),
                cid,
            ))
        }
        (None, Some(_)) => Err(HttpApiError::new(
            KernelError::Unauthorized(
                "unconstrained token rejected under Authorization: DPoP".to_owned(),
            ),
            cid,
        )),
        _ => Ok(()),
    }
}

async fn resolve_authorized_audience(
    state: &IamAppState,
    tid: TenantId,
    val: &serde_json::Value,
    base_url: &str,
    issuer: &str,
    cid: CorrelationId,
) -> Result<String, HttpApiError> {
    let trusted = [
        state.config.control_plane_audience.as_str(),
        "sovereign-iam-api",
        "urn:sovereign:iam:api",
        base_url,
        issuer,
    ];
    let token_auds: Vec<&str> = match val.get("aud") {
        Some(serde_json::Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str()).collect(),
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        _ => Vec::new(),
    };
    if let Some(aud) = trusted.iter().copied().find(|exp| token_auds.contains(exp)) {
        return Ok(aud.to_owned());
    }
    for cand in &token_auds {
        if cand.starts_with("siam_")
            && let Some(app) = state
                .tenant_repo
                .find_client_app(tid, cand)
                .await
                .map_err(|e| HttpApiError::new(e, cid))?
            && app.status == "active"
        {
            return Ok(app.client_id);
        }
    }
    Err(HttpApiError::new(
        KernelError::Unauthorized(
            "JWT audience is not authorized for Sovereign IAM Control Plane".to_owned(),
        ),
        cid,
    ))
}
