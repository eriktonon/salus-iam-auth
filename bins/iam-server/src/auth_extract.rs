use std::net::IpAddr;
use std::sync::atomic::Ordering;

use axum::http::HeaderMap;
use bc_audit_worm::{AuditEventCategory, AuditOutcome, NewAuditEvent};
use bc_authn_oidc::{
    AuthenticatedPrincipalView, PrincipalStatus, extract_phantom_cookie_token, sha256_hex_digest,
};
use bc_authz_zanzibar::ip_matches_cidr;
use bc_bot_defense::{DefenseRequestContext, DefenseVerdict, ProtectedAction};
use chrono::Utc;
use kernel_observability::{CORRELATION_ID_HEADER, HttpApiError, RequestTraceContext};
use kernel_pqc::SUITE_TLS_HYBRID;
use kernel_types::{CorrelationId, KernelError, PrincipalId, SessionId, TenantId};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth_bearer::verify_bearer_caller;
use crate::config::IamServerConfig;
use crate::state::IamAppState;

/// Kernel TCP/TLS peer IP extension attached by `serve_router_auto` (`[F-05]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerClientIp(pub IpAddr);

#[derive(Debug, Clone)]
pub struct ResolvedCaller {
    pub tenant_id: TenantId,
    pub principal_id: Option<PrincipalId>,
    pub session_id: Option<SessionId>,
    pub raw_phantom_token: Option<String>,
    pub token_format: &'static str,
    pub scopes: Vec<String>,
    pub amr: Vec<String>,
    pub transport_suite: String,
}

#[must_use]
pub fn extract_correlation_id(
    ext: Option<&RequestTraceContext>,
    headers: &HeaderMap,
) -> CorrelationId {
    if let Some(ctx) = ext {
        return ctx.correlation_id;
    }
    headers
        .get(CORRELATION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .map_or_else(CorrelationId::new, CorrelationId::from_uuid)
}

fn is_trusted_proxy_peer(socket_ip: IpAddr, cfg: &IamServerConfig) -> bool {
    cfg.trust_proxy_headers
        && cfg
            .trusted_proxy_cidrs
            .iter()
            .any(|cidr| ip_matches_cidr(socket_ip, cidr))
}

/// Resolves client IP securely: ignores `X-Real-Ip` / `X-Forwarded-For` unless `IAM_TRUST_PROXY_HEADERS=true`
/// AND the TCP socket peer matches `trusted_proxy_cidrs` (`[F-05]`).
#[must_use]
pub fn extract_client_ip(
    peer: Option<PeerClientIp>,
    headers: &HeaderMap,
    cfg: &IamServerConfig,
) -> IpAddr {
    let socket_ip = peer.map_or_else(|| IpAddr::from([127, 0, 0, 1]), |p| p.0);
    if !is_trusted_proxy_peer(socket_ip, cfg) {
        return socket_ip;
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return real_ip;
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let parsed: Vec<IpAddr> = xff
            .split(',')
            .filter_map(|hop| hop.trim().parse::<IpAddr>().ok())
            .collect();
        if let Some(&untrusted) = parsed
            .iter()
            .rev()
            .find(|&&ip| !is_trusted_proxy_peer(ip, cfg))
        {
            return untrusted;
        }
        if let Some(&first) = parsed.first() {
            return first;
        }
    }
    socket_ip
}

#[must_use]
pub fn extract_tls_pqc_signal(
    peer: Option<PeerClientIp>,
    headers: &HeaderMap,
    cfg: &IamServerConfig,
) -> bool {
    if cfg.tls_enabled {
        return true;
    }
    let socket_ip = peer.map_or_else(|| IpAddr::from([127, 0, 0, 1]), |p| p.0);
    if is_trusted_proxy_peer(socket_ip, cfg) {
        return headers
            .get("x-tls-pqc-group")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|g| g.trim().eq_ignore_ascii_case("X25519MLKEM768"));
    }
    if cfg.is_test() {
        return !headers.contains_key("x-test-unencrypted-transport");
    }
    false
}

/// Evaluates `BotDefensePort` BEFORE touching AuthN / Federation DB repositories (`AD-05`).
#[allow(clippy::too_many_arguments)]
pub async fn enforce_bot_defense_gate(
    state: &IamAppState,
    peer: Option<PeerClientIp>,
    headers: &HeaderMap,
    tenant_id: TenantId,
    tenant_slug: &str,
    action: ProtectedAction,
    identifier: Option<&str>,
    cid: CorrelationId,
) -> Result<(), HttpApiError> {
    let att_hdr = headers
        .get("x-bot-attestation")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let id_hash =
        identifier.map(|s| hex::encode(Sha256::digest(s.trim().to_ascii_lowercase().as_bytes())));
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map_or_else(|| state.config.webauthn_origin.clone(), str::to_owned);
    let ctx = DefenseRequestContext {
        tenant_id,
        tenant_slug: tenant_slug.to_owned(),
        action,
        client_ip: extract_client_ip(peer, headers, &state.config),
        identifier_sha256: id_hash,
        tls_pqc_negotiated: extract_tls_pqc_signal(peer, headers, &state.config),
        origin,
        attestation_header: att_hdr,
        now: Utc::now(),
    };
    let verdict = state
        .bot_defense
        .evaluate_request(&ctx)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    match verdict {
        DefenseVerdict::AllowTier0 { .. } | DefenseVerdict::AllowAttested { .. } => {
            state
                .metrics
                .bot_defense_allow_total
                .fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        DefenseVerdict::RequireElevation {
            required_tier,
            risk_score,
        } => {
            state
                .metrics
                .bot_defense_elevate_total
                .fetch_add(1, Ordering::Relaxed);
            Err(HttpApiError::new(
                KernelError::forbidden_code(
                    "BOT_ATTESTATION_REQUIRED",
                    format!(
                        "BotDefense {} required (risk_score={risk_score})",
                        required_tier.as_str()
                    ),
                ),
                cid,
            ))
        }
    }
}

/// Authenticates `PhantomSessionCookie`, 3-part `EdDSA` Bearer, or 4-part `HybridPqc` Bearer.
pub async fn authenticate_request(
    state: &IamAppState,
    headers: &HeaderMap,
    expected_tenant: Option<TenantId>,
    require_hybrid_pqc: bool,
    cid: CorrelationId,
) -> Result<ResolvedCaller, HttpApiError> {
    let now = Utc::now();
    if let Some(cookie_hdr) = headers
        .get(http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        && let Some(raw_sid) = extract_phantom_cookie_token(cookie_hdr)
    {
        if require_hybrid_pqc {
            return Err(HttpApiError::new(
                KernelError::Forbidden("endpoint requires 4-part HybridPqcBearer token".to_owned()),
                cid,
            ));
        }
        let hash = sha256_hex_digest(&raw_sid);
        let view: AuthenticatedPrincipalView = state
            .authn_repo
            .find_active_session_by_hash(&hash, now)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?
            .ok_or_else(|| {
                HttpApiError::new(
                    KernelError::Unauthorized("invalid or expired Phantom session".to_owned()),
                    cid,
                )
            })?;
        if view.principal_status != PrincipalStatus::Active {
            return Err(HttpApiError::new(
                KernelError::Locked("principal account locked or offboarded".to_owned()),
                cid,
            ));
        }
        if let Some(exp_tid) = expected_tenant
            && view.tenant_id != exp_tid
        {
            return Err(HttpApiError::new(
                KernelError::Forbidden("cross-tenant session rejected".to_owned()),
                cid,
            ));
        }
        return Ok(ResolvedCaller {
            tenant_id: view.tenant_id,
            principal_id: Some(view.principal_id),
            session_id: Some(view.session_id),
            raw_phantom_token: Some(raw_sid),
            token_format: "phantom_opaque",
            scopes: view.scopes,
            amr: view.amr,
            transport_suite: view.transport_pqc_suite,
        });
    }

    let raw_bearer = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("missing Cookie or Bearer authorization".to_owned()),
                cid,
            )
        })?;

    verify_bearer_caller(state, raw_bearer, expected_tenant, require_hybrid_pqc, cid).await
}

pub async fn record_audit_best_effort(
    state: &IamAppState,
    tenant_id: TenantId,
    category: AuditEventCategory,
    action: &str,
    actor: Option<PrincipalId>,
    target: String,
    cid: CorrelationId,
) {
    let (target_type, target_id) = match target.split_once(':') {
        Some((ty, id)) => (Some(ty.to_owned()), Some(id.to_owned())),
        None => (None, Some(target)),
    };
    let _ = state
        .audit_repo
        .append_chained_event(NewAuditEvent {
            tenant_id,
            event_category: category,
            event_action: action.to_owned(),
            outcome: AuditOutcome::Allow,
            actor_principal_id: actor,
            actor_client_id: None,
            target_type,
            target_id,
            client_ip: None,
            transport_pqc_suite: Some(SUITE_TLS_HYBRID.to_owned()),
            correlation_id: cid,
            traceparent: None,
            event_payload: serde_json::json!({}),
            occurred_at: Utc::now(),
        })
        .await;
}
