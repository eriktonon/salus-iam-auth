use axum::http::HeaderMap;
use bc_authz_zanzibar::{
    CaveatEvalContext, CheckInput, ConsistencyRequirement, ObjectRef, SubjectRef,
};
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};

use crate::auth_extract::{ResolvedCaller, authenticate_request};
use crate::state::IamAppState;

/// Checks if `principal_id` holds `tenant:{slug}#admin` in `bc-authz-zanzibar`.
pub async fn is_principal_tenant_admin(
    state: &IamAppState,
    tenant_id: TenantId,
    tenant_slug: &str,
    principal_id: PrincipalId,
) -> Result<bool, KernelError> {
    let sub = SubjectRef::parse(&format!("user:{}", principal_id.as_uuid()))?;
    let obj = ObjectRef::parse(&format!("tenant:{tenant_slug}"))?;
    let verdict = state
        .authz_engine
        .check(CheckInput {
            tenant_id,
            subject: sub,
            relation: "admin".to_owned(),
            object: obj,
            consistency: ConsistencyRequirement::FullyConsistent,
            context: CaveatEvalContext::default(),
        })
        .await?;
    Ok(verdict.allowed)
}

/// Verifies whether an already-authenticated `caller` holds at least one of `allowed_scopes`
/// OR holds the Zanzibar `tenant:{slug}#admin` relation on `target_tenant_id`.
pub async fn caller_has_scope_or_tenant_admin(
    state: &IamAppState,
    caller: &ResolvedCaller,
    target_tenant_id: TenantId,
    allowed_scopes: &[&str],
) -> Result<bool, KernelError> {
    if caller.tenant_id != target_tenant_id {
        return Ok(false);
    }
    if caller
        .scopes
        .iter()
        .any(|s| allowed_scopes.contains(&s.as_str()))
    {
        return Ok(true);
    }
    // Only interactive first-party Phantom sessions fall back to Zanzibar `tenant#admin`;
    // delegated OAuth 2.1 / RFC 8693 Bearer tokens are strictly bounded by their signed `scope` claim!
    if caller.token_format == "phantom_opaque"
        && let Some(pid) = caller.principal_id
        && let Some(tenant) = state
            .tenant_repo
            .find_tenant_by_id(target_tenant_id)
            .await?
    {
        return is_principal_tenant_admin(state, target_tenant_id, &tenant.slug, pid).await;
    }
    Ok(false)
}

/// Authenticates caller strictly for `target_tenant_id` (`403` on cross-tenant IDOR)
/// AND enforces `allowed_scopes` or Zanzibar `tenant:{slug}#admin` (`403` on vertical escalation).
pub async fn authorize_tenant_scope(
    state: &IamAppState,
    headers: &HeaderMap,
    target_tenant_id: TenantId,
    require_hybrid_pqc: bool,
    allowed_scopes: &[&str],
    cid: CorrelationId,
) -> Result<ResolvedCaller, HttpApiError> {
    let caller = authenticate_request(
        state,
        headers,
        Some(target_tenant_id),
        require_hybrid_pqc,
        cid,
    )
    .await?;
    let authorized =
        caller_has_scope_or_tenant_admin(state, &caller, target_tenant_id, allowed_scopes)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?;
    if !authorized {
        return Err(HttpApiError::new(
            KernelError::Forbidden(format!(
                "insufficient privileges; requires scope in {:?} or tenant#admin",
                allowed_scopes
            )),
            cid,
        ));
    }
    Ok(caller)
}

/// Authenticates caller and verifies they are an administrator of the `is_root_tenant` realm.
pub async fn authorize_root_tenant_admin(
    state: &IamAppState,
    headers: &HeaderMap,
    allowed_scopes: &[&str],
    cid: CorrelationId,
) -> Result<ResolvedCaller, HttpApiError> {
    let caller = authenticate_request(state, headers, None, false, cid).await?;
    let tenant = state
        .tenant_repo
        .find_tenant_by_id(caller.tenant_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("unknown caller tenant".to_owned()),
                cid,
            )
        })?;
    if !tenant.is_root_tenant {
        return Err(HttpApiError::new(
            KernelError::Forbidden("operation restricted to root tenant administrators".to_owned()),
            cid,
        ));
    }
    let authorized = caller_has_scope_or_tenant_admin(state, &caller, tenant.id, allowed_scopes)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    if !authorized {
        return Err(HttpApiError::new(
            KernelError::Forbidden("root tenant admin privilege required".to_owned()),
            cid,
        ));
    }
    Ok(caller)
}
