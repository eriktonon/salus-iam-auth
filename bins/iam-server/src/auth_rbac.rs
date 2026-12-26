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

/// Checks whether `caller` is an authenticated administrator of the Root Master Tenant (`is_root_tenant`).
pub async fn is_caller_root_master_admin(
    state: &IamAppState,
    caller: &ResolvedCaller,
) -> Result<bool, KernelError> {
    let Some(pid) = caller.principal_id else {
        return Ok(false);
    };
    let Some(caller_tenant) = state
        .tenant_repo
        .find_tenant_by_id(caller.tenant_id)
        .await?
    else {
        return Ok(false);
    };
    if !caller_tenant.is_root_tenant {
        return Ok(false);
    }
    let admin_capable =
        caller.token_format == "phantom_opaque" || caller.scopes.iter().any(|s| s == "iam:admin");
    if !admin_capable {
        return Ok(false);
    }
    is_principal_tenant_admin(state, caller_tenant.id, &caller_tenant.slug, pid).await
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

/// Authenticates caller for `target_tenant_id` (allowing an authenticated Root Master Tenant admin
/// to manage child tenants, while strictly blocking non-root cross-tenant IDOR with `403`).
pub async fn authorize_tenant_scope(
    state: &IamAppState,
    headers: &HeaderMap,
    target_tenant_id: TenantId,
    require_hybrid_pqc: bool,
    allowed_scopes: &[&str],
    cid: CorrelationId,
) -> Result<ResolvedCaller, HttpApiError> {
    let caller = authenticate_request(state, headers, None, require_hybrid_pqc, cid).await?;
    if caller.tenant_id != target_tenant_id {
        let root_ok = is_caller_root_master_admin(state, &caller)
            .await
            .map_err(|e| HttpApiError::new(e, cid))?;
        if !root_ok {
            return Err(HttpApiError::new(
                KernelError::Forbidden("cross-tenant access rejected".to_owned()),
                cid,
            ));
        }
        return Ok(caller);
    }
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
