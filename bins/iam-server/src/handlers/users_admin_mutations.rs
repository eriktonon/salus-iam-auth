use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use bc_audit_worm::AuditEventCategory;
use bc_authn_oidc::PrincipalStatus;
use bc_authz_zanzibar::WriteTuplesInput;
use kernel_observability::HttpApiError;
use kernel_types::{KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::auth_extract::{extract_correlation_id, record_audit_best_effort};
use crate::auth_rbac::authorize_tenant_scope;
use crate::handlers::users_admin::{
    UpdateTenantUserDto, UserAdminDto, build_user_admin_dto, load_tenant_by_id,
};
use crate::handlers::users_admin_roles::{
    build_role_and_permission_tuples, default_permissions_for_role, derive_role_and_permissions,
    normalize_role, tuples_to_delete_mutations,
};
use crate::state::IamAppState;

pub async fn update_tenant_user(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_uuid, principal_uuid)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateTenantUserDto>,
) -> Result<Json<UserAdminDto>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let target_pid = PrincipalId::from_uuid(principal_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:users:write"],
        cid,
    )
    .await?;
    let tenant = load_tenant_by_id(&state, tid, cid).await?;
    let parsed_status = req
        .status
        .as_deref()
        .map(|s| PrincipalStatus::parse(s.trim()))
        .transpose()
        .map_err(|e| HttpApiError::new(e, cid))?;
    let parsed_role = req
        .role
        .as_deref()
        .map(normalize_role)
        .transpose()
        .map_err(|e| HttpApiError::new(e, cid))?;

    if caller.principal_id == Some(target_pid)
        && (parsed_status.is_some_and(|st| st != PrincipalStatus::Active)
            || parsed_role.is_some_and(|r| r != "admin"))
    {
        return Err(HttpApiError::new(
            KernelError::Unprocessable(
                "cannot lock, offboard, or downgrade your own active administrator account"
                    .to_owned(),
            ),
            cid,
        ));
    }

    let existing_tuples = state
        .authz_engine
        .list_subject_tuples(tid, "user", &principal_uuid.to_string())
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let tuple_writes = if parsed_role.is_some() || req.permissions.is_some() {
        let (cur_role, _) = derive_role_and_permissions(&tenant.slug, &existing_tuples);
        let eff_role = parsed_role.unwrap_or(cur_role.as_str());
        let eff_perms = match (&req.permissions, parsed_role) {
            (Some(v), _) if !v.is_empty() => v.clone(),
            (Some(_), None) => Vec::new(),
            _ => default_permissions_for_role(eff_role),
        };
        Some(
            build_role_and_permission_tuples(&tenant.slug, target_pid, eff_role, &eff_perms)
                .map_err(|e| HttpApiError::new(e, cid))?,
        )
    } else {
        None
    };

    let new_hash = match req.password.as_deref() {
        Some(pw) if !pw.is_empty() => Some(
            state
                .authn_service
                .hash_password_only(pw)
                .await
                .map_err(|e| HttpApiError::new(e, cid))?,
        ),
        _ => None,
    };
    let updated = state
        .authn_repo
        .update_principal_admin(tid, target_pid, req.display_name, parsed_status, new_hash)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    if parsed_status == Some(PrincipalStatus::Offboarded) {
        state
            .authn_repo
            .revoke_all_for_principal(tid, target_pid, "admin_offboard")
            .await
            .map_err(|e| HttpApiError::new(e, cid))?;
    }
    if let Some(writes) = tuple_writes {
        let deletes = tuples_to_delete_mutations(&existing_tuples);
        if !writes.is_empty() || !deletes.is_empty() {
            state
                .authz_engine
                .write_tuples(WriteTuplesInput {
                    tenant_id: tid,
                    writes,
                    deletes,
                    actor_principal_id: caller.principal_id.map(|p| p.as_uuid()),
                    idempotency_key: None,
                    correlation_id: cid,
                })
                .await
                .map_err(|e| HttpApiError::new(e, cid))?;
        }
    }
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::TenantAdmin,
        "tenant.user.updated",
        caller.principal_id,
        format!("principal:{principal_uuid}"),
        cid,
    )
    .await;
    Ok(Json(
        build_user_admin_dto(&state, &tenant.slug, updated, cid).await?,
    ))
}

pub async fn delete_tenant_user(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path((tenant_uuid, principal_uuid)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let target_pid = PrincipalId::from_uuid(principal_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:users:write"],
        cid,
    )
    .await?;
    let _tenant = load_tenant_by_id(&state, tid, cid).await?;
    if caller.principal_id == Some(target_pid) {
        return Err(HttpApiError::new(
            KernelError::Unprocessable("cannot delete your own account".to_owned()),
            cid,
        ));
    }
    let _existing = state
        .authn_repo
        .find_principal_by_id(tid, target_pid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(KernelError::NotFound("principal not found".to_owned()), cid)
        })?;
    state
        .authn_repo
        .update_principal_admin(
            tid,
            target_pid,
            None,
            Some(PrincipalStatus::Offboarded),
            None,
        )
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    state
        .authn_repo
        .revoke_all_for_principal(tid, target_pid, "admin_delete")
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    state
        .authz_engine
        .purge_principal_tuples(tid, principal_uuid)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    record_audit_best_effort(
        &state,
        tid,
        AuditEventCategory::TenantAdmin,
        "tenant.user.offboarded",
        caller.principal_id,
        format!("principal:{principal_uuid}"),
        cid,
    )
    .await;
    Ok(Json(serde_json::json!({
        "deleted": true,
        "principal_id": principal_uuid,
    })))
}
