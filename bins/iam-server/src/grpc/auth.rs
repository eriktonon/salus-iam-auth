#![allow(clippy::result_large_err)]

use kernel_types::{CorrelationId, TenantId};
use tonic::Status;
use tonic::metadata::MetadataMap;

use crate::auth_bearer::verify_bearer_caller;
use crate::auth_rbac::caller_has_scope_or_tenant_admin;
use crate::state::IamAppState;

/// Authenticates gRPC `authorization: Bearer <token>` metadata and enforces tenant isolation
/// plus required scopes (`iam:authz:write` or `iam:authz:check` / `iam:admin`).
pub(crate) async fn authorize_grpc_request(
    state: &IamAppState,
    metadata: &MetadataMap,
    target_tenant_id: TenantId,
    required_scopes: &[&str],
    cid: CorrelationId,
) -> Result<(), Status> {
    let raw_auth = metadata
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Status::unauthenticated("missing authorization Bearer metadata"))?;
    let raw_token = raw_auth
        .strip_prefix("Bearer ")
        .or_else(|| raw_auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Status::unauthenticated("malformed Bearer authorization metadata"))?;

    let caller = verify_bearer_caller(state, raw_token, Some(target_tenant_id), false, cid)
        .await
        .map_err(|http_err| match http_err.error.status_code() {
            403 | 423 => Status::permission_denied(http_err.error.to_string()),
            _ => Status::unauthenticated(http_err.error.to_string()),
        })?;

    let allowed =
        caller_has_scope_or_tenant_admin(state, &caller, target_tenant_id, required_scopes)
            .await
            .map_err(|_| Status::internal("failed evaluating gRPC caller authorization"))?;
    if !allowed {
        return Err(Status::permission_denied(format!(
            "gRPC caller lacks required scope in {:?}",
            required_scopes
        )));
    }
    Ok(())
}
