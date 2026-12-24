use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use bc_audit_worm::WormAnchorSummary;
use bc_authz_zanzibar::{CaveatEvalContext, ConsistencyRequirement, ObjectRef, SubjectRef};
use kernel_observability::HttpApiError;
use kernel_types::{KernelError, PaginationQuery, TenantId, Zookie};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth_extract::extract_correlation_id;
use crate::auth_rbac::authorize_tenant_scope;
use crate::handlers::tenants::PaginatedResponse;
use crate::state::IamAppState;

#[derive(Debug, Clone, Deserialize)]
pub struct ConsistencyDto {
    pub mode: String,
    pub zookie: Option<String>,
}

pub(crate) fn parse_consistency(
    dto: Option<&ConsistencyDto>,
) -> Result<ConsistencyRequirement, KernelError> {
    let Some(c) = dto else {
        return Ok(ConsistencyRequirement::MinimizeLatency);
    };
    match c.mode.as_str() {
        "minimize_latency" => Ok(ConsistencyRequirement::MinimizeLatency),
        "fully_consistent" => Ok(ConsistencyRequirement::FullyConsistent),
        "at_least_as_fresh" => {
            let raw = c.zookie.as_deref().ok_or_else(|| {
                KernelError::validation_field("zookie", "required for at_least_as_fresh")
            })?;
            Ok(ConsistencyRequirement::AtLeastAsFresh(
                Zookie::parse_decimal(raw)?,
            ))
        }
        other => Err(KernelError::validation(format!(
            "unsupported consistency mode '{other}'"
        ))),
    }
}

pub(crate) fn parse_caveat_ctx(val: Option<&serde_json::Value>) -> CaveatEvalContext {
    let Some(v) = val else {
        return CaveatEvalContext::default();
    };
    serde_json::from_value(v.clone()).unwrap_or_else(|_| {
        let client_ip = v
            .get("client_ip")
            .and_then(|s| s.as_str())
            .map(str::to_owned);
        let amr = v
            .get("amr")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        CaveatEvalContext {
            client_ip,
            amr,
            ..Default::default()
        }
    })
}

pub async fn list_worm_audit_anchors(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<PaginatedResponse<WormAnchorSummary>>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        true,
        &["iam:admin", "iam:audit:read"],
        cid,
    )
    .await?;
    let p = page.validate().map_err(|e| HttpApiError::new(e, cid))?;
    let (anchors, total) = state
        .audit_repo
        .list_worm_anchors(tid, p)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(PaginatedResponse {
        data: anchors.into_iter().map(|a| a.to_summary()).collect(),
        total,
        page: p.page,
        limit: p.limit,
    }))
}

#[derive(Debug, Deserialize)]
pub struct AuthzExpandDto {
    pub relation: String,
    pub object: String,
    pub consistency: Option<ConsistencyDto>,
}

#[derive(Debug, Deserialize)]
pub struct AuthzListObjectsDto {
    pub subject: String,
    pub relation: String,
    pub object_type: String,
    pub consistency: Option<ConsistencyDto>,
    pub context: Option<serde_json::Value>,
}

pub async fn expand_permission_tree(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<AuthzExpandDto>,
) -> Result<Json<serde_json::Value>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:authz:write", "iam:authz:check"],
        cid,
    )
    .await?;
    let _ = req.consistency;
    let obj = ObjectRef::parse(&req.object).map_err(|e| HttpApiError::new(e, cid))?;
    let (z, tree) = state
        .authz_engine
        .expand(tid, &obj, &req.relation)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(
        serde_json::json!({ "evaluated_zookie": z.to_string(), "tree": tree }),
    ))
}

pub async fn list_authorized_objects(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<AuthzListObjectsDto>,
) -> Result<Json<serde_json::Value>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let _caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:authz:write", "iam:authz:check"],
        cid,
    )
    .await?;
    let sub = SubjectRef::parse(&req.subject).map_err(|e| HttpApiError::new(e, cid))?;
    let cons =
        parse_consistency(req.consistency.as_ref()).map_err(|e| HttpApiError::new(e, cid))?;
    let ctx = parse_caveat_ctx(req.context.as_ref());
    let (z, ids) = state
        .authz_engine
        .list_objects(tid, &sub, &req.relation, &req.object_type, cons, &ctx, 200)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(
        serde_json::json!({ "object_ids": ids, "evaluated_zookie": z.to_string() }),
    ))
}
