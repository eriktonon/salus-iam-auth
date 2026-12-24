use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bc_authz_zanzibar::{
    BatchCheckItemInput, CaveatBinding, CheckInput, CheckVerdict, ObjectRef, SubjectRef,
    TupleMutation, WriteTuplesInput,
};
use kernel_observability::HttpApiError;
use kernel_types::{KernelError, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_extract::extract_correlation_id;
use crate::auth_rbac::authorize_tenant_scope;
use crate::handlers::audit::{ConsistencyDto, parse_caveat_ctx, parse_consistency};
use crate::state::IamAppState;

#[derive(Debug, Deserialize)]
pub struct PublishSchemaDto {
    pub schema_dsl: String,
}

#[derive(Debug, Deserialize)]
pub struct CaveatAttachmentDto {
    pub name: String,
    pub params: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct TupleDto {
    pub object: String,
    pub relation: String,
    pub subject: String,
    pub caveat: Option<CaveatAttachmentDto>,
}

#[derive(Debug, Deserialize)]
pub struct WriteTuplesDto {
    #[serde(default)]
    pub writes: Vec<TupleDto>,
    #[serde(default)]
    pub deletes: Vec<TupleDto>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthzCheckDto {
    pub subject: String,
    pub relation: String,
    pub object: String,
    pub consistency: Option<ConsistencyDto>,
    pub context: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct AuthzCheckRespDto {
    pub allowed: bool,
    pub evaluated_zookie: String,
    pub resolution_path: String,
    pub visited_hops: u32,
    pub latency_micros: u64,
}

impl From<CheckVerdict> for AuthzCheckRespDto {
    fn from(v: CheckVerdict) -> Self {
        Self {
            allowed: v.allowed,
            evaluated_zookie: v.evaluated_zookie.to_string(),
            resolution_path: v.resolution_path.as_str().to_owned(),
            visited_hops: v.visited_hops,
            latency_micros: v.latency_micros,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthzBatchCheckDto {
    pub consistency: Option<ConsistencyDto>,
    pub checks: Vec<AuthzCheckDto>,
}

fn parse_tuples(list: Vec<TupleDto>) -> Result<Vec<TupleMutation>, KernelError> {
    list.into_iter()
        .map(|t| {
            let cav = t.caveat.map(|c| CaveatBinding {
                name: c.name,
                params: c.params,
            });
            TupleMutation::parse_raw(&t.object, &t.relation, &t.subject, cav)
        })
        .collect()
}

pub async fn publish_authz_schema(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<PublishSchemaDto>,
) -> Result<Json<serde_json::Value>, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:authz:write"],
        cid,
    )
    .await?;
    let rec = state
        .authz_engine
        .publish_schema(
            tid,
            req.schema_dsl,
            caller.principal_id.map(|p| p.as_uuid()),
        )
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(serde_json::json!({
        "tenant_id": rec.tenant_id.as_uuid(),
        "schema_version": rec.schema_version,
        "namespaces_count": rec.namespaces_count,
        "published_at": rec.published_at,
    })))
}

pub async fn write_authz_tuples(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<WriteTuplesDto>,
) -> Result<Response, HttpApiError> {
    let cid = extract_correlation_id(None, &headers);
    let tid = TenantId::from_uuid(tenant_uuid);
    let caller = authorize_tenant_scope(
        &state,
        &headers,
        tid,
        false,
        &["iam:admin", "iam:authz:write"],
        cid,
    )
    .await?;
    let writes = parse_tuples(req.writes).map_err(|e| HttpApiError::new(e, cid))?;
    let deletes = parse_tuples(req.deletes).map_err(|e| HttpApiError::new(e, cid))?;
    let idemp = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let out = state
        .authz_engine
        .write_tuples(WriteTuplesInput {
            tenant_id: tid,
            writes,
            deletes,
            actor_principal_id: caller.principal_id.map(|p| p.as_uuid()),
            idempotency_key: idemp,
            correlation_id: cid,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let z_str = out.zookie.to_string();
    Ok((
        StatusCode::OK,
        [("x-authz-zookie", z_str.clone())],
        Json(serde_json::json!({
            "zookie": z_str,
            "written_count": out.written_count,
            "deleted_count": out.deleted_count,
            "committed_at": out.committed_at,
        })),
    )
        .into_response())
}

pub async fn check_permission(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<AuthzCheckDto>,
) -> Result<Json<AuthzCheckRespDto>, HttpApiError> {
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
    let verdict = state
        .authz_engine
        .check(CheckInput {
            tenant_id: tid,
            subject: SubjectRef::parse(&req.subject).map_err(|e| HttpApiError::new(e, cid))?,
            relation: req.relation,
            object: ObjectRef::parse(&req.object).map_err(|e| HttpApiError::new(e, cid))?,
            consistency: parse_consistency(req.consistency.as_ref())
                .map_err(|e| HttpApiError::new(e, cid))?,
            context: parse_caveat_ctx(req.context.as_ref()),
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Json(AuthzCheckRespDto::from(verdict)))
}

pub async fn batch_check_permissions(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Path(tenant_uuid): Path<Uuid>,
    Json(req): Json<AuthzBatchCheckDto>,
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
    let cons =
        parse_consistency(req.consistency.as_ref()).map_err(|e| HttpApiError::new(e, cid))?;
    let mut items = Vec::with_capacity(req.checks.len());
    for c in req.checks {
        items.push(BatchCheckItemInput {
            subject: SubjectRef::parse(&c.subject).map_err(|e| HttpApiError::new(e, cid))?,
            relation: c.relation,
            object: ObjectRef::parse(&c.object).map_err(|e| HttpApiError::new(e, cid))?,
            context: parse_caveat_ctx(c.context.as_ref()),
        });
    }
    let (z, verdicts) = state
        .authz_engine
        .batch_check(tid, cons, items)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    let results: Vec<AuthzCheckRespDto> =
        verdicts.into_iter().map(AuthzCheckRespDto::from).collect();
    Ok(Json(serde_json::json!({
        "evaluated_zookie": z.to_string(),
        "results": results,
    })))
}
