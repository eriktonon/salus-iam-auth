#![allow(clippy::result_large_err)]

use std::sync::Arc;

use bc_authz_zanzibar::{BatchCheckItemInput, CheckInput, ObjectRef, SubjectRef, WriteTuplesInput};
use chrono::Utc;
use tonic::{Request as TonicReq, Status};

use crate::grpc::auth::authorize_grpc_request;
use crate::grpc::mapping::{
    map_consistency, map_ctx, map_tree, map_tuples, map_verdict, parse_cid, parse_tid, to_status,
};
use crate::grpc::proto;
use crate::state::IamAppState;

const SCOPES_CHECK: &[&str] = &["iam:admin", "iam:authz:write", "iam:authz:check"];
const SCOPES_WRITE: &[&str] = &["iam:admin", "iam:authz:write"];

pub async fn rpc_check(
    state: Arc<IamAppState>,
    tonic_req: TonicReq<proto::CheckRequest>,
) -> Result<proto::CheckResponse, Status> {
    let (meta, _, req) = tonic_req.into_parts();
    let tid = parse_tid(&req.tenant_id)?;
    let cid = parse_cid(&req.correlation_id);
    authorize_grpc_request(&state, &meta, tid, SCOPES_CHECK, cid).await?;
    let verdict = state
        .authz_engine
        .check(CheckInput {
            tenant_id: tid,
            subject: SubjectRef::parse(&req.subject).map_err(to_status)?,
            relation: req.relation,
            object: ObjectRef::parse(&req.object).map_err(to_status)?,
            consistency: map_consistency(req.consistency),
            context: map_ctx(req.context),
        })
        .await
        .map_err(to_status)?;
    Ok(map_verdict(verdict))
}

pub async fn rpc_batch_check(
    state: Arc<IamAppState>,
    tonic_req: TonicReq<proto::BatchCheckRequest>,
) -> Result<proto::BatchCheckResponse, Status> {
    let (meta, _, req) = tonic_req.into_parts();
    let tid = parse_tid(&req.tenant_id)?;
    let cid = parse_cid(&req.correlation_id);
    authorize_grpc_request(&state, &meta, tid, SCOPES_CHECK, cid).await?;
    let cons = map_consistency(req.consistency);
    let mut items = Vec::with_capacity(req.checks.len());
    for c in req.checks {
        items.push(BatchCheckItemInput {
            subject: SubjectRef::parse(&c.subject).map_err(to_status)?,
            relation: c.relation,
            object: ObjectRef::parse(&c.object).map_err(to_status)?,
            context: map_ctx(c.context),
        });
    }
    let (z, verdicts) = state
        .authz_engine
        .batch_check(tid, cons, items)
        .await
        .map_err(to_status)?;
    Ok(proto::BatchCheckResponse {
        evaluated_zookie: z.as_u64(),
        results: verdicts.into_iter().map(map_verdict).collect(),
    })
}

pub async fn rpc_expand(
    state: Arc<IamAppState>,
    tonic_req: TonicReq<proto::ExpandRequest>,
) -> Result<proto::ExpandResponse, Status> {
    let (meta, _, req) = tonic_req.into_parts();
    let tid = parse_tid(&req.tenant_id)?;
    authorize_grpc_request(
        &state,
        &meta,
        tid,
        SCOPES_CHECK,
        parse_cid(&req.correlation_id),
    )
    .await?;
    let obj = ObjectRef::parse(&req.object).map_err(to_status)?;
    let (z, tree) = state
        .authz_engine
        .expand(tid, &obj, &req.relation)
        .await
        .map_err(to_status)?;
    Ok(proto::ExpandResponse {
        evaluated_zookie: z.as_u64(),
        root: Some(map_tree(tree)),
    })
}

pub async fn rpc_list_objects(
    state: Arc<IamAppState>,
    tonic_req: TonicReq<proto::ListObjectsRequest>,
) -> Result<proto::ListObjectsResponse, Status> {
    let (meta, _, req) = tonic_req.into_parts();
    let tid = parse_tid(&req.tenant_id)?;
    authorize_grpc_request(
        &state,
        &meta,
        tid,
        SCOPES_CHECK,
        parse_cid(&req.correlation_id),
    )
    .await?;
    let sub = SubjectRef::parse(&req.subject).map_err(to_status)?;
    let cons = map_consistency(req.consistency);
    let ctx = map_ctx(req.context);
    let limit = usize::try_from(if req.limit == 0 { 100 } else { req.limit }).unwrap_or(100);
    let (z, object_ids) = state
        .authz_engine
        .list_objects(
            tid,
            &sub,
            &req.relation,
            &req.object_type,
            cons,
            &ctx,
            limit,
        )
        .await
        .map_err(to_status)?;
    Ok(proto::ListObjectsResponse {
        evaluated_zookie: z.as_u64(),
        object_ids,
    })
}

pub async fn rpc_lookup_subjects(
    state: Arc<IamAppState>,
    tonic_req: TonicReq<proto::LookupSubjectsRequest>,
) -> Result<proto::LookupSubjectsResponse, Status> {
    let (meta, _, req) = tonic_req.into_parts();
    let tid = parse_tid(&req.tenant_id)?;
    authorize_grpc_request(
        &state,
        &meta,
        tid,
        SCOPES_CHECK,
        parse_cid(&req.correlation_id),
    )
    .await?;
    let obj = ObjectRef::parse(&req.object).map_err(to_status)?;
    let cons = map_consistency(req.consistency);
    let ctx = map_ctx(req.context);
    let (z, subject_ids) = state
        .authz_engine
        .lookup_subjects(tid, &obj, &req.relation, &req.subject_type, cons, &ctx)
        .await
        .map_err(to_status)?;
    Ok(proto::LookupSubjectsResponse {
        evaluated_zookie: z.as_u64(),
        subject_ids,
    })
}

pub async fn rpc_write_tuples(
    state: Arc<IamAppState>,
    tonic_req: TonicReq<proto::WriteTuplesRequest>,
) -> Result<proto::WriteTuplesResponse, Status> {
    let (meta, _, req) = tonic_req.into_parts();
    let tid = parse_tid(&req.tenant_id)?;
    let cid = parse_cid(&req.correlation_id);
    authorize_grpc_request(&state, &meta, tid, SCOPES_WRITE, cid).await?;
    let writes = map_tuples(req.writes)?;
    let deletes = map_tuples(req.deletes)?;
    let out = state
        .authz_engine
        .write_tuples(WriteTuplesInput {
            tenant_id: tid,
            writes,
            deletes,
            actor_principal_id: None,
            idempotency_key: (!req.idempotency_key.is_empty()).then_some(req.idempotency_key),
            correlation_id: cid,
        })
        .await
        .map_err(to_status)?;
    Ok(proto::WriteTuplesResponse {
        zookie: out.zookie.as_u64(),
        written_count: out.written_count,
        deleted_count: out.deleted_count,
        committed_at_rfc3339: out.committed_at.to_rfc3339(),
    })
}

pub async fn rpc_introspect_token(
    state: Arc<IamAppState>,
    tonic_req: TonicReq<proto::IntrospectTokenRequest>,
) -> Result<proto::IntrospectTokenResponse, Status> {
    let (meta, _, req) = tonic_req.into_parts();
    let tid = parse_tid(&req.tenant_id)?;
    authorize_grpc_request(
        &state,
        &meta,
        tid,
        SCOPES_CHECK,
        parse_cid(&req.correlation_id),
    )
    .await?;
    let tenant = state
        .tenant_repo
        .find_tenant_by_id(tid)
        .await
        .map_err(to_status)?
        .ok_or_else(|| Status::not_found("tenant not found"))?;
    let out = state
        .oauth_service
        .introspect_token(&tenant.slug, &req.raw_token, Utc::now())
        .await
        .map_err(to_status)?;
    let scopes = out
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    Ok(proto::IntrospectTokenResponse {
        active: out.active,
        token_format: out.token_format.unwrap_or_default(),
        principal_id: out.sub.unwrap_or_default(),
        tenant_id: out.tenant_id.map_or_else(String::new, |t| t.to_string()),
        scopes,
        amr: out.amr,
        exp_unix: out.exp.unwrap_or(0),
        suite_id: out.suite_id.unwrap_or_default(),
        delegation_id: String::new(),
        artifact_sha256: out.artifact_sha256.unwrap_or_default(),
    })
}
