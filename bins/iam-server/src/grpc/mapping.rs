#![allow(clippy::result_large_err)]

use bc_authz_zanzibar::{
    CaveatBinding as DomainCaveat, CaveatEvalContext, CheckVerdict, ConsistencyRequirement,
    TupleMutation, UsersetTreeNode as DomainTree,
};
use chrono::{DateTime, Utc};
use kernel_types::{CorrelationId, KernelError, TenantId, Zookie};
use tonic::Status;
use uuid::Uuid;

use crate::grpc::proto;

pub(crate) fn to_status(err: KernelError) -> Status {
    match err.status_code() {
        400 | 422 => Status::invalid_argument(err.to_string()),
        401 => Status::unauthenticated(err.to_string()),
        403 | 423 => Status::permission_denied(err.to_string()),
        404 => Status::not_found(err.to_string()),
        409 => Status::already_exists(err.to_string()),
        429 => Status::resource_exhausted(err.to_string()),
        503 => Status::unavailable(err.to_string()),
        _ => Status::internal("internal authorization error"),
    }
}

pub(crate) fn parse_tid(raw: &str) -> Result<TenantId, Status> {
    Uuid::parse_str(raw.trim())
        .map(TenantId::from_uuid)
        .map_err(|_| Status::invalid_argument("invalid tenant_id UUID"))
}

pub(crate) fn parse_cid(raw: &str) -> CorrelationId {
    Uuid::parse_str(raw.trim()).map_or_else(|_| CorrelationId::new(), CorrelationId::from_uuid)
}

pub(crate) fn map_consistency(c: Option<proto::Consistency>) -> ConsistencyRequirement {
    let Some(cons) = c else {
        return ConsistencyRequirement::MinimizeLatency;
    };
    match cons.mode {
        2 => {
            ConsistencyRequirement::AtLeastAsFresh(Zookie::from_u64(cons.at_least_as_fresh_zookie))
        }
        3 => ConsistencyRequirement::FullyConsistent,
        _ => ConsistencyRequirement::MinimizeLatency,
    }
}

pub(crate) fn map_ctx(c: Option<proto::CaveatContext>) -> CaveatEvalContext {
    let Some(ctx) = c else {
        return CaveatEvalContext::default();
    };
    let req_time = DateTime::parse_from_rfc3339(&ctx.request_time_rfc3339)
        .ok()
        .map(|dt| dt.with_timezone(&Utc));
    CaveatEvalContext {
        client_ip: (!ctx.client_ip.trim().is_empty()).then_some(ctx.client_ip),
        amr: ctx.amr,
        request_time: req_time,
        attributes: ctx.attributes.into_iter().collect(),
        numeric_attributes: ctx.numeric_attributes.into_iter().collect(),
    }
}

pub(crate) fn map_verdict(v: CheckVerdict) -> proto::CheckResponse {
    proto::CheckResponse {
        allowed: v.allowed,
        evaluated_zookie: v.evaluated_zookie.as_u64(),
        resolution_path: v.resolution_path.as_str().to_owned(),
        visited_hops: v.visited_hops,
        latency_micros: v.latency_micros,
    }
}

pub(crate) fn map_tree(node: DomainTree) -> proto::UsersetTreeNode {
    proto::UsersetTreeNode {
        node_kind: node.node_kind,
        label: node.label,
        direct_subjects: node.direct_subjects,
        children: node.children.into_iter().map(map_tree).collect(),
    }
}

pub(crate) fn map_tuples(
    items: Vec<proto::RelationshipTuple>,
) -> Result<Vec<TupleMutation>, Status> {
    items
        .into_iter()
        .map(|t| {
            let cav = match t.caveat {
                Some(c) if !c.caveat_name.trim().is_empty() => {
                    let params: serde_json::Value =
                        serde_json::from_str(&c.params_json).map_err(|e| {
                            Status::invalid_argument(format!("invalid caveat JSON: {e}"))
                        })?;
                    Some(DomainCaveat {
                        name: c.caveat_name,
                        params,
                    })
                }
                _ => None,
            };
            TupleMutation::parse_raw(&t.object, &t.relation, &t.subject, cav).map_err(to_status)
        })
        .collect()
}
