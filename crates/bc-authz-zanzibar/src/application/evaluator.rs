use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use kernel_outbox::{CloudEventV1, OutboxPort};
use kernel_types::{KernelError, TenantId, Zookie};
use uuid::Uuid;

use crate::application::graph_walk::GraphWalkSession;
use crate::application::zookie_cache::ZookieDecisionCache;
use crate::domain::caveats::evaluate_caveat;
use crate::domain::models::{
    CaveatEvalContext, CheckInput, CheckVerdict, ConsistencyRequirement, ObjectRef,
    PublishedSchemaRecord, ResolutionPath, SubjectRef, WriteTuplesInput, WriteTuplesOutcome,
};
use crate::domain::ports::AuthzRepository;
use crate::domain::schema_dsl::{CompiledSchemaIr, RewriteExpr, compile_schema_dsl};

/// Hybrid `RBAC O(1)` + Zanzibar ReBAC Bounded-BFS + ABAC Caveat authorization engine (`AD-08`).
#[derive(Clone)]
pub struct AuthzEngine {
    pub(crate) repo: Arc<dyn AuthzRepository>,
    pub(crate) cache: Arc<ZookieDecisionCache>,
    pub(crate) outbox: Arc<dyn OutboxPort>,
}

impl AuthzEngine {
    #[must_use]
    pub fn new(
        repo: Arc<dyn AuthzRepository>,
        cache: Arc<ZookieDecisionCache>,
        outbox: Arc<dyn OutboxPort>,
    ) -> Self {
        Self {
            repo,
            cache,
            outbox,
        }
    }

    #[must_use]
    pub fn decision_cache(&self) -> &Arc<ZookieDecisionCache> {
        &self.cache
    }

    /// Validates DAG cycle-freedom (`422 AUTHZ_SCHEMA_CYCLE`) and activates a new tenant schema version.
    pub async fn publish_schema(
        &self,
        tenant_id: TenantId,
        dsl_source: String,
        published_by: Option<Uuid>,
    ) -> Result<PublishedSchemaRecord, KernelError> {
        let compiled = compile_schema_dsl(&dsl_source)?;
        let rec = self
            .repo
            .publish_schema(tenant_id, dsl_source, compiled, published_by)
            .await?;
        let z = self.repo.current_zookie(tenant_id).await?;
        self.cache.invalidate_stale_tenant(tenant_id, z.next());
        Ok(rec)
    }

    /// Atomically writes/deletes relationship tuples, advances `Zookie`, invalidates stale cache, and emits Outbox event.
    pub async fn write_tuples(
        &self,
        input: WriteTuplesInput,
    ) -> Result<WriteTuplesOutcome, KernelError> {
        if input.writes.len() > 500 || input.deletes.len() > 500 {
            return Err(KernelError::validation(
                "writes and deletes each support up to 500 tuples per batch",
            ));
        }
        let tenant_id = input.tenant_id;
        let correlation_id = input.correlation_id;
        let outcome = self.repo.write_tuples(input).await?;
        self.cache
            .invalidate_stale_tenant(tenant_id, outcome.zookie);

        let evt = CloudEventV1::new(
            tenant_id,
            "iam.authz.tuples_mutated.v1",
            "urn:sovereign-iam:bc-authz-zanzibar",
            Some(format!("zookie:{}", outcome.zookie)),
            serde_json::json!({
                "tenant_id": tenant_id.as_uuid(),
                "zookie": outcome.zookie.to_string(),
                "written_count": outcome.written_count,
                "deleted_count": outcome.deleted_count,
            }),
            correlation_id,
        )
        .with_zookie(outcome.zookie);
        let _ = self
            .outbox
            .enqueue(
                evt,
                format!("tuples:{}:{}", tenant_id.as_uuid(), outcome.zookie),
            )
            .await?;
        Ok(outcome)
    }

    /// Evaluates a single hybrid `RBAC O(1)` + ReBAC Bounded-BFS + ABAC caveat authorization check.
    pub async fn check(&self, input: CheckInput) -> Result<CheckVerdict, KernelError> {
        let started = Instant::now();
        let active_schema = self
            .repo
            .get_active_schema(input.tenant_id)
            .await?
            .map(|(_, ir)| ir);
        let current_zookie = self.repo.current_zookie(input.tenant_id).await?;
        let min_zookie = match input.consistency {
            ConsistencyRequirement::MinimizeLatency => Zookie::zero(),
            ConsistencyRequirement::AtLeastAsFresh(req_z) => req_z,
            ConsistencyRequirement::FullyConsistent => current_zookie.max(Zookie::from_u64(1)),
        };

        if input.consistency != ConsistencyRequirement::FullyConsistent
            && let Some((cached_z, allowed)) = self.cache.get_fresh(
                input.tenant_id,
                &input.subject,
                &input.relation,
                &input.object,
                &input.context,
                min_zookie,
            )
        {
            return Ok(CheckVerdict {
                allowed,
                evaluated_zookie: cached_z,
                resolution_path: ResolutionPath::RebacCache,
                visited_hops: 0,
                latency_micros: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            });
        }

        let eval_zookie = current_zookie.max(min_zookie);
        self.evaluate_cold(
            input.tenant_id,
            &input.subject,
            &input.relation,
            &input.object,
            &input.context,
            active_schema.as_ref(),
            eval_zookie,
            started,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn evaluate_cold(
        &self,
        tenant_id: TenantId,
        subject: &SubjectRef,
        relation: &str,
        object: &ObjectRef,
        ctx: &CaveatEvalContext,
        schema: Option<&CompiledSchemaIr>,
        eval_zookie: Zookie,
        started: Instant,
    ) -> Result<CheckVerdict, KernelError> {
        let now = Utc::now();
        let has_restrictive_perm = schema
            .and_then(|s| s.namespaces.get(&object.object_type))
            .and_then(|ns| ns.permissions.get(relation))
            .is_some_and(|e| {
                matches!(
                    e,
                    RewriteExpr::Intersection(_) | RewriteExpr::Exclusion { .. }
                )
            });

        if subject.is_direct()
            && !has_restrictive_perm
            && let Some(direct) = self
                .repo
                .find_direct_tuple(
                    tenant_id,
                    object,
                    relation,
                    &subject.subject_type,
                    &subject.subject_id,
                    now,
                )
                .await?
        {
            let caveat_ok = direct
                .caveat
                .as_ref()
                .is_none_or(|c| evaluate_caveat(c, ctx));
            if caveat_ok {
                self.cache
                    .put(tenant_id, subject, relation, object, ctx, eval_zookie, true);
                return Ok(CheckVerdict {
                    allowed: true,
                    evaluated_zookie: eval_zookie,
                    resolution_path: ResolutionPath::RbacFastPath,
                    visited_hops: 1,
                    latency_micros: u64::try_from(started.elapsed().as_micros())
                        .unwrap_or(u64::MAX),
                });
            }
        }

        let mut walk = GraphWalkSession::new(&*self.repo, tenant_id, schema, ctx, now);
        let raw_allowed = walk.eval_boxed(object, relation, subject, 1).await?;
        let allowed = raw_allowed && !walk.max_depth_exceeded && !walk.cycle_detected;
        let resolution_path = if allowed {
            ResolutionPath::RebacGraph
        } else if walk.max_depth_exceeded || walk.cycle_detected {
            ResolutionPath::DeniedMaxDepth
        } else if walk.caveat_denied {
            ResolutionPath::DeniedCaveat
        } else {
            ResolutionPath::RebacGraph
        };

        if !walk.max_depth_exceeded && !walk.cycle_detected {
            self.cache.put(
                tenant_id,
                subject,
                relation,
                object,
                ctx,
                eval_zookie,
                allowed,
            );
        }
        Ok(CheckVerdict {
            allowed,
            evaluated_zookie: eval_zookie,
            resolution_path,
            visited_hops: walk.max_hops_seen,
            latency_micros: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        })
    }
}
