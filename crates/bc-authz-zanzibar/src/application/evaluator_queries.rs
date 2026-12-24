use chrono::Utc;
use kernel_types::{KernelError, TenantId, Zookie};
use uuid::Uuid;

use crate::application::evaluator::AuthzEngine;
use crate::application::graph_walk::expand_userset_tree;
use crate::domain::models::{
    BatchCheckItemInput, CaveatEvalContext, CheckInput, CheckVerdict, ConsistencyRequirement,
    ObjectRef, RelationTuple, SubjectRef, UsersetTreeNode,
};

impl AuthzEngine {
    /// Evaluates `1..=64` checks in a single call sharing schema and `Zookie` snapshot.
    pub async fn batch_check(
        &self,
        tenant_id: TenantId,
        consistency: ConsistencyRequirement,
        items: Vec<BatchCheckItemInput>,
    ) -> Result<(Zookie, Vec<CheckVerdict>), KernelError> {
        if items.is_empty() || items.len() > 64 {
            return Err(KernelError::validation(
                "batch_check requires between 1 and 64 items",
            ));
        }
        let mut results = Vec::with_capacity(items.len());
        let mut max_z = self.repo.current_zookie(tenant_id).await?;
        for item in items {
            let verdict = self
                .check(CheckInput {
                    tenant_id,
                    subject: item.subject,
                    relation: item.relation,
                    object: item.object,
                    consistency,
                    context: item.context,
                })
                .await?;
            max_z = max_z.max(verdict.evaluated_zookie);
            results.push(verdict);
        }
        Ok((max_z, results))
    }

    /// Expands the effective userset tree for policy debugging and audits.
    pub async fn expand(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
    ) -> Result<(Zookie, UsersetTreeNode), KernelError> {
        let z = self.repo.current_zookie(tenant_id).await?;
        let tree =
            expand_userset_tree(&*self.repo, tenant_id, object, relation, Utc::now(), 0).await?;
        Ok((z, tree))
    }

    /// Lists object IDs of `object_type` for which `subject` holds `relation`.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_objects(
        &self,
        tenant_id: TenantId,
        subject: &SubjectRef,
        relation: &str,
        object_type: &str,
        consistency: ConsistencyRequirement,
        context: &CaveatEvalContext,
        limit: usize,
    ) -> Result<(Zookie, Vec<String>), KernelError> {
        let z = self.repo.current_zookie(tenant_id).await?;
        let candidates = self
            .repo
            .list_candidate_object_ids(tenant_id, object_type, Utc::now())
            .await?;
        let cap = limit.clamp(1, 500);
        let mut allowed_ids = Vec::new();
        for obj_id in candidates {
            if allowed_ids.len() >= cap {
                break;
            }
            let verdict = self
                .check(CheckInput {
                    tenant_id,
                    subject: subject.clone(),
                    relation: relation.to_owned(),
                    object: ObjectRef {
                        object_type: object_type.to_owned(),
                        object_id: obj_id.clone(),
                    },
                    consistency,
                    context: context.clone(),
                })
                .await?;
            if verdict.allowed {
                allowed_ids.push(obj_id);
            }
        }
        Ok((z, allowed_ids))
    }

    /// Lists direct subject IDs of `subject_type` holding `relation` on `object`.
    pub async fn lookup_subjects(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        subject_type: &str,
        consistency: ConsistencyRequirement,
        context: &CaveatEvalContext,
    ) -> Result<(Zookie, Vec<String>), KernelError> {
        let z = self.repo.current_zookie(tenant_id).await?;
        let candidates = self
            .repo
            .list_candidate_subject_ids(tenant_id, subject_type, Utc::now())
            .await?;
        let mut allowed_subs = Vec::new();
        for sub_id in candidates {
            let verdict = self
                .check(CheckInput {
                    tenant_id,
                    subject: SubjectRef {
                        subject_type: subject_type.to_owned(),
                        subject_id: sub_id.clone(),
                        subject_relation: String::new(),
                    },
                    relation: relation.to_owned(),
                    object: object.clone(),
                    consistency,
                    context: context.clone(),
                })
                .await?;
            if verdict.allowed {
                allowed_subs.push(sub_id);
            }
        }
        Ok((z, allowed_subs))
    }

    /// Purges all tuples for a deprovisioned principal during atomic SCIM offboarding.
    pub async fn purge_principal_tuples(
        &self,
        tenant_id: TenantId,
        principal_uuid: Uuid,
    ) -> Result<u64, KernelError> {
        let count = self
            .repo
            .delete_all_tuples_for_subject(tenant_id, "user", &principal_uuid.to_string())
            .await?;
        let z = self.repo.current_zookie(tenant_id).await?;
        self.cache.invalidate_stale_tenant(tenant_id, z.next());
        Ok(count)
    }

    /// Lists all active direct relationship tuples held by `<subject_type>:<subject_id>`.
    pub async fn list_subject_tuples(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
    ) -> Result<Vec<RelationTuple>, KernelError> {
        self.repo
            .list_tuples_for_subject(tenant_id, subject_type, subject_id, Utc::now())
            .await
    }
}
