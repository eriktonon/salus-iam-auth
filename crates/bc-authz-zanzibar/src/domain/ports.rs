use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, Zookie};

use crate::domain::models::{
    ObjectRef, PublishedSchemaRecord, RelationTuple, WriteTuplesInput, WriteTuplesOutcome,
};
use crate::domain::schema_dsl::CompiledSchemaIr;

/// Hexagonal storage port for `authz` schema (`V6__authz_zanzibar_schemas_and_tuples.sql`).
#[async_trait]
pub trait AuthzRepository: Send + Sync {
    async fn publish_schema(
        &self,
        tenant_id: TenantId,
        dsl_source: String,
        compiled: CompiledSchemaIr,
        published_by: Option<uuid::Uuid>,
    ) -> Result<PublishedSchemaRecord, KernelError>;

    async fn get_active_schema(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<(PublishedSchemaRecord, CompiledSchemaIr)>, KernelError>;

    async fn current_zookie(&self, tenant_id: TenantId) -> Result<Zookie, KernelError>;

    async fn write_tuples(
        &self,
        input: WriteTuplesInput,
    ) -> Result<WriteTuplesOutcome, KernelError>;

    /// `O(1)` RBAC direct fast-path lookup (`idx_tuples_rbac_direct_fast_path`).
    async fn find_direct_tuple(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<RelationTuple>, KernelError>;

    /// Forward index-only scan: all tuples for `(tenant_id, object_type, object_id, relation)`.
    async fn list_tuples_for_object_relation(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError>;

    /// Lists distinct candidate object IDs of `object_type` for `ListObjects`.
    async fn list_candidate_object_ids(
        &self,
        tenant_id: TenantId,
        object_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError>;

    /// Lists distinct candidate direct subject IDs of `subject_type` in `tenant_id` for `LookupSubjects`.
    async fn list_candidate_subject_ids(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError>;

    /// Purges all tuples where `subject = user:<principal_id>` during atomic SCIM offboarding.
    async fn delete_all_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
    ) -> Result<u64, KernelError>;

    /// Reverse index-only scan: all active direct tuples held by `<subject_type>:<subject_id>`.
    async fn list_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError>;
}
