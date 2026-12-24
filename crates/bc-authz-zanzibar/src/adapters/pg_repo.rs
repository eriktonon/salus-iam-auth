use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, Zookie};
use sqlx::PgPool;
use uuid::Uuid;

use crate::adapters::pg_queries::{
    map_authz_sqlx_err, pg_find_direct_tuple, pg_get_active_schema, pg_list_candidate_objects,
    pg_list_candidate_subjects, pg_list_tuples_for_object_relation, pg_list_tuples_for_subject,
    pg_publish_schema,
};
use crate::domain::models::{
    ObjectRef, PublishedSchemaRecord, RelationTuple, WriteTuplesInput, WriteTuplesOutcome,
};
use crate::domain::ports::AuthzRepository;
use crate::domain::schema_dsl::CompiledSchemaIr;

/// PostgreSQL 16 `AuthzRepository` adapter aligned to `V6__authz_zanzibar_schemas_and_tuples.sql`.
#[derive(Clone)]
pub struct PostgresAuthzRepository {
    pool: PgPool,
}

impl PostgresAuthzRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AuthzRepository for PostgresAuthzRepository {
    async fn publish_schema(
        &self,
        tenant_id: TenantId,
        dsl_source: String,
        compiled: CompiledSchemaIr,
        published_by: Option<Uuid>,
    ) -> Result<PublishedSchemaRecord, KernelError> {
        pg_publish_schema(&self.pool, tenant_id, dsl_source, compiled, published_by).await
    }

    async fn get_active_schema(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<(PublishedSchemaRecord, CompiledSchemaIr)>, KernelError> {
        pg_get_active_schema(&self.pool, tenant_id).await
    }

    async fn current_zookie(&self, tenant_id: TenantId) -> Result<Zookie, KernelError> {
        let max_z: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(zookie) FROM authz.tuple_changelog WHERE tenant_id = $1",
        )
        .bind(tenant_id.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(map_authz_sqlx_err)?;
        Ok(Zookie::from_u64(
            u64::try_from(max_z.unwrap_or(1).max(1)).unwrap_or(1),
        ))
    }

    async fn write_tuples(
        &self,
        input: WriteTuplesInput,
    ) -> Result<WriteTuplesOutcome, KernelError> {
        let mut tx = self.pool.begin().await.map_err(map_authz_sqlx_err)?;
        let mut latest_zookie: i64 = 1;
        let mut deleted_count = 0u32;
        for del in &input.deletes {
            let res = sqlx::query(
                "DELETE FROM authz.tuples
                 WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3
                   AND relation = $4 AND subject_type = $5 AND subject_id = $6 AND subject_relation = $7",
            )
            .bind(input.tenant_id.as_uuid())
            .bind(&del.object.object_type)
            .bind(&del.object.object_id)
            .bind(&del.relation)
            .bind(&del.subject.subject_type)
            .bind(&del.subject.subject_id)
            .bind(&del.subject.subject_relation)
            .execute(&mut *tx)
            .await
            .map_err(map_authz_sqlx_err)?;
            deleted_count =
                deleted_count.saturating_add(u32::try_from(res.rows_affected()).unwrap_or(0));

            latest_zookie = sqlx::query_scalar(
                "INSERT INTO authz.tuple_changelog
                 (tenant_id, operation, object_type, object_id, relation, subject_type, subject_id,
                  subject_relation, actor_principal_id, idempotency_key, correlation_id)
                 VALUES ($1, 'DELETE', $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 RETURNING zookie",
            )
            .bind(input.tenant_id.as_uuid())
            .bind(&del.object.object_type)
            .bind(&del.object.object_id)
            .bind(&del.relation)
            .bind(&del.subject.subject_type)
            .bind(&del.subject.subject_id)
            .bind(&del.subject.subject_relation)
            .bind(input.actor_principal_id)
            .bind(&input.idempotency_key)
            .bind(input.correlation_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_authz_sqlx_err)?;
        }

        let mut written_count = 0u32;
        for wr in &input.writes {
            let tuple_id = Uuid::now_v7();
            let cav_name = wr.caveat.as_ref().map(|c| c.name.as_str());
            let cav_ctx = wr.caveat.as_ref().map(|c| &c.params);
            latest_zookie = sqlx::query_scalar(
                "INSERT INTO authz.tuple_changelog
                 (tenant_id, operation, tuple_id, object_type, object_id, relation, subject_type, subject_id,
                  subject_relation, caveat_name, caveat_context, actor_principal_id, idempotency_key, correlation_id)
                 VALUES ($1, 'INSERT', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 RETURNING zookie",
            )
            .bind(input.tenant_id.as_uuid())
            .bind(tuple_id)
            .bind(&wr.object.object_type)
            .bind(&wr.object.object_id)
            .bind(&wr.relation)
            .bind(&wr.subject.subject_type)
            .bind(&wr.subject.subject_id)
            .bind(&wr.subject.subject_relation)
            .bind(cav_name)
            .bind(cav_ctx)
            .bind(input.actor_principal_id)
            .bind(&input.idempotency_key)
            .bind(input.correlation_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_authz_sqlx_err)?;

            sqlx::query(
                "INSERT INTO authz.tuples
                 (id, tenant_id, object_type, object_id, relation, subject_type, subject_id,
                  subject_relation, caveat_name, caveat_context, created_zookie, expires_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                 ON CONFLICT (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
                 DO UPDATE SET caveat_name = EXCLUDED.caveat_name, caveat_context = EXCLUDED.caveat_context,
                               created_zookie = EXCLUDED.created_zookie, expires_at = EXCLUDED.expires_at",
            )
            .bind(tuple_id)
            .bind(input.tenant_id.as_uuid())
            .bind(&wr.object.object_type)
            .bind(&wr.object.object_id)
            .bind(&wr.relation)
            .bind(&wr.subject.subject_type)
            .bind(&wr.subject.subject_id)
            .bind(&wr.subject.subject_relation)
            .bind(cav_name)
            .bind(cav_ctx)
            .bind(latest_zookie)
            .bind(wr.expires_at)
            .execute(&mut *tx)
            .await
            .map_err(map_authz_sqlx_err)?;
            written_count = written_count.saturating_add(1);
        }
        tx.commit().await.map_err(map_authz_sqlx_err)?;

        Ok(WriteTuplesOutcome {
            zookie: Zookie::from_u64(u64::try_from(latest_zookie.max(1)).unwrap_or(1)),
            written_count,
            deleted_count,
            committed_at: Utc::now(),
        })
    }

    async fn find_direct_tuple(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<RelationTuple>, KernelError> {
        pg_find_direct_tuple(
            &self.pool,
            tenant_id,
            object,
            relation,
            subject_type,
            subject_id,
            now,
        )
        .await
    }

    async fn list_tuples_for_object_relation(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError> {
        pg_list_tuples_for_object_relation(&self.pool, tenant_id, object, relation, now).await
    }

    async fn list_candidate_object_ids(
        &self,
        tenant_id: TenantId,
        object_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError> {
        pg_list_candidate_objects(&self.pool, tenant_id, object_type, now).await
    }

    async fn list_candidate_subject_ids(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError> {
        pg_list_candidate_subjects(&self.pool, tenant_id, subject_type, now).await
    }

    async fn delete_all_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
    ) -> Result<u64, KernelError> {
        let res = sqlx::query(
            "DELETE FROM authz.tuples WHERE tenant_id = $1 AND subject_type = $2 AND subject_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(subject_type)
        .bind(subject_id)
        .execute(&self.pool)
        .await
        .map_err(map_authz_sqlx_err)?;
        Ok(res.rows_affected())
    }

    async fn list_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError> {
        pg_list_tuples_for_subject(&self.pool, tenant_id, subject_type, subject_id, now).await
    }
}
