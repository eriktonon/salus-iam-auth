use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, Zookie};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::domain::models::{
    CaveatBinding, ObjectRef, PublishedSchemaRecord, RelationTuple, SubjectRef,
};
use crate::domain::schema_dsl::CompiledSchemaIr;

pub(crate) fn map_authz_sqlx_err(err: sqlx::Error) -> KernelError {
    KernelError::Internal(format!("authz postgres error: {err}"))
}

pub(crate) async fn pg_publish_schema(
    pool: &PgPool,
    tenant_id: TenantId,
    dsl_source: String,
    compiled: CompiledSchemaIr,
    published_by: Option<Uuid>,
) -> Result<PublishedSchemaRecord, KernelError> {
    let mut tx = pool.begin().await.map_err(map_authz_sqlx_err)?;
    let prev_max: Option<i32> = sqlx::query_scalar(
        "SELECT MAX(schema_version) FROM authz.authorization_schemas WHERE tenant_id = $1",
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(map_authz_sqlx_err)?;

    sqlx::query(
        "UPDATE authz.authorization_schemas SET is_active = FALSE WHERE tenant_id = $1 AND is_active = TRUE",
    )
    .bind(tenant_id.as_uuid())
    .execute(&mut *tx)
    .await
    .map_err(map_authz_sqlx_err)?;

    let next_ver = prev_max.unwrap_or(0).saturating_add(1);
    let ns_count = i32::try_from(compiled.namespaces.len()).unwrap_or(1);
    let dsl_sha256 = compiled.dsl_sha256.clone();
    let ir_json = serde_json::to_value(&compiled)
        .map_err(|e| KernelError::Internal(format!("schema IR serialize error: {e}")))?;
    let now = Utc::now();

    sqlx::query(
        "INSERT INTO authz.authorization_schemas
         (id, tenant_id, schema_version, dsl_source, dsl_sha256, compiled_ir, namespaces_count, is_active, published_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, $8, $9)",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id.as_uuid())
    .bind(next_ver)
    .bind(&dsl_source)
    .bind(&dsl_sha256)
    .bind(ir_json)
    .bind(ns_count)
    .bind(published_by)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_authz_sqlx_err)?;
    tx.commit().await.map_err(map_authz_sqlx_err)?;

    Ok(PublishedSchemaRecord {
        tenant_id,
        schema_version: next_ver,
        dsl_source,
        dsl_sha256,
        namespaces_count: ns_count,
        published_at: now,
    })
}

pub(crate) async fn pg_get_active_schema(
    pool: &PgPool,
    tenant_id: TenantId,
) -> Result<Option<(PublishedSchemaRecord, CompiledSchemaIr)>, KernelError> {
    let row = sqlx::query(
        "SELECT schema_version, dsl_source, dsl_sha256, compiled_ir, namespaces_count, created_at
         FROM authz.authorization_schemas
         WHERE tenant_id = $1 AND is_active = TRUE LIMIT 1",
    )
    .bind(tenant_id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(map_authz_sqlx_err)?;

    let Some(r) = row else {
        return Ok(None);
    };
    let ir_val: serde_json::Value = r.try_get("compiled_ir").map_err(map_authz_sqlx_err)?;
    let ir: CompiledSchemaIr = serde_json::from_value(ir_val)
        .map_err(|e| KernelError::Internal(format!("schema IR decode error: {e}")))?;
    let rec = PublishedSchemaRecord {
        tenant_id,
        schema_version: r.try_get("schema_version").map_err(map_authz_sqlx_err)?,
        dsl_source: r.try_get("dsl_source").map_err(map_authz_sqlx_err)?,
        dsl_sha256: r.try_get("dsl_sha256").map_err(map_authz_sqlx_err)?,
        namespaces_count: r.try_get("namespaces_count").map_err(map_authz_sqlx_err)?,
        published_at: r.try_get("created_at").map_err(map_authz_sqlx_err)?,
    };
    Ok(Some((rec, ir)))
}

pub(crate) fn decode_tuple_row(r: &sqlx::postgres::PgRow) -> Result<RelationTuple, KernelError> {
    let caveat_name: Option<String> = r.try_get("caveat_name").map_err(map_authz_sqlx_err)?;
    let caveat_context: Option<serde_json::Value> =
        r.try_get("caveat_context").map_err(map_authz_sqlx_err)?;
    let caveat = match (caveat_name, caveat_context) {
        (Some(name), Some(params)) => Some(CaveatBinding { name, params }),
        _ => None,
    };
    let z_i64: i64 = r.try_get("created_zookie").map_err(map_authz_sqlx_err)?;
    Ok(RelationTuple {
        object: ObjectRef {
            object_type: r.try_get("object_type").map_err(map_authz_sqlx_err)?,
            object_id: r.try_get("object_id").map_err(map_authz_sqlx_err)?,
        },
        relation: r.try_get("relation").map_err(map_authz_sqlx_err)?,
        subject: SubjectRef {
            subject_type: r.try_get("subject_type").map_err(map_authz_sqlx_err)?,
            subject_id: r.try_get("subject_id").map_err(map_authz_sqlx_err)?,
            subject_relation: r.try_get("subject_relation").map_err(map_authz_sqlx_err)?,
        },
        caveat,
        created_zookie: Zookie::from_u64(u64::try_from(z_i64.max(1)).unwrap_or(1)),
        expires_at: r.try_get("expires_at").map_err(map_authz_sqlx_err)?,
    })
}

pub(crate) async fn pg_find_direct_tuple(
    pool: &PgPool,
    tenant_id: TenantId,
    object: &ObjectRef,
    relation: &str,
    subject_type: &str,
    subject_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<RelationTuple>, KernelError> {
    let row = sqlx::query(
        "SELECT object_type, object_id, relation, subject_type, subject_id, subject_relation,
                caveat_name, caveat_context, created_zookie, expires_at
         FROM authz.tuples
         WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3 AND relation = $4
           AND subject_type = $5 AND subject_id = $6 AND subject_relation = ''
           AND (expires_at IS NULL OR expires_at > $7)
         LIMIT 1",
    )
    .bind(tenant_id.as_uuid())
    .bind(&object.object_type)
    .bind(&object.object_id)
    .bind(relation)
    .bind(subject_type)
    .bind(subject_id)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(map_authz_sqlx_err)?;
    row.as_ref().map(decode_tuple_row).transpose()
}

pub(crate) async fn pg_list_tuples_for_object_relation(
    pool: &PgPool,
    tenant_id: TenantId,
    object: &ObjectRef,
    relation: &str,
    now: DateTime<Utc>,
) -> Result<Vec<RelationTuple>, KernelError> {
    let rows = sqlx::query(
        "SELECT object_type, object_id, relation, subject_type, subject_id, subject_relation,
                caveat_name, caveat_context, created_zookie, expires_at
         FROM authz.tuples
         WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3 AND relation = $4
           AND (expires_at IS NULL OR expires_at > $5)",
    )
    .bind(tenant_id.as_uuid())
    .bind(&object.object_type)
    .bind(&object.object_id)
    .bind(relation)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(map_authz_sqlx_err)?;
    rows.iter().map(decode_tuple_row).collect()
}

pub(crate) async fn pg_list_candidate_objects(
    pool: &PgPool,
    tenant_id: TenantId,
    object_type: &str,
    now: DateTime<Utc>,
) -> Result<Vec<String>, KernelError> {
    sqlx::query_scalar(
        "SELECT DISTINCT object_id FROM authz.tuples
         WHERE tenant_id = $1 AND object_type = $2 AND (expires_at IS NULL OR expires_at > $3)
         ORDER BY object_id ASC LIMIT 1000",
    )
    .bind(tenant_id.as_uuid())
    .bind(object_type)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(map_authz_sqlx_err)
}

pub(crate) async fn pg_list_candidate_subjects(
    pool: &PgPool,
    tenant_id: TenantId,
    subject_type: &str,
    now: DateTime<Utc>,
) -> Result<Vec<String>, KernelError> {
    sqlx::query_scalar(
        "SELECT DISTINCT subject_id FROM authz.tuples
         WHERE tenant_id = $1 AND subject_type = $2 AND subject_relation = ''
           AND (expires_at IS NULL OR expires_at > $3)
         ORDER BY subject_id ASC LIMIT 1000",
    )
    .bind(tenant_id.as_uuid())
    .bind(subject_type)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(map_authz_sqlx_err)
}

pub(crate) async fn pg_list_tuples_for_subject(
    pool: &PgPool,
    tenant_id: TenantId,
    subject_type: &str,
    subject_id: &str,
    now: DateTime<Utc>,
) -> Result<Vec<RelationTuple>, KernelError> {
    let rows = sqlx::query(
        "SELECT object_type, object_id, relation, subject_type, subject_id, subject_relation,
                caveat_name, caveat_context, created_zookie, expires_at
         FROM authz.tuples
         WHERE tenant_id = $1 AND subject_type = $2 AND subject_id = $3 AND subject_relation = ''
           AND (expires_at IS NULL OR expires_at > $4)
         ORDER BY object_type ASC, object_id ASC, relation ASC",
    )
    .bind(tenant_id.as_uuid())
    .bind(subject_type)
    .bind(subject_id)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(map_authz_sqlx_err)?;
    rows.iter().map(decode_tuple_row).collect()
}
