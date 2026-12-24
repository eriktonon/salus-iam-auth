use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::adapters::pg_scim::map_fed_sqlx_err;
use crate::domain::models::LinkedIdentityRecord;

pub(crate) fn decode_link_row(
    r: &sqlx::postgres::PgRow,
) -> Result<LinkedIdentityRecord, KernelError> {
    Ok(LinkedIdentityRecord {
        id: r.try_get("id").map_err(map_fed_sqlx_err)?,
        tenant_id: TenantId::from_uuid(r.try_get("tenant_id").map_err(map_fed_sqlx_err)?),
        idp_id: r.try_get("idp_id").map_err(map_fed_sqlx_err)?,
        principal_id: PrincipalId::from_uuid(r.try_get("principal_id").map_err(map_fed_sqlx_err)?),
        issuer: r.try_get("issuer").map_err(map_fed_sqlx_err)?,
        immutable_sub: r.try_get("immutable_sub").map_err(map_fed_sqlx_err)?,
        scim_external_id: r.try_get("scim_external_id").map_err(map_fed_sqlx_err)?,
        external_username: r.try_get("external_username").map_err(map_fed_sqlx_err)?,
        external_email: r.try_get("external_email").map_err(map_fed_sqlx_err)?,
        external_display_name: r
            .try_get("external_display_name")
            .map_err(map_fed_sqlx_err)?,
        provisioning_source: r.try_get("provisioning_source").map_err(map_fed_sqlx_err)?,
        active: r.try_get("active").map_err(map_fed_sqlx_err)?,
        last_authenticated_at: r
            .try_get("last_authenticated_at")
            .map_err(map_fed_sqlx_err)?,
        deprovisioned_at: r.try_get("deprovisioned_at").map_err(map_fed_sqlx_err)?,
        created_at: r.try_get("created_at").map_err(map_fed_sqlx_err)?,
    })
}

pub(crate) async fn pg_find_link_by_subject(
    pool: &PgPool,
    tenant_id: TenantId,
    idp_id: Uuid,
    issuer: &str,
    immutable_sub: &str,
) -> Result<Option<LinkedIdentityRecord>, KernelError> {
    let row = sqlx::query(
        "SELECT * FROM federation.linked_identities
         WHERE tenant_id = $1 AND idp_id = $2 AND issuer = $3 AND immutable_sub = $4",
    )
    .bind(tenant_id.as_uuid())
    .bind(idp_id)
    .bind(issuer)
    .bind(immutable_sub)
    .fetch_optional(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    row.as_ref().map(decode_link_row).transpose()
}

pub(crate) async fn pg_find_link_by_principal(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
) -> Result<Option<LinkedIdentityRecord>, KernelError> {
    let row = sqlx::query(
        "SELECT * FROM federation.linked_identities WHERE tenant_id = $1 AND principal_id = $2 LIMIT 1",
    )
    .bind(tenant_id.as_uuid())
    .bind(principal_id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    row.as_ref().map(decode_link_row).transpose()
}

pub(crate) async fn pg_list_links(
    pool: &PgPool,
    tenant_id: TenantId,
    page: u32,
    limit: u32,
) -> Result<(Vec<LinkedIdentityRecord>, u64), KernelError> {
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM federation.linked_identities WHERE tenant_id = $1",
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    let offset = i64::from((page.saturating_sub(1)).saturating_mul(limit));
    let rows = sqlx::query(
        "SELECT * FROM federation.linked_identities WHERE tenant_id = $1
         ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(tenant_id.as_uuid())
    .bind(i64::from(limit))
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    let items = rows
        .iter()
        .map(decode_link_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((items, u64::try_from(total.max(0)).unwrap_or(0)))
}

pub(crate) async fn pg_save_link(
    pool: &PgPool,
    record: LinkedIdentityRecord,
    raw_claims: serde_json::Value,
) -> Result<LinkedIdentityRecord, KernelError> {
    sqlx::query(
        "INSERT INTO federation.linked_identities
         (id, tenant_id, idp_id, principal_id, issuer, immutable_sub, scim_external_id,
          external_username, external_email, external_display_name, raw_claims_metadata,
          provisioning_source, active, last_authenticated_at, deprovisioned_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
    )
    .bind(record.id)
    .bind(record.tenant_id.as_uuid())
    .bind(record.idp_id)
    .bind(record.principal_id.as_uuid())
    .bind(&record.issuer)
    .bind(&record.immutable_sub)
    .bind(&record.scim_external_id)
    .bind(&record.external_username)
    .bind(&record.external_email)
    .bind(&record.external_display_name)
    .bind(raw_claims)
    .bind(&record.provisioning_source)
    .bind(record.active)
    .bind(record.last_authenticated_at)
    .bind(record.deprovisioned_at)
    .bind(record.created_at)
    .execute(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    Ok(record)
}

pub(crate) async fn pg_touch_link_auth(
    pool: &PgPool,
    tenant_id: TenantId,
    link_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), KernelError> {
    sqlx::query(
        "UPDATE federation.linked_identities SET last_authenticated_at = $3
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(link_id)
    .bind(now)
    .execute(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    Ok(())
}

pub(crate) async fn pg_deactivate_links(
    pool: &PgPool,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    now: DateTime<Utc>,
) -> Result<u64, KernelError> {
    let res = sqlx::query(
        "UPDATE federation.linked_identities
         SET active = FALSE, deprovisioned_at = $3
         WHERE tenant_id = $1 AND principal_id = $2 AND active = TRUE",
    )
    .bind(tenant_id.as_uuid())
    .bind(principal_id.as_uuid())
    .bind(now)
    .execute(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    Ok(res.rows_affected())
}
