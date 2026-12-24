use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::domain::scim_models::{
    SCIM_CORE_GROUP_SCHEMA, ScimGroupMemberDto, ScimGroupResource, ScimTokenRecord,
};

pub(crate) fn map_fed_sqlx_err(err: sqlx::Error) -> KernelError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return KernelError::Conflict("federation resource uniqueness conflict".to_owned());
    }
    KernelError::Internal(format!("federation postgres error: {err}"))
}

pub(crate) async fn pg_store_scim_token(
    pool: &PgPool,
    token: ScimTokenRecord,
) -> Result<(), KernelError> {
    sqlx::query(
        "INSERT INTO federation.scim_tokens
         (id, tenant_id, idp_id, name, token_sha256, scopes, status, expires_at, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(token.id)
    .bind(token.tenant_id.as_uuid())
    .bind(token.idp_id)
    .bind(&token.name)
    .bind(&token.token_sha256)
    .bind(&token.scopes)
    .bind(&token.status)
    .bind(token.expires_at)
    .bind(token.created_at)
    .execute(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    Ok(())
}

pub(crate) async fn pg_find_scim_token(
    pool: &PgPool,
    token_sha256: &str,
    now: DateTime<Utc>,
) -> Result<Option<ScimTokenRecord>, KernelError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, idp_id, name, token_sha256, scopes, status, expires_at, revoked_at, created_at
         FROM federation.scim_tokens
         WHERE token_sha256 = $1 AND status = 'active' AND revoked_at IS NULL AND expires_at > $2",
    )
    .bind(token_sha256)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(map_fed_sqlx_err)?;

    row.map(|r| {
        Ok(ScimTokenRecord {
            id: r.try_get("id").map_err(map_fed_sqlx_err)?,
            tenant_id: TenantId::from_uuid(r.try_get("tenant_id").map_err(map_fed_sqlx_err)?),
            idp_id: r.try_get("idp_id").map_err(map_fed_sqlx_err)?,
            name: r.try_get("name").map_err(map_fed_sqlx_err)?,
            token_sha256: r.try_get("token_sha256").map_err(map_fed_sqlx_err)?,
            scopes: r.try_get("scopes").map_err(map_fed_sqlx_err)?,
            status: r.try_get("status").map_err(map_fed_sqlx_err)?,
            expires_at: r.try_get("expires_at").map_err(map_fed_sqlx_err)?,
            revoked_at: r.try_get("revoked_at").map_err(map_fed_sqlx_err)?,
            created_at: r.try_get("created_at").map_err(map_fed_sqlx_err)?,
        })
    })
    .transpose()
}

pub(crate) async fn pg_save_scim_group(
    pool: &PgPool,
    tenant_id: TenantId,
    idp_id: Option<Uuid>,
    mut group: ScimGroupResource,
) -> Result<ScimGroupResource, KernelError> {
    let id = group.id.unwrap_or_else(Uuid::now_v7);
    group.id = Some(id);
    let mut tx = pool.begin().await.map_err(map_fed_sqlx_err)?;
    sqlx::query(
        "INSERT INTO federation.scim_groups (id, tenant_id, idp_id, external_id, display_name, active)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (id) DO UPDATE
         SET external_id = EXCLUDED.external_id, display_name = EXCLUDED.display_name, active = EXCLUDED.active",
    )
    .bind(id)
    .bind(tenant_id.as_uuid())
    .bind(idp_id)
    .bind(&group.external_id)
    .bind(&group.display_name)
    .bind(group.active)
    .execute(&mut *tx)
    .await
    .map_err(map_fed_sqlx_err)?;

    sqlx::query(
        "DELETE FROM federation.scim_group_members WHERE tenant_id = $1 AND scim_group_id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(map_fed_sqlx_err)?;

    for member in &group.members {
        sqlx::query(
            "INSERT INTO federation.scim_group_members (id, tenant_id, scim_group_id, principal_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(tenant_id.as_uuid())
        .bind(id)
        .bind(member.value)
        .execute(&mut *tx)
        .await
        .map_err(map_fed_sqlx_err)?;
    }
    tx.commit().await.map_err(map_fed_sqlx_err)?;
    Ok(group)
}

pub(crate) async fn pg_get_scim_group(
    pool: &PgPool,
    tenant_id: TenantId,
    group_id: Uuid,
) -> Result<Option<ScimGroupResource>, KernelError> {
    let row = sqlx::query(
        "SELECT id, external_id, display_name, active FROM federation.scim_groups WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(group_id)
    .fetch_optional(pool)
    .await
    .map_err(map_fed_sqlx_err)?;

    let Some(r) = row else {
        return Ok(None);
    };
    let member_rows = sqlx::query(
        "SELECT principal_id FROM federation.scim_group_members WHERE tenant_id = $1 AND scim_group_id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(group_id)
    .fetch_all(pool)
    .await
    .map_err(map_fed_sqlx_err)?;

    let mut members = Vec::with_capacity(member_rows.len());
    for mr in member_rows {
        members.push(ScimGroupMemberDto {
            value: mr.try_get("principal_id").map_err(map_fed_sqlx_err)?,
            display: None,
        });
    }
    Ok(Some(ScimGroupResource {
        schemas: vec![SCIM_CORE_GROUP_SCHEMA.to_owned()],
        id: Some(r.try_get("id").map_err(map_fed_sqlx_err)?),
        external_id: r.try_get("external_id").map_err(map_fed_sqlx_err)?,
        display_name: r.try_get("display_name").map_err(map_fed_sqlx_err)?,
        members,
        active: r.try_get("active").map_err(map_fed_sqlx_err)?,
    }))
}

pub(crate) async fn pg_list_scim_groups(
    pool: &PgPool,
    tenant_id: TenantId,
    page: u32,
    limit: u32,
) -> Result<(Vec<ScimGroupResource>, u64), KernelError> {
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM federation.scim_groups WHERE tenant_id = $1",
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(pool)
    .await
    .map_err(map_fed_sqlx_err)?;
    let offset = i64::from((page.saturating_sub(1)).saturating_mul(limit));
    let rows = sqlx::query(
        "SELECT id, external_id, display_name, active
         FROM federation.scim_groups WHERE tenant_id = $1
         ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(tenant_id.as_uuid())
    .bind(i64::from(limit))
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(map_fed_sqlx_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(ScimGroupResource {
            schemas: vec![SCIM_CORE_GROUP_SCHEMA.to_owned()],
            id: Some(r.try_get("id").map_err(map_fed_sqlx_err)?),
            external_id: r.try_get("external_id").map_err(map_fed_sqlx_err)?,
            display_name: r.try_get("display_name").map_err(map_fed_sqlx_err)?,
            members: Vec::new(),
            active: r.try_get("active").map_err(map_fed_sqlx_err)?,
        });
    }
    Ok((out, u64::try_from(total.max(0)).unwrap_or(0)))
}

pub(crate) async fn pg_delete_scim_group(
    pool: &PgPool,
    tenant_id: TenantId,
    group_id: Uuid,
) -> Result<bool, KernelError> {
    let res = sqlx::query("DELETE FROM federation.scim_groups WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id.as_uuid())
        .bind(group_id)
        .execute(pool)
        .await
        .map_err(map_fed_sqlx_err)?;
    Ok(res.rows_affected() > 0)
}
