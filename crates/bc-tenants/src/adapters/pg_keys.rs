use chrono::{DateTime, Utc};
use kernel_outbox::{CloudEventV1, enqueue_in_tx};
use kernel_pqc::{PqcCompositeJwk, StandardOidcJwk, SuiteStatus};
use kernel_types::{KernelError, TenantId};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::domain::models::{RotateTenantKeysInput, SealedSigningKeyRecord, SigningKeyMeta};

#[derive(sqlx::FromRow)]
pub(crate) struct PgSigningKeyRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub kid: String,
    pub key_purpose: String,
    pub suite_id: String,
    pub kem_envelope_suite: String,
    pub status: String,
    pub ed25519_pub_b64u: Option<String>,
    pub mldsa65_pub_b64u: Option<String>,
    pub slh_dsa_pub_b64u: Option<String>,
    pub public_jwk_classical: Option<serde_json::Value>,
    pub public_jwk_pqc: serde_json::Value,
    pub vault_kek_ref: String,
    pub kem_encapsulated_key: Vec<u8>,
    pub aes_gcm_nonce: Vec<u8>,
    pub encrypted_private_material: Vec<u8>,
    pub aad_fingerprint_sha256: String,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub(crate) fn parse_status(raw: &str) -> SuiteStatus {
    match raw {
        "next" => SuiteStatus::Next,
        "active" => SuiteStatus::Active,
        "retiring" => SuiteStatus::Retiring,
        _ => SuiteStatus::Revoked,
    }
}

pub(crate) fn row_to_meta(row: PgSigningKeyRow) -> Result<SigningKeyMeta, KernelError> {
    let classical: Option<StandardOidcJwk> = match row.public_jwk_classical {
        Some(v) => Some(
            serde_json::from_value(v)
                .map_err(|e| KernelError::Internal(format!("classical jwk parse: {e}")))?,
        ),
        None => None,
    };
    let pqc: PqcCompositeJwk = serde_json::from_value(row.public_jwk_pqc)
        .map_err(|e| KernelError::Internal(format!("pqc jwk parse: {e}")))?;

    Ok(SigningKeyMeta {
        tenant_id: TenantId::from_uuid(row.tenant_id),
        kid: row.kid,
        key_purpose: row.key_purpose,
        suite_id: row.suite_id,
        status: parse_status(&row.status),
        public_jwk_classical: classical,
        public_jwk_pqc: pqc,
        not_before: row.not_before,
        expires_at: row.expires_at,
    })
}

pub(crate) fn row_to_sealed(row: PgSigningKeyRow) -> Result<SealedSigningKeyRecord, KernelError> {
    let nonce: [u8; 12] = row
        .aes_gcm_nonce
        .try_into()
        .map_err(|_| KernelError::Internal("signing_keys nonce length != 12".to_owned()))?;
    let classical: Option<StandardOidcJwk> = match row.public_jwk_classical {
        Some(v) => Some(
            serde_json::from_value(v)
                .map_err(|e| KernelError::Internal(format!("classical jwk parse: {e}")))?,
        ),
        None => None,
    };
    let pqc: PqcCompositeJwk = serde_json::from_value(row.public_jwk_pqc)
        .map_err(|e| KernelError::Internal(format!("pqc jwk parse: {e}")))?;

    Ok(SealedSigningKeyRecord {
        id: row.id,
        tenant_id: TenantId::from_uuid(row.tenant_id),
        kid: row.kid,
        key_purpose: row.key_purpose,
        suite_id: row.suite_id,
        kem_envelope_suite: row.kem_envelope_suite,
        status: parse_status(&row.status),
        ed25519_pub_b64u: row.ed25519_pub_b64u,
        mldsa65_pub_b64u: row.mldsa65_pub_b64u,
        slh_dsa_pub_b64u: row.slh_dsa_pub_b64u,
        public_jwk_classical: classical,
        public_jwk_pqc: pqc,
        vault_kek_ref: row.vault_kek_ref,
        kem_encapsulated_key: row.kem_encapsulated_key,
        aes_gcm_nonce: nonce,
        encrypted_private_material: row.encrypted_private_material,
        aad_fingerprint_sha256: row.aad_fingerprint_sha256,
        not_before: row.not_before,
        expires_at: row.expires_at,
    })
}

pub(crate) async fn insert_sealed_key_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    key: &SealedSigningKeyRecord,
) -> Result<(), KernelError> {
    let classical_json = key
        .public_jwk_classical
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| KernelError::Internal(format!("classical jwk encode: {e}")))?;
    let pqc_json = serde_json::to_value(&key.public_jwk_pqc)
        .map_err(|e| KernelError::Internal(format!("pqc jwk encode: {e}")))?;

    sqlx::query(
        r#"
        INSERT INTO tenants.signing_keys (
            id, tenant_id, kid, key_purpose, suite_id, kem_envelope_suite,
            status, ed25519_pub_b64u, mldsa65_pub_b64u, slh_dsa_pub_b64u,
            public_jwk_classical, public_jwk_pqc, vault_kek_ref,
            kem_encapsulated_key, aes_gcm_nonce, encrypted_private_material,
            aad_fingerprint_sha256, not_before, expires_at
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
        "#,
    )
    .bind(key.id)
    .bind(key.tenant_id.into_uuid())
    .bind(&key.kid)
    .bind(&key.key_purpose)
    .bind(&key.suite_id)
    .bind(&key.kem_envelope_suite)
    .bind(key.status.as_str())
    .bind(&key.ed25519_pub_b64u)
    .bind(&key.mldsa65_pub_b64u)
    .bind(&key.slh_dsa_pub_b64u)
    .bind(classical_json)
    .bind(pqc_json)
    .bind(&key.vault_kek_ref)
    .bind(&key.kem_encapsulated_key)
    .bind(key.aes_gcm_nonce.as_slice())
    .bind(&key.encrypted_private_material)
    .bind(&key.aad_fingerprint_sha256)
    .bind(key.not_before)
    .bind(key.expires_at)
    .execute(&mut **tx)
    .await
    .map_err(|e| KernelError::Internal(format!("insert signing_key failed: {e}")))?;
    Ok(())
}

pub(crate) async fn rotate_keys_tx(
    pool: &PgPool,
    input: RotateTenantKeysInput,
) -> Result<Vec<SigningKeyMeta>, KernelError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| KernelError::Internal(format!("tx begin: {e}")))?;

    sqlx::query(
        r#"
        UPDATE tenants.signing_keys
        SET status = 'retiring',
            rotated_at = NOW(),
            expires_at = NOW() + ($3 * INTERVAL '1 second'),
            public_jwk_pqc = jsonb_set(public_jwk_pqc, '{status}', '"retiring"')
        WHERE tenant_id = $1 AND key_purpose = $2 AND status = 'active'
        "#,
    )
    .bind(input.tenant_id.into_uuid())
    .bind(&input.key_purpose)
    .bind(input.grace_window_seconds)
    .execute(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("retire active key: {e}")))?;

    let promoted: Option<String> = sqlx::query_scalar(
        r#"
        UPDATE tenants.signing_keys
        SET status = 'active',
            public_jwk_pqc = jsonb_set(public_jwk_pqc, '{status}', '"active"')
        WHERE id = (
            SELECT id FROM tenants.signing_keys
            WHERE tenant_id = $1 AND key_purpose = $2 AND status = 'next'
            ORDER BY created_at ASC LIMIT 1
        )
        RETURNING kid
        "#,
    )
    .bind(input.tenant_id.into_uuid())
    .bind(&input.key_purpose)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("promote next key: {e}")))?;

    let mut replacement = input.replacement_next_key;
    let active_kid = if let Some(kid) = promoted {
        kid
    } else {
        replacement.status = SuiteStatus::Active;
        replacement.public_jwk_pqc.status = SuiteStatus::Active;
        replacement.kid.clone()
    };
    insert_sealed_key_in_tx(&mut tx, &replacement).await?;

    let ev = CloudEventV1::new(
        input.tenant_id,
        "iam.keys.rotated.v1",
        "sovereign-iam/bc-tenants",
        Some(active_kid.clone()),
        serde_json::json!({ "new_active_key_id": active_kid, "key_purpose": input.key_purpose }),
        input.correlation_id,
    );
    enqueue_in_tx(&mut tx, &ev)
        .await
        .map_err(KernelError::from)?;

    let rows = sqlx::query_as::<_, PgSigningKeyRow>(
        r#"
        SELECT id, tenant_id, kid, key_purpose, suite_id, kem_envelope_suite,
               status, ed25519_pub_b64u, mldsa65_pub_b64u, slh_dsa_pub_b64u,
               public_jwk_classical, public_jwk_pqc, vault_kek_ref,
               kem_encapsulated_key, aes_gcm_nonce, encrypted_private_material,
               aad_fingerprint_sha256, not_before, expires_at
        FROM tenants.signing_keys
        WHERE tenant_id = $1 AND status IN ('active', 'retiring')
        ORDER BY created_at DESC
        "#,
    )
    .bind(input.tenant_id.into_uuid())
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| KernelError::Internal(format!("fetch rotated keys: {e}")))?;

    tx.commit()
        .await
        .map_err(|e| KernelError::Internal(format!("tx commit: {e}")))?;

    rows.into_iter().map(row_to_meta).collect()
}
