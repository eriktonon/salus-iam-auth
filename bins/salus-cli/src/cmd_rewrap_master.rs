use std::sync::Arc;
use std::time::Duration;

use kernel_pqc::{AES_GCM_NONCE_LEN, MlKemVariant, RawSealedParts, parse_pqc_master_seed_hex};
use kernel_types::TenantId;
use kernel_vault::{LocalSealedVaultAdapter, PqcEnvelopeVault};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::CliError;
use crate::cli_args::RewrapMasterOpts;

const ROOT_KEK_KEY_ID: &str = "kek-root-01";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewrapMasterReport {
    pub status: String,
    pub local_files_rewrapped: usize,
    pub db_rows_rewrapped: usize,
    pub dry_run: bool,
}

#[derive(sqlx::FromRow)]
struct PgSealedKeyRow {
    id: Uuid,
    tenant_id: Uuid,
    kid: String,
    key_purpose: String,
    kem_encapsulated_key: Vec<u8>,
    aes_gcm_nonce: Vec<u8>,
    encrypted_private_material: Vec<u8>,
    aad_fingerprint_sha256: String,
}

#[derive(sqlx::FromRow)]
struct PgSealedVerifyRow {
    kem_encapsulated_key: Vec<u8>,
    aes_gcm_nonce: Vec<u8>,
    encrypted_private_material: Vec<u8>,
    aad_fingerprint_sha256: String,
}

pub async fn run_rewrap_master(opts: RewrapMasterOpts) -> Result<(), CliError> {
    let report = execute_rewrap_master(opts).await?;
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

pub async fn execute_rewrap_master(opts: RewrapMasterOpts) -> Result<RewrapMasterReport, CliError> {
    if opts.local_vault_dir.is_none() && opts.database_url.is_none() {
        return Err(CliError::Usage(
            "at least one target ('--local-vault-dir' or '--database-url' / DATABASE_URL) is required"
                .to_owned(),
        ));
    }

    let old_seed = parse_pqc_master_seed_hex(&opts.old_seed_hex)
        .map_err(|e| CliError::Usage(format!("invalid --old-seed-hex: {e}")))?;
    let new_seed = parse_pqc_master_seed_hex(&opts.new_seed_hex)
        .map_err(|e| CliError::Usage(format!("invalid --new-seed-hex: {e}")))?;

    let vault_kek_mount = std::env::var("IAM_VAULT_KEK_MOUNT")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "sovereign-iam/pqc-kek".to_owned());
    let vault_ref_uri = format!("vault://{}/kek-01", vault_kek_mount.trim_matches('/'));

    // Dual-seed source vault opens both legacy (`old_seed`) and freshly rotated (`new_seed`) envelopes
    // idempotently without downtime during online rolling re-wrap.
    let source_vault = Arc::new(
        PqcEnvelopeVault::from_dual_master_seeds(
            ROOT_KEK_KEY_ID,
            &vault_ref_uri,
            MlKemVariant::MlKem768,
            &new_seed,
            &old_seed,
        )
        .map_err(|e| CliError::Crypto(format!("source dual-seed vault init failed: {e}")))?,
    );
    let target_vault = Arc::new(
        PqcEnvelopeVault::from_master_seed(
            ROOT_KEK_KEY_ID,
            &vault_ref_uri,
            MlKemVariant::MlKem768,
            &new_seed,
        )
        .map_err(|e| CliError::Crypto(format!("target new-seed vault init failed: {e}")))?,
    );

    // Phase 1: Pre-flight dry-run verification of all local `.json` / `.seal` files before committing SQL.
    let local_adapter = match opts.local_vault_dir.as_ref() {
        Some(dir) => Some(
            LocalSealedVaultAdapter::new(dir, source_vault.clone())
                .map_err(|e| CliError::Crypto(format!("local sealed vault open failed: {e}")))?,
        ),
        None => None,
    };
    let preflight_local_count = match local_adapter.as_ref() {
        Some(adapter) => adapter
            .verify_rewrap_all_files_dry_run(&target_vault)
            .map_err(|e| {
                CliError::Crypto(format!("local vault dry-run verification failed: {e}"))
            })?,
        None => 0,
    };

    // Phase 2: Atomic single-transaction PostgreSQL re-wrap (`BEGIN ... FOR UPDATE ... COMMIT / ROLLBACK`).
    let db_rows_rewrapped = match opts.database_url.as_deref() {
        Some(db_url) => {
            rewrap_postgres_signing_keys(db_url, &source_vault, &target_vault, opts.dry_run).await?
        }
        None => 0,
    };

    // Phase 3: Atomic `0600` + fsync + pre-rename on-disk verification for local sealed files.
    let local_files_rewrapped = match local_adapter.as_ref() {
        Some(adapter) if !opts.dry_run => adapter
            .rewrap_all_files(&target_vault)
            .map_err(|e| CliError::Crypto(format!("local vault atomic rewrap failed: {e}")))?,
        Some(_) => preflight_local_count,
        None => 0,
    };

    Ok(RewrapMasterReport {
        status: "ok".to_owned(),
        local_files_rewrapped,
        db_rows_rewrapped,
        dry_run: opts.dry_run,
    })
}

async fn rewrap_postgres_signing_keys(
    db_url: &str,
    source_vault: &PqcEnvelopeVault,
    target_vault: &PqcEnvelopeVault,
    dry_run: bool,
) -> Result<usize, CliError> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(db_url)
        .await
        .map_err(|e| CliError::Verify(format!("PostgreSQL connect failed: {e}")))?;

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| CliError::Verify(format!("PostgreSQL BEGIN failed: {e}")))?;

    let rows = sqlx::query_as::<_, PgSealedKeyRow>(
        r#"
        SELECT id, tenant_id, kid, key_purpose,
               kem_encapsulated_key, aes_gcm_nonce,
               encrypted_private_material, aad_fingerprint_sha256
        FROM tenants.signing_keys
        ORDER BY tenant_id ASC, created_at ASC
        FOR UPDATE
        "#,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| {
        CliError::Verify(format!(
            "SELECT tenants.signing_keys FOR UPDATE failed: {e}"
        ))
    })?;

    let mut count = 0usize;
    for row in rows {
        let tenant_id = TenantId::from_uuid(row.tenant_id);
        let nonce: [u8; AES_GCM_NONCE_LEN] = row.aes_gcm_nonce.try_into().map_err(|_| {
            CliError::Crypto(format!(
                "signing_key '{}' has invalid AES-GCM nonce length",
                row.kid
            ))
        })?;
        let old_parts = RawSealedParts {
            kem_encapsulated_key: row.kem_encapsulated_key,
            aes_gcm_nonce: nonce,
            encrypted_private_material: row.encrypted_private_material,
            aad_fingerprint_sha256: row.aad_fingerprint_sha256,
        };

        let original_pt = source_vault
            .unseal_tenant_record_raw(tenant_id, &row.key_purpose, &row.kid, &old_parts)
            .map_err(|e| {
                CliError::Crypto(format!(
                    "failed unsealing signing_key '{}' (tenant {tenant_id}): {e}",
                    row.kid
                ))
            })?;
        let new_parts = source_vault
            .rewrap_tenant_record_raw(
                target_vault,
                tenant_id,
                &row.key_purpose,
                &row.kid,
                &old_parts,
            )
            .map_err(|e| {
                CliError::Crypto(format!(
                    "failed re-wrapping signing_key '{}' (tenant {tenant_id}): {e}",
                    row.kid
                ))
            })?;

        if !dry_run {
            sqlx::query(
                r#"
                UPDATE tenants.signing_keys
                SET vault_kek_ref = $1,
                    kem_encapsulated_key = $2,
                    aes_gcm_nonce = $3,
                    encrypted_private_material = $4,
                    aad_fingerprint_sha256 = $5
                WHERE id = $6 AND tenant_id = $7
                "#,
            )
            .bind(target_vault.vault_kek_ref())
            .bind(&new_parts.kem_encapsulated_key)
            .bind(new_parts.aes_gcm_nonce.as_slice())
            .bind(&new_parts.encrypted_private_material)
            .bind(&new_parts.aad_fingerprint_sha256)
            .bind(row.id)
            .bind(row.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                CliError::Verify(format!("UPDATE signing_key '{}' failed: {e}", row.kid))
            })?;

            // Read back updated row inside transaction and verify constant-time round-trip before commit
            let verify_row = sqlx::query_as::<_, PgSealedVerifyRow>(
                r#"
                SELECT kem_encapsulated_key, aes_gcm_nonce,
                       encrypted_private_material, aad_fingerprint_sha256
                FROM tenants.signing_keys
                WHERE id = $1 AND tenant_id = $2
                "#,
            )
            .bind(row.id)
            .bind(row.tenant_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                CliError::Verify(format!(
                    "post-UPDATE readback failed for signing_key '{}': {e}",
                    row.kid
                ))
            })?;

            let verify_nonce: [u8; AES_GCM_NONCE_LEN] = verify_row
                .aes_gcm_nonce
                .try_into()
                .map_err(|_| CliError::Crypto("post-UPDATE nonce length mismatch".to_owned()))?;
            let persisted_parts = RawSealedParts {
                kem_encapsulated_key: verify_row.kem_encapsulated_key,
                aes_gcm_nonce: verify_nonce,
                encrypted_private_material: verify_row.encrypted_private_material,
                aad_fingerprint_sha256: verify_row.aad_fingerprint_sha256,
            };
            let reopened = target_vault
                .unseal_tenant_record_raw(tenant_id, &row.key_purpose, &row.kid, &persisted_parts)
                .map_err(|e| {
                    CliError::Crypto(format!(
                        "post-UPDATE unseal verification failed for signing_key '{}': {e}",
                        row.kid
                    ))
                })?;
            if reopened.len() != original_pt.len()
                || !bool::from(reopened.as_slice().ct_eq(original_pt.as_slice()))
            {
                return Err(CliError::Crypto(format!(
                    "post-UPDATE plaintext mismatch on signing_key '{}'; rolling back transaction",
                    row.kid
                )));
            }
        }

        count = count.saturating_add(1);
    }

    if dry_run {
        tx.rollback()
            .await
            .map_err(|e| CliError::Verify(format!("PostgreSQL dry-run ROLLBACK failed: {e}")))?;
    } else {
        tx.commit()
            .await
            .map_err(|e| CliError::Verify(format!("PostgreSQL COMMIT failed: {e}")))?;
    }
    pool.close().await;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use kernel_pqc::{MlKemVariant, canonical_envelope_aad, fill_os_random};
    use kernel_types::{TenantId, VaultRef};
    use kernel_vault::{LocalSealedVaultAdapter, PqcEnvelopeVault, SecretStorePort};

    use super::*;
    use crate::cli_args::{SalusCommand, parse_cli_args};

    #[tokio::test]
    async fn cli_keys_rewrap_master_dry_run_live_and_idempotent_rerun() {
        let old_hex = "31".repeat(64);
        let new_hex = "7c".repeat(64);
        let old_seed = parse_pqc_master_seed_hex(&old_hex).unwrap();
        let new_seed = parse_pqc_master_seed_hex(&new_hex).unwrap();

        let mut rnd = [0u8; 8];
        fill_os_random(&mut rnd);
        let vault_dir =
            std::env::temp_dir().join(format!("salus-cli-rewrap-test-{}", hex::encode(rnd)));

        let old_vault = Arc::new(
            PqcEnvelopeVault::from_master_seed(
                ROOT_KEK_KEY_ID,
                "vault://sovereign-iam/pqc-kek/kek-01",
                MlKemVariant::MlKem768,
                &old_seed,
            )
            .unwrap(),
        );
        let local_old = LocalSealedVaultAdapter::new(&vault_dir, old_vault.clone()).unwrap();

        let tenant_id = TenantId::new();
        let sref_1 = VaultRef::parse("vault://sovereign-iam/oidc/client-a").unwrap();
        let sref_2 = VaultRef::parse("vault://sovereign-iam/tier2/turnstile").unwrap();
        let aad_1 = canonical_envelope_aad(tenant_id, "oidc_secret", "client-a");
        let aad_2 = canonical_envelope_aad(tenant_id, "tier2_secret", "turnstile");

        local_old
            .put_secret(&sref_1, b"client-a-secret-material", &aad_1)
            .await
            .unwrap();
        local_old
            .put_secret(&sref_2, b"turnstile-tier2-secret", &aad_2)
            .await
            .unwrap();

        // Parse CLI command with --dry-run (does not touch ambient DATABASE_URL when --local-vault-dir is explicit)
        let raw_dry = vec![
            "keys".to_owned(),
            "rewrap-master".to_owned(),
            "--old-seed-hex".to_owned(),
            old_hex.clone(),
            "--new-seed-hex".to_owned(),
            new_hex.clone(),
            "--local-vault-dir".to_owned(),
            vault_dir.to_string_lossy().into_owned(),
            "--dry-run".to_owned(),
        ];
        let SalusCommand::KeysRewrapMaster(dry_opts) = parse_cli_args(&raw_dry).unwrap() else {
            unreachable!("expected KeysRewrapMaster");
        };
        assert!(format!("{dry_opts:?}").contains("[REDACTED]"));
        assert!(!format!("{dry_opts:?}").contains(&old_hex));

        let dry_report = execute_rewrap_master(dry_opts).await.unwrap();
        assert_eq!(
            dry_report,
            RewrapMasterReport {
                status: "ok".to_owned(),
                local_files_rewrapped: 2,
                db_rows_rewrapped: 0,
                dry_run: true,
            }
        );
        // After dry-run, old_vault still opens secrets on disk
        assert_eq!(
            local_old
                .get_secret(&sref_1, &aad_1)
                .await
                .unwrap()
                .as_slice(),
            b"client-a-secret-material"
        );

        // Parse CLI command for live atomic re-wrap
        let raw_live = vec![
            "keys".to_owned(),
            "rewrap-master".to_owned(),
            "--old-seed-hex".to_owned(),
            old_hex.clone(),
            "--new-seed-hex".to_owned(),
            new_hex.clone(),
            "--local-vault-dir".to_owned(),
            vault_dir.to_string_lossy().into_owned(),
        ];
        let SalusCommand::KeysRewrapMaster(live_opts) = parse_cli_args(&raw_live).unwrap() else {
            unreachable!("expected KeysRewrapMaster");
        };
        let live_report = execute_rewrap_master(live_opts.clone()).await.unwrap();
        assert_eq!(
            live_report,
            RewrapMasterReport {
                status: "ok".to_owned(),
                local_files_rewrapped: 2,
                db_rows_rewrapped: 0,
                dry_run: false,
            }
        );

        // Idempotent second run succeeds cleanly even after envelopes are already on new_seed!
        let rerun_report = execute_rewrap_master(live_opts).await.unwrap();
        assert_eq!(rerun_report.local_files_rewrapped, 2);

        // Old seed is retired; single-seed new_vault opens all secrets with zero errors
        assert!(local_old.get_secret(&sref_1, &aad_1).await.is_err());
        let new_vault = Arc::new(
            PqcEnvelopeVault::from_master_seed(
                ROOT_KEK_KEY_ID,
                "vault://sovereign-iam/pqc-kek/kek-01",
                MlKemVariant::MlKem768,
                &new_seed,
            )
            .unwrap(),
        );
        let local_new = LocalSealedVaultAdapter::new(&vault_dir, new_vault).unwrap();
        assert_eq!(
            local_new
                .get_secret(&sref_1, &aad_1)
                .await
                .unwrap()
                .as_slice(),
            b"client-a-secret-material"
        );
        assert_eq!(
            local_new
                .get_secret(&sref_2, &aad_2)
                .await
                .unwrap()
                .as_slice(),
            b"turnstile-tier2-secret"
        );

        let _ = fs::remove_dir_all(&vault_dir);
    }
}
