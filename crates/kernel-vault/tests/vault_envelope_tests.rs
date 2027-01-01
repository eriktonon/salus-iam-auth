#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use kernel_http_guard::SovereignLanClient;
use kernel_pqc::{ENVELOPE_VERSION_V1, ENVELOPE_VERSION_V2, MlKemVariant, canonical_envelope_aad};
use kernel_types::{TenantId, VaultRef};
use kernel_vault::{
    HttpKvVaultAdapter, HttpKvVaultConfig, InMemorySecretStore, LocalSealedVaultAdapter,
    PqcEnvelopeVault, SecretStorePort, VaultError, X_VAULT_TOKEN_HEADER, extract_sealed_envelope,
};
use zeroize::Zeroizing;

#[tokio::test]
async fn secret_store_v2_mal_bind_v1_compat_and_http_kv_v2_hardening() {
    let vault = Arc::new(
        PqcEnvelopeVault::generate(
            "kek-01",
            "vault://sovereign-iam/master-kek",
            MlKemVariant::MlKem768,
        )
        .unwrap(),
    );
    let store = InMemorySecretStore::new(vault.clone());
    let secret_ref = VaultRef::parse("vault://sovereign-iam/tier2/turnstile-secret").unwrap();
    let t1 = TenantId::new();
    let t2 = TenantId::new();
    let aad1 = canonical_envelope_aad(t1, "tier2_secret", "turnstile");
    let aad2 = canonical_envelope_aad(t2, "tier2_secret", "turnstile");

    store
        .put_secret(&secret_ref, b"turnstile-secret-token", &aad1)
        .await
        .unwrap();
    let opened = store.get_secret(&secret_ref, &aad1).await.unwrap();
    assert_eq!(opened.as_slice(), b"turnstile-secret-token");
    assert!(store.get_secret(&secret_ref, &aad2).await.is_err());

    // Verify V1 envelope unseal backward compatibility
    let env_v1 = vault.seal_v1(b"v1-legacy-payload", &aad1).unwrap();
    assert_eq!(env_v1.version, ENVELOPE_VERSION_V1);
    assert_eq!(
        vault.unseal(&env_v1, &aad1).unwrap().as_slice(),
        b"v1-legacy-payload"
    );

    // Verify KV v2 double-nested `data.data.envelope` AND single-nested `data.envelope`
    let env_v2 = vault.seal(b"kv-v2-secret", &aad1).unwrap();
    assert_eq!(env_v2.version, ENVELOPE_VERSION_V2);
    let kv2_body = serde_json::to_vec(&serde_json::json!({
        "request_id": "req-123",
        "data": {
            "data": { "envelope": env_v2 },
            "metadata": { "version": 1 }
        }
    }))
    .unwrap();
    let extracted_v2 = extract_sealed_envelope(&kv2_body, &secret_ref).unwrap();
    assert_eq!(
        vault.unseal(&extracted_v2, &aad1).unwrap().as_slice(),
        b"kv-v2-secret"
    );

    let single_body = serde_json::to_vec(&serde_json::json!({
        "data": { "envelope": env_v1 }
    }))
    .unwrap();
    let extracted_v1 = extract_sealed_envelope(&single_body, &secret_ref).unwrap();
    assert_eq!(
        vault.unseal(&extracted_v1, &aad1).unwrap().as_slice(),
        b"v1-legacy-payload"
    );

    // Dynamic kv_mount, X-Vault-Token + Authorization: Bearer, and standbyok=true health URL
    let cfg = HttpKvVaultConfig {
        base_url: "https://10.20.30.10:8200".to_owned(),
        kv_mount: "sovereign-kv".to_owned(),
        bearer_token: Zeroizing::new("s.test-vault-bearer-token".to_owned()),
        request_timeout: Duration::from_secs(2),
    };
    assert!(format!("{cfg:?}").contains("[REDACTED]"));
    let lan = SovereignLanClient::new(Vec::new(), Vec::new(), None, false, Duration::from_secs(2))
        .unwrap();
    let adapter = HttpKvVaultAdapter::new(cfg, lan.clone(), vault.clone()).unwrap();
    assert_eq!(
        adapter.secret_data_url(&secret_ref),
        "https://10.20.30.10:8200/v1/sovereign-kv/data/sovereign-iam/tier2/turnstile-secret"
    );
    assert_eq!(
        adapter.health_url(),
        "https://10.20.30.10:8200/v1/sys/health?standbyok=true"
    );
    let hdrs = adapter.build_auth_headers().unwrap();
    assert!(hdrs.get("authorization").unwrap().is_sensitive());
    assert_eq!(
        hdrs.get(X_VAULT_TOKEN_HEADER).unwrap().to_str().unwrap(),
        "s.test-vault-bearer-token"
    );
    assert!(hdrs.get(X_VAULT_TOKEN_HEADER).unwrap().is_sensitive());

    let bad_mount = HttpKvVaultConfig::new(
        "https://10.20.30.10:8200",
        Zeroizing::new("tok".into()),
        Duration::from_secs(2),
    )
    .with_kv_mount("../escape");
    assert!(HttpKvVaultAdapter::new(bad_mount, lan, vault).is_err());
}

#[tokio::test]
async fn local_sealed_vault_adapter_enforces_0700_0600_atomic_v2_and_live_canary() {
    let vault = Arc::new(
        PqcEnvelopeVault::generate(
            "local-kek-01",
            "vault://sovereign-iam/local-kek",
            MlKemVariant::MlKem768,
        )
        .unwrap(),
    );
    let mut rand_suffix = [0u8; 8];
    kernel_pqc::fill_os_random(&mut rand_suffix);
    let tmp_dir =
        std::env::temp_dir().join(format!("salus-vault-test-{}", hex::encode(rand_suffix)));

    let local = LocalSealedVaultAdapter::new(&tmp_dir, vault).unwrap();
    local.health_check().await.unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(local.root_dir()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    let secret_ref = VaultRef::parse("vault://sovereign-iam/oidc/client-secret-01").unwrap();
    let missing_ref = VaultRef::parse("vault://sovereign-iam/oidc/missing").unwrap();
    let aad_ok = canonical_envelope_aad(TenantId::new(), "oidc_client", "c1");
    let aad_bad = canonical_envelope_aad(TenantId::new(), "oidc_client", "c1");

    assert!(matches!(
        local.get_secret(&missing_ref, &aad_ok).await,
        Err(VaultError::NotFound(_))
    ));

    local
        .put_secret(&secret_ref, b"super-secret-client-material", &aad_ok)
        .await
        .unwrap();

    let file_path = local.secret_file_path(&secret_ref);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    let opened = local.get_secret(&secret_ref, &aad_ok).await.unwrap();
    assert_eq!(opened.as_slice(), b"super-secret-client-material");
    assert!(local.get_secret(&secret_ref, &aad_bad).await.is_err());

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn dual_seed_fallback_and_atomic_rewrap_retire_old_seed_with_zero_downtime() {
    let old_seed = [0x41u8; 64];
    let new_seed = [0x92u8; 64];
    let tenant_a = TenantId::new();
    let tenant_b = TenantId::new();
    let aad_a = canonical_envelope_aad(tenant_a, "oidc_client", "app-alpha");
    let aad_b = canonical_envelope_aad(tenant_b, "oidc_client", "app-alpha");

    let old_vault = PqcEnvelopeVault::from_master_seed(
        "kek-root-01",
        "vault://sovereign-iam/pqc-kek/kek-01",
        MlKemVariant::MlKem768,
        &old_seed,
    )
    .unwrap();
    assert!(!old_vault.has_previous_kek());

    let dual_vault = PqcEnvelopeVault::from_dual_master_seeds(
        "kek-root-01",
        "vault://sovereign-iam/pqc-kek/kek-01",
        MlKemVariant::MlKem768,
        &new_seed,
        &old_seed,
    )
    .unwrap();
    assert!(dual_vault.has_previous_kek());

    let new_only_vault = PqcEnvelopeVault::from_master_seed(
        "kek-root-01",
        "vault://sovereign-iam/pqc-kek/kek-01",
        MlKemVariant::MlKem768,
        &new_seed,
    )
    .unwrap();

    // 1. Legacy V2 envelope, V1 envelope, and raw tenant signing-key parts sealed under old_seed
    let legacy_env_v2 = old_vault.seal(b"legacy-v2-kek-material", &aad_a).unwrap();
    let legacy_env_v1 = old_vault
        .seal_v1(b"legacy-v1-kek-material", &aad_a)
        .unwrap();
    let legacy_raw_parts = old_vault
        .seal_tenant_record_raw(tenant_a, "token_signing", "kid-2026-q4", &[0x5Au8; 64])
        .unwrap();

    // Zero-downtime fallback: dual_vault opens all legacy artifacts, while rejecting wrong tenant AAD
    assert_eq!(
        dual_vault
            .unseal(&legacy_env_v2, &aad_a)
            .unwrap()
            .as_slice(),
        b"legacy-v2-kek-material"
    );
    assert_eq!(
        dual_vault
            .unseal(&legacy_env_v1, &aad_a)
            .unwrap()
            .as_slice(),
        b"legacy-v1-kek-material"
    );
    assert!(dual_vault.unseal(&legacy_env_v2, &aad_b).is_err());
    assert_eq!(
        dual_vault
            .unseal_tenant_record_raw(tenant_a, "token_signing", "kid-2026-q4", &legacy_raw_parts)
            .unwrap()
            .as_slice(),
        &[0x5Au8; 64]
    );
    assert!(
        dual_vault
            .unseal_tenant_record_raw(tenant_b, "token_signing", "kid-2026-q4", &legacy_raw_parts)
            .is_err()
    );

    // 2. All new seals on dual_vault use new_seed exclusively
    let fresh_env = dual_vault.seal(b"fresh-on-new-seed", &aad_a).unwrap();
    assert_eq!(
        new_only_vault
            .unseal(&fresh_env, &aad_a)
            .unwrap()
            .as_slice(),
        b"fresh-on-new-seed"
    );
    assert!(old_vault.unseal(&fresh_env, &aad_a).is_err());

    // 3. Rewrap envelope (including upgrading V1 -> V2 MAL-BIND) & raw tenant signing key parts
    let rewrapped_v2 = dual_vault
        .rewrap_envelope(&new_only_vault, &legacy_env_v1, &aad_a)
        .unwrap();
    assert_eq!(rewrapped_v2.version, ENVELOPE_VERSION_V2);
    assert_eq!(
        new_only_vault
            .unseal(&rewrapped_v2, &aad_a)
            .unwrap()
            .as_slice(),
        b"legacy-v1-kek-material"
    );
    assert!(old_vault.unseal(&rewrapped_v2, &aad_a).is_err());

    let rewrapped_parts = dual_vault
        .rewrap_tenant_record_raw(
            &new_only_vault,
            tenant_a,
            "token_signing",
            "kid-2026-q4",
            &legacy_raw_parts,
        )
        .unwrap();
    assert_eq!(
        new_only_vault
            .unseal_tenant_record_raw(tenant_a, "token_signing", "kid-2026-q4", &rewrapped_parts)
            .unwrap()
            .as_slice(),
        &[0x5Au8; 64]
    );
    assert!(
        old_vault
            .unseal_tenant_record_raw(tenant_a, "token_signing", "kid-2026-q4", &rewrapped_parts)
            .is_err()
    );

    // 4. LocalSealedVaultAdapter::rewrap_all_files (.pqc.json + .seal with 0600 atomic verification)
    let mut rand_suffix = [0u8; 8];
    kernel_pqc::fill_os_random(&mut rand_suffix);
    let tmp_dir = std::env::temp_dir().join(format!(
        "salus-vault-rewrap-test-{}",
        hex::encode(rand_suffix)
    ));

    let old_arc = Arc::new(old_vault);
    let dual_arc = Arc::new(dual_vault);
    let new_only_arc = Arc::new(new_only_vault);

    let local_old = LocalSealedVaultAdapter::new(&tmp_dir, old_arc.clone()).unwrap();
    let ref1 = VaultRef::parse("vault://sovereign-iam/oidc/rp-secret-1").unwrap();
    let ref2 = VaultRef::parse("vault://sovereign-iam/scim/connector-token-2").unwrap();
    let aad_ref1 = canonical_envelope_aad(tenant_a, "oidc_secret", "rp-1");
    let aad_ref2 = canonical_envelope_aad(tenant_b, "scim_token", "conn-2");

    local_old
        .put_secret(&ref1, b"rp-secret-payload-01", &aad_ref1)
        .await
        .unwrap();
    local_old
        .put_secret(&ref2, b"scim-token-payload-02", &aad_ref2)
        .await
        .unwrap();

    // Also place a custom `.seal` bundled envelope file in the directory
    let custom_aad = canonical_envelope_aad(tenant_a, "custom_seal", "item-3");
    let custom_env = old_arc
        .seal(b"bundled-seal-payload-03", &custom_aad)
        .unwrap();
    let custom_seal_path = local_old.root_dir().join("custom_item.seal");
    fs::write(
        &custom_seal_path,
        serde_json::to_vec(&serde_json::json!({
            "envelope": custom_env,
            "aad_hex": hex::encode(&custom_aad),
        }))
        .unwrap(),
    )
    .unwrap();

    let local_dual = LocalSealedVaultAdapter::new(&tmp_dir, dual_arc).unwrap();
    assert_eq!(
        local_dual
            .verify_rewrap_all_files_dry_run(&new_only_arc)
            .unwrap(),
        3
    );
    // Dry-run did not mutate disk: old_vault still opens ref1
    assert_eq!(
        local_old
            .get_secret(&ref1, &aad_ref1)
            .await
            .unwrap()
            .as_slice(),
        b"rp-secret-payload-01"
    );

    // Live atomic rewrap
    assert_eq!(local_dual.rewrap_all_files(&new_only_arc).unwrap(), 3);

    // Old seed is now completely retired and rejected
    assert!(local_old.get_secret(&ref1, &aad_ref1).await.is_err());
    assert!(local_old.get_secret(&ref2, &aad_ref2).await.is_err());

    // Single-seed new_only adapter opens all rewrapped secrets cleanly with 0600 permissions intact
    let local_new = LocalSealedVaultAdapter::new(&tmp_dir, new_only_arc.clone()).unwrap();
    assert_eq!(
        local_new
            .get_secret(&ref1, &aad_ref1)
            .await
            .unwrap()
            .as_slice(),
        b"rp-secret-payload-01"
    );
    assert_eq!(
        local_new
            .get_secret(&ref2, &aad_ref2)
            .await
            .unwrap()
            .as_slice(),
        b"scim-token-payload-02"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [
            local_new.secret_file_path(&ref1),
            local_new.secret_file_path(&ref2),
            custom_seal_path.clone(),
        ] {
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}
