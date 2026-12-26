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
