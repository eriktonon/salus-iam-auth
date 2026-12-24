#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use kernel_http_guard::SovereignLanClient;
use kernel_pqc::{MlKemVariant, canonical_envelope_aad};
use kernel_types::{TenantId, VaultRef};
use kernel_vault::{
    HttpKvVaultAdapter, HttpKvVaultConfig, InMemorySecretStore, PqcEnvelopeVault, SecretStorePort,
};
use zeroize::Zeroizing;

#[tokio::test]
async fn secret_store_seals_and_rejects_cross_tenant_aad() {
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

    let cfg = HttpKvVaultConfig {
        base_url: "https://10.20.30.10:8200".to_owned(),
        bearer_token: Zeroizing::new("s.test-vault-bearer-token".to_owned()),
        request_timeout: Duration::from_secs(2),
    };
    assert!(format!("{cfg:?}").contains("[REDACTED]"));
    let lan = SovereignLanClient::new(Vec::new(), Vec::new(), None, false, Duration::from_secs(2))
        .unwrap();
    assert!(HttpKvVaultAdapter::new(cfg, lan, vault).is_ok());
}
