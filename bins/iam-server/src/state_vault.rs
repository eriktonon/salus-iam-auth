use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bc_bot_defense::{RiskPolicyRepositoryPort, TenantRiskPolicy};
use ipnet::IpNet;
use kernel_http_guard::SovereignLanClient;
use kernel_pqc::{
    MlKemVariant, WormAnchorSigner, derive_master_seed_from_vault_token, derive_seed_32,
    fill_os_random, load_pqc_master_seed, parse_pqc_master_seed_hex,
};
use kernel_types::{KernelError, TenantId};
use kernel_vault::{
    HttpKvVaultAdapter, HttpKvVaultConfig, InMemorySecretStore, LocalSealedVaultAdapter,
    PqcEnvelopeVault, SecretStorePort,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::IamServerConfig;

pub(crate) fn resolve_server_pqc_seed(
    cfg: &IamServerConfig,
) -> Result<Option<Zeroizing<Vec<u8>>>, KernelError> {
    if let Some(ref raw_hex) = cfg.pqc_master_seed_hex {
        return parse_pqc_master_seed_hex(raw_hex)
            .map(Some)
            .map_err(|e| KernelError::validation(e.to_string()));
    }
    if let Some(ref path) = cfg.pqc_master_seed_file {
        return load_pqc_master_seed(path)
            .map(Some)
            .map_err(|e| KernelError::validation(e.to_string()));
    }
    if cfg.vault_url.is_some()
        && let Some(ref vtok) = cfg.vault_token
    {
        return derive_master_seed_from_vault_token(&cfg.vault_kek_mount, vtok)
            .map(Some)
            .map_err(|e| KernelError::validation(e.to_string()));
    }
    if cfg.is_production() {
        return Err(KernelError::ServiceUnavailable(
            "IAM_PQC_MASTER_SEED_HEX (or Vault KEK) is required in production".to_owned(),
        ));
    }
    Ok(None)
}

pub(crate) fn resolve_server_hmac_secret(
    cfg: &IamServerConfig,
) -> Result<Option<Zeroizing<Vec<u8>>>, KernelError> {
    if let Some(ref raw) = cfg.bot_defense_hmac_secret {
        let t = raw.trim();
        if t.len() >= 64
            && let Ok(dec) = hex::decode(t)
            && dec.len() >= 32
        {
            return Ok(Some(Zeroizing::new(dec)));
        }
        if t.len() >= 32 {
            return Ok(Some(Zeroizing::new(t.as_bytes().to_vec())));
        }
        return Err(KernelError::validation(
            "IAM_BOT_DEFENSE_HMAC_SECRET must be >= 32 bytes (or >= 64 hex chars)",
        ));
    }
    if cfg.is_production() {
        return Err(KernelError::ServiceUnavailable(
            "IAM_BOT_DEFENSE_HMAC_SECRET is required in production".to_owned(),
        ));
    }
    Ok(None)
}

pub fn resolve_previous_server_pqc_seed(
    explicit_hex: Option<&str>,
) -> Result<Option<Zeroizing<Vec<u8>>>, KernelError> {
    if let Some(raw_hex) = explicit_hex.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_pqc_master_seed_hex(raw_hex).map(Some).map_err(|e| {
            KernelError::validation(format!("IAM_PQC_MASTER_SEED_PREVIOUS_HEX: {e}"))
        });
    }
    if let Ok(env_hex) = std::env::var("IAM_PQC_MASTER_SEED_PREVIOUS_HEX") {
        let trimmed = Zeroizing::new(env_hex.trim().to_owned());
        if !trimmed.is_empty() {
            return parse_pqc_master_seed_hex(&trimmed).map(Some).map_err(|e| {
                KernelError::validation(format!("IAM_PQC_MASTER_SEED_PREVIOUS_HEX: {e}"))
            });
        }
    }
    if let Ok(env_file) = std::env::var("IAM_PQC_MASTER_SEED_PREVIOUS_FILE") {
        let path = env_file.trim();
        if !path.is_empty() {
            return load_pqc_master_seed(path).map(Some).map_err(|e| {
                KernelError::validation(format!("IAM_PQC_MASTER_SEED_PREVIOUS_FILE: {e}"))
            });
        }
    }
    Ok(None)
}

/// Resolves deterministic `PqcEnvelopeVault` AND deterministic WORM `slh_dsa_pub_b64u` (dropping
/// the SLH-DSA private key immediately so zero `SLH-DSA` signing state lives on `iam-server`, `AD-10`).
pub fn build_envelope_vault_and_worm_pub(
    config: &IamServerConfig,
) -> Result<(Arc<PqcEnvelopeVault>, String), KernelError> {
    build_envelope_vault_and_worm_pub_with_previous(
        config,
        config
            .pqc_master_seed_previous_hex
            .as_deref()
            .map(String::as_str),
    )
}

/// Resolves deterministic `PqcEnvelopeVault` with optional `IAM_PQC_MASTER_SEED_PREVIOUS_HEX` fallback
/// enabling zero-downtime root KEK master-seed rotation while envelopes are re-wrapped online.
pub fn build_envelope_vault_and_worm_pub_with_previous(
    config: &IamServerConfig,
    explicit_previous_seed_hex: Option<&str>,
) -> Result<(Arc<PqcEnvelopeVault>, String), KernelError> {
    let vault_ref_uri = format!(
        "vault://{}/kek-01",
        config.vault_kek_mount.trim_matches('/')
    );
    match config.resolve_pqc_master_seed()? {
        Some(seed) => {
            let mut vault = PqcEnvelopeVault::from_master_seed(
                "kek-root-01",
                vault_ref_uri,
                MlKemVariant::MlKem768,
                &seed,
            )
            .map_err(|e| KernelError::Internal(e.to_string()))?;
            if let Some(prev_seed) = resolve_previous_server_pqc_seed(explicit_previous_seed_hex)? {
                let same_seed = prev_seed.len() == seed.len()
                    && bool::from(prev_seed.as_slice().ct_eq(seed.as_slice()));
                if !same_seed {
                    vault = vault
                        .with_previous_master_seed(
                            "kek-root-01",
                            MlKemVariant::MlKem768,
                            &prev_seed,
                        )
                        .map_err(|e| KernelError::Internal(e.to_string()))?;
                }
            }
            let worm_pub = WormAnchorSigner::from_master_seed("worker-worm-slh-01", &seed)
                .map_err(|e| KernelError::Internal(e.to_string()))?
                .public_key_b64u();
            Ok((Arc::new(vault), worm_pub))
        }
        None if config.is_test() => {
            let vault =
                PqcEnvelopeVault::generate("kek-root-01", vault_ref_uri, MlKemVariant::MlKem768)
                    .map_err(|e| KernelError::Internal(e.to_string()))?;
            let worm_pub = WormAnchorSigner::generate("worker-worm-slh-01").public_key_b64u();
            Ok((Arc::new(vault), worm_pub))
        }
        None => Err(KernelError::ServiceUnavailable(
            "deterministic IAM_PQC_MASTER_SEED_HEX (or Vault KEK) required outside IAM_ENV=test"
                .to_owned(),
        )),
    }
}

/// Instantiates `SecretStorePort` per `IAM_VAULT_MODE` (`http_kv_v2` | `local_sealed_file` | `memory`).
pub fn build_secret_store(
    config: &IamServerConfig,
    envelope_vault: Arc<PqcEnvelopeVault>,
) -> Result<Arc<dyn SecretStorePort>, KernelError> {
    match config.vault_mode.as_str() {
        "local_sealed_file" => {
            if config.is_production() && !config.allow_local_sealed_vault {
                return Err(KernelError::ServiceUnavailable(
                    "IAM_VAULT_MODE=local_sealed_file is blocked in production unless IAM_ALLOW_LOCAL_SEALED_VAULT=true"
                        .to_owned(),
                ));
            }
            let adapter = LocalSealedVaultAdapter::new(&config.local_vault_dir, envelope_vault)
                .map_err(|e| KernelError::ServiceUnavailable(e.to_string()))?;
            Ok(Arc::new(adapter))
        }
        "http_kv_v2" => {
            let (Some(v_url), Some(v_tok)) = (&config.vault_url, &config.vault_token) else {
                return Err(KernelError::ServiceUnavailable(
                    "IAM_VAULT_URL and IAM_VAULT_TOKEN are required when IAM_VAULT_MODE=http_kv_v2"
                        .to_owned(),
                ));
            };
            let allowlist = parse_lan_allowlist(&config.lan_allowlist_cidrs)?;
            let ca_pem = match config.vault_ca_cert_path.as_deref() {
                Some(path) => match std::fs::read(path) {
                    Ok(bytes) => Some(bytes),
                    Err(e) if config.is_production() => {
                        return Err(KernelError::ServiceUnavailable(format!(
                            "failed reading IAM_VAULT_CA_CERT_PATH '{path}': {e}"
                        )));
                    }
                    Err(_) => None,
                },
                None => None,
            };
            let timeout = Duration::from_millis(config.vault_timeout_ms.clamp(200, 5_000));
            let lan_client =
                SovereignLanClient::new(allowlist, Vec::new(), ca_pem.as_deref(), false, timeout)
                    .map_err(|e| KernelError::ServiceUnavailable(e.to_string()))?;
            let adapter = HttpKvVaultAdapter::new(
                HttpKvVaultConfig {
                    base_url: v_url.clone(),
                    kv_mount: "secret".to_owned(),
                    bearer_token: v_tok.clone(),
                    request_timeout: timeout,
                },
                lan_client,
                envelope_vault,
            )
            .map_err(|e| KernelError::ServiceUnavailable(e.to_string()))?;
            Ok(Arc::new(adapter))
        }
        "memory" => {
            if config.is_production() {
                return Err(KernelError::ServiceUnavailable(
                    "IAM_VAULT_MODE=memory is forbidden in production".to_owned(),
                ));
            }
            Ok(Arc::new(InMemorySecretStore::new(envelope_vault)))
        }
        other => Err(KernelError::validation(format!(
            "unsupported IAM_VAULT_MODE '{other}' (expected http_kv_v2, local_sealed_file, or memory)"
        ))),
    }
}

fn parse_lan_allowlist(cidrs: &[String]) -> Result<Vec<IpNet>, KernelError> {
    let mut nets = Vec::with_capacity(cidrs.len());
    for raw in cidrs {
        let net = IpNet::from_str(raw).map_err(|e| {
            KernelError::validation(format!("invalid IAM_LAN_ALLOWLIST_CIDR '{raw}': {e}"))
        })?;
        nets.push(net);
    }
    Ok(nets)
}

/// Derives a 32-byte key for stateless Hosted Login/Consent CSRF tokens.
pub fn derive_csrf_secret(
    hmac_secret: Option<&[u8]>,
) -> Result<Arc<Zeroizing<[u8; 32]>>, KernelError> {
    if let Some(secret) = hmac_secret {
        let derived = derive_seed_32(b"salus-csrf-salt-v1", secret, b"salus-hosted-ui-csrf-v1")
            .map_err(|e| KernelError::Internal(e.to_string()))?;
        return Ok(Arc::new(derived));
    }
    let mut rnd = Zeroizing::new([0u8; 32]);
    fill_os_random(rnd.as_mut());
    Ok(Arc::new(rnd))
}

/// Applies runtime `IAM_BOT_TIER0_RPS_LIMIT`, `IAM_BOT_TIER2_TIMEOUT_MS`, and explicit non-prod
/// plain-HTTP (`!tls_enabled && !trust_proxy_headers`) TLS-signal alignment on risk policies.
pub struct ConfiguredRiskPolicyAdapter {
    pub inner: Arc<dyn RiskPolicyRepositoryPort>,
    pub tier0_rps_override: Option<u32>,
    pub tier2_timeout_override: Option<u16>,
    pub disable_pqc_tls_on_plain_http_nonprod: bool,
}

#[async_trait]
impl RiskPolicyRepositoryPort for ConfiguredRiskPolicyAdapter {
    async fn get_policy_or_default(
        &self,
        tenant_id: TenantId,
    ) -> Result<TenantRiskPolicy, KernelError> {
        let mut policy = self.inner.get_policy_or_default(tenant_id).await?;
        if let Some(rps) = self.tier0_rps_override {
            policy.tier0_ip_rps_limit = rps;
        }
        if let Some(timeout_ms) = self.tier2_timeout_override {
            policy.external_timeout_ms = timeout_ms;
        }
        if self.disable_pqc_tls_on_plain_http_nonprod {
            policy.require_pqc_tls_signal = false;
        }
        Ok(policy)
    }
}
