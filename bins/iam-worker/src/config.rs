use kernel_pqc::{
    derive_master_seed_from_vault_token, load_pqc_master_seed, parse_pqc_master_seed_hex,
};
use kernel_types::KernelError;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct IamWorkerConfig {
    pub env_mode: String,
    pub worker_id: String,
    pub metrics_bind: String,
    pub database_url: Option<String>,
    pub poll_interval_ms: u64,
    pub outbox_batch_size: u32,
    pub pqc_master_seed_hex: Option<Zeroizing<String>>,
    pub pqc_master_seed_file: Option<String>,
    pub vault_url: Option<String>,
    pub vault_kek_mount: String,
    pub vault_token: Option<Zeroizing<String>>,
}

fn lookup_first(lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| lookup(k))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

impl IamWorkerConfig {
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    #[must_use]
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let metrics_bind = lookup_first(&lookup, &["IAM_METRICS_BIND_ADDR", "IAM_METRICS_BIND"])
            .or_else(|| {
                lookup_first(&lookup, &["IAM_WORKER_HEALTH_PORT"])
                    .map(|port| format!("127.0.0.1:{port}"))
            })
            .unwrap_or_else(|| "127.0.0.1:8462".to_owned());

        Self {
            env_mode: lookup_first(&lookup, &["IAM_ENV"])
                .unwrap_or_else(|| "development".to_owned())
                .to_ascii_lowercase(),
            worker_id: lookup_first(&lookup, &["IAM_WORKER_ID"])
                .unwrap_or_else(|| "iam-worker-01".to_owned()),
            metrics_bind,
            database_url: lookup_first(&lookup, &["DATABASE_URL", "IAM_DATABASE_URL"]),
            poll_interval_ms: lookup_first(&lookup, &["IAM_OUTBOX_POLL_INTERVAL_MS"])
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(500),
            outbox_batch_size: lookup_first(&lookup, &["IAM_OUTBOX_BATCH_SIZE"])
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(32),
            pqc_master_seed_hex: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_HEX"])
                .map(Zeroizing::new),
            pqc_master_seed_file: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_FILE"]),
            vault_url: lookup_first(&lookup, &["IAM_VAULT_URL"]),
            vault_kek_mount: lookup_first(&lookup, &["IAM_VAULT_KEK_MOUNT"])
                .unwrap_or_else(|| "sovereign-iam/pqc-kek".to_owned()),
            vault_token: lookup_first(&lookup, &["IAM_VAULT_TOKEN"]).map(Zeroizing::new),
        }
    }

    #[must_use]
    pub fn is_production(&self) -> bool {
        matches!(self.env_mode.as_str(), "production" | "prod")
    }

    pub fn resolve_pqc_master_seed(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KernelError> {
        if let Some(ref raw_hex) = self.pqc_master_seed_hex {
            return parse_pqc_master_seed_hex(raw_hex)
                .map(Some)
                .map_err(|e| KernelError::validation(e.to_string()));
        }
        if let Some(ref path) = self.pqc_master_seed_file {
            return load_pqc_master_seed(path)
                .map(Some)
                .map_err(|e| KernelError::validation(e.to_string()));
        }
        if self.vault_url.is_some()
            && let Some(ref vtok) = self.vault_token
        {
            return derive_master_seed_from_vault_token(&self.vault_kek_mount, vtok)
                .map(Some)
                .map_err(|e| KernelError::validation(e.to_string()));
        }
        if self.is_production() {
            return Err(KernelError::ServiceUnavailable(
                "IAM_PQC_MASTER_SEED_HEX (or IAM_VAULT_URL + IAM_VAULT_TOKEN) required in production"
                    .to_owned(),
            ));
        }
        Ok(None)
    }
}
