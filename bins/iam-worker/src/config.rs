use std::fmt;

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
    pub db_max_conns: u32,
    pub db_min_conns: u32,
    pub db_acquire_timeout_ms: u64,
    pub db_idle_timeout_secs: u64,
    pub poll_interval_ms: u64,
    pub outbox_batch_size: u32,
    pub worm_anchor_interval_secs: u64,
    pub worm_anchor_batch_events: u32,
    pub pqc_master_seed_hex: Option<Zeroizing<String>>,
    pub pqc_master_seed_file: Option<String>,
    pub vault_url: Option<String>,
    pub vault_kek_mount: String,
    pub vault_token: Option<Zeroizing<String>>,
    pub worm_s3_endpoint: Option<String>,
    pub worm_bucket: Option<String>,
    pub worm_s3_region: String,
    pub worm_s3_access_key: Option<String>,
    pub worm_s3_secret_key: Option<Zeroizing<String>>,
    pub worm_s3_ca_cert_path: Option<String>,
    pub worm_object_lock_mode: String,
    pub worm_retention_days: u32,
    pub worm_retry_base_backoff_ms: u64,
    pub wazuh_syslog_endpoint: Option<String>,
    pub wazuh_syslog_ca_cert_path: Option<String>,
}

impl fmt::Debug for IamWorkerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IamWorkerConfig")
            .field("env_mode", &self.env_mode)
            .field("worker_id", &self.worker_id)
            .field("metrics_bind", &self.metrics_bind)
            .field("worm_s3_endpoint", &self.worm_s3_endpoint)
            .field("worm_bucket", &self.worm_bucket)
            .field("worm_s3_region", &self.worm_s3_region)
            .field("worm_object_lock_mode", &self.worm_object_lock_mode)
            .field("worm_retention_days", &self.worm_retention_days)
            .field("wazuh_syslog_endpoint", &self.wazuh_syslog_endpoint)
            .field(
                "worm_s3_secret_key",
                &self.worm_s3_secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn lookup_first(lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| lookup(k))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn normalize_object_lock_mode(raw: Option<String>) -> String {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("GOVERNANCE") => "GOVERNANCE".to_owned(),
        _ => "COMPLIANCE".to_owned(),
    }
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

        let db_max_conns = lookup_first(
            &lookup,
            &["IAM_WORKER_DB_MAX_CONNS", "IAM_DB_MAX_CONNECTIONS"],
        )
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(8)
        .clamp(1, 32);
        let db_min_conns = lookup_first(
            &lookup,
            &["IAM_WORKER_DB_MIN_CONNS", "IAM_DB_MIN_CONNECTIONS"],
        )
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1)
        .min(db_max_conns);

        Self {
            env_mode: lookup_first(&lookup, &["IAM_ENV"])
                .unwrap_or_else(|| "development".to_owned())
                .to_ascii_lowercase(),
            worker_id: lookup_first(&lookup, &["IAM_WORKER_ID"])
                .unwrap_or_else(|| "iam-worker-01".to_owned()),
            metrics_bind,
            database_url: lookup_first(&lookup, &["DATABASE_URL", "IAM_DATABASE_URL"]),
            db_max_conns,
            db_min_conns,
            db_acquire_timeout_ms: lookup_first(&lookup, &["IAM_DB_ACQUIRE_TIMEOUT_MS"])
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1_500)
                .clamp(100, 30_000),
            db_idle_timeout_secs: lookup_first(&lookup, &["IAM_DB_IDLE_TIMEOUT_SECS"])
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(300)
                .clamp(10, 3_600),
            poll_interval_ms: lookup_first(&lookup, &["IAM_OUTBOX_POLL_INTERVAL_MS"])
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(500)
                .clamp(100, 60_000),
            outbox_batch_size: lookup_first(&lookup, &["IAM_OUTBOX_BATCH_SIZE"])
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(32)
                .clamp(1, 500),
            worm_anchor_interval_secs: lookup_first(&lookup, &["IAM_WORM_ANCHOR_INTERVAL_SECS"])
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(60)
                .clamp(1, 3_600),
            worm_anchor_batch_events: lookup_first(&lookup, &["IAM_WORM_ANCHOR_BATCH_EVENTS"])
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(1_000)
                .clamp(1, 5_000),
            pqc_master_seed_hex: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_HEX"])
                .map(Zeroizing::new),
            pqc_master_seed_file: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_FILE"]),
            vault_url: lookup_first(&lookup, &["IAM_VAULT_URL"]),
            vault_kek_mount: lookup_first(&lookup, &["IAM_VAULT_KEK_MOUNT"])
                .unwrap_or_else(|| "sovereign-iam/pqc-kek".to_owned()),
            vault_token: lookup_first(&lookup, &["IAM_VAULT_TOKEN"]).map(Zeroizing::new),
            worm_s3_endpoint: lookup_first(&lookup, &["IAM_WORM_S3_ENDPOINT"]),
            worm_bucket: lookup_first(&lookup, &["IAM_WORM_BUCKET"]),
            worm_s3_region: lookup_first(&lookup, &["IAM_WORM_S3_REGION"])
                .unwrap_or_else(|| "us-east-1".to_owned()),
            worm_s3_access_key: lookup_first(&lookup, &["IAM_WORM_S3_ACCESS_KEY"]),
            worm_s3_secret_key: lookup_first(&lookup, &["IAM_WORM_S3_SECRET_KEY"])
                .map(Zeroizing::new),
            worm_s3_ca_cert_path: lookup_first(&lookup, &["IAM_WORM_S3_CA_CERT_PATH"]),
            worm_object_lock_mode: normalize_object_lock_mode(lookup_first(
                &lookup,
                &["IAM_WORM_OBJECT_LOCK_MODE"],
            )),
            worm_retention_days: lookup_first(&lookup, &["IAM_WORM_RETENTION_DAYS"])
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(365)
                .clamp(1, 36_500),
            worm_retry_base_backoff_ms: lookup_first(&lookup, &["IAM_WORM_RETRY_BASE_MS"])
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(500)
                .clamp(10, 30_000),
            wazuh_syslog_endpoint: lookup_first(&lookup, &["IAM_WAZUH_SYSLOG_ENDPOINT"]),
            wazuh_syslog_ca_cert_path: lookup_first(&lookup, &["IAM_WAZUH_SYSLOG_CA_CERT_PATH"]),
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
