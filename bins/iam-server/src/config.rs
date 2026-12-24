use std::fmt;

use kernel_pqc::{
    derive_master_seed_from_vault_token, load_pqc_master_seed, parse_pqc_master_seed_hex,
};
use kernel_types::KernelError;
use zeroize::Zeroizing;

/// Runtime configuration for `iam-server`, aligned with `docker-compose.yml` (`[F-03]`, `[F-05]`).
#[derive(Clone)]
pub struct IamServerConfig {
    pub env_mode: String,
    pub http_bind: String,
    pub grpc_bind: String,
    pub metrics_bind: String,
    pub database_url: Option<String>,
    pub issuer_base_url: String,
    pub control_plane_audience: String,
    pub webauthn_rp_id: String,
    pub webauthn_origin: String,
    pub tls_enabled: bool,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub bootstrap_setup_token: Option<String>,
    pub bot_defense_hmac_secret: Option<Zeroizing<String>>,
    pub pqc_master_seed_hex: Option<Zeroizing<String>>,
    pub pqc_master_seed_file: Option<String>,
    pub vault_url: Option<String>,
    pub vault_kek_mount: String,
    pub vault_token: Option<Zeroizing<String>>,
    pub vault_timeout_ms: u64,
    pub trust_proxy_headers: bool,
    pub trusted_proxy_cidrs: Vec<String>,
}

impl fmt::Debug for IamServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IamServerConfig")
            .field("env_mode", &self.env_mode)
            .field("http_bind", &self.http_bind)
            .field("grpc_bind", &self.grpc_bind)
            .field("metrics_bind", &self.metrics_bind)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("issuer_base_url", &self.issuer_base_url)
            .field("control_plane_audience", &self.control_plane_audience)
            .field("tls_enabled", &self.tls_enabled)
            .field("trust_proxy_headers", &self.trust_proxy_headers)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .finish()
    }
}

fn lookup_first(lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| lookup(k))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl IamServerConfig {
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    #[must_use]
    pub fn for_test(issuer_base_url: &str, rp_id: &str, rp_origin: &str) -> Self {
        let mut cfg = Self::from_lookup(|_| None);
        cfg.env_mode = "test".to_owned();
        cfg.issuer_base_url = issuer_base_url.to_owned();
        cfg.webauthn_rp_id = rp_id.to_owned();
        cfg.webauthn_origin = rp_origin.to_owned();
        cfg
    }

    #[must_use]
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let env_mode = lookup_first(&lookup, &["IAM_ENV"])
            .unwrap_or_else(|| "development".to_owned())
            .to_ascii_lowercase();
        let raw_cert = lookup_first(&lookup, &["IAM_TLS_CERT_PATH"]);
        let raw_key = lookup_first(&lookup, &["IAM_TLS_KEY_PATH"]);
        let tls_enabled = match lookup_first(&lookup, &["IAM_TLS_ENABLED"])
            .as_deref()
            .and_then(parse_bool_flag)
        {
            Some(flag) => flag,
            None => raw_cert.is_some() && raw_key.is_some(),
        };
        let (tls_cert_path, tls_key_path) = if tls_enabled {
            (raw_cert, raw_key)
        } else {
            (None, None)
        };
        let trust_proxy_headers = lookup_first(&lookup, &["IAM_TRUST_PROXY_HEADERS"])
            .as_deref()
            .and_then(parse_bool_flag)
            .unwrap_or(false);
        let trusted_proxy_cidrs = lookup_first(
            &lookup,
            &["IAM_TRUSTED_PROXIES", "IAM_TRUSTED_PROXIES_CIDR"],
        )
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            "127.0.0.1/32,::1/128"
                .split(',')
                .map(str::to_owned)
                .collect()
        });

        Self {
            env_mode,
            http_bind: lookup_first(&lookup, &["IAM_HTTPS_BIND_ADDR", "IAM_HTTP_BIND"])
                .unwrap_or_else(|| "0.0.0.0:8460".to_owned()),
            grpc_bind: lookup_first(&lookup, &["IAM_GRPC_BIND_ADDR", "IAM_GRPC_BIND"])
                .unwrap_or_else(|| "0.0.0.0:8461".to_owned()),
            metrics_bind: lookup_first(&lookup, &["IAM_METRICS_BIND_ADDR", "IAM_METRICS_BIND"])
                .unwrap_or_else(|| "127.0.0.1:8462".to_owned()),
            database_url: lookup_first(&lookup, &["DATABASE_URL", "IAM_DATABASE_URL"]),
            issuer_base_url: lookup_first(&lookup, &["IAM_ISSUER_BASE_URL"])
                .unwrap_or_else(|| "https://localhost:8460".to_owned()),
            control_plane_audience: lookup_first(&lookup, &["IAM_CONTROL_PLANE_AUDIENCE"])
                .unwrap_or_else(|| "sovereign-iam-api".to_owned()),
            webauthn_rp_id: lookup_first(&lookup, &["IAM_WEBAUTHN_RP_ID"])
                .unwrap_or_else(|| "localhost".to_owned()),
            webauthn_origin: lookup_first(&lookup, &["IAM_WEBAUTHN_ORIGIN"])
                .unwrap_or_else(|| "https://localhost:8460".to_owned()),
            tls_enabled,
            tls_cert_path,
            tls_key_path,
            bootstrap_setup_token: lookup_first(&lookup, &["IAM_BOOTSTRAP_SETUP_TOKEN"]),
            bot_defense_hmac_secret: lookup_first(&lookup, &["IAM_BOT_DEFENSE_HMAC_SECRET"])
                .map(Zeroizing::new),
            pqc_master_seed_hex: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_HEX"])
                .map(Zeroizing::new),
            pqc_master_seed_file: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_FILE"]),
            vault_url: lookup_first(&lookup, &["IAM_VAULT_URL"]),
            vault_kek_mount: lookup_first(&lookup, &["IAM_VAULT_KEK_MOUNT"])
                .unwrap_or_else(|| "sovereign-iam/pqc-kek".to_owned()),
            vault_token: lookup_first(&lookup, &["IAM_VAULT_TOKEN"]).map(Zeroizing::new),
            vault_timeout_ms: lookup_first(&lookup, &["IAM_VAULT_TIMEOUT_MS"])
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1_500),
            trust_proxy_headers,
            trusted_proxy_cidrs,
        }
    }

    #[must_use]
    pub fn is_production(&self) -> bool {
        matches!(self.env_mode.as_str(), "production" | "prod")
    }

    #[must_use]
    pub fn is_test(&self) -> bool {
        self.env_mode == "test"
    }

    #[must_use]
    pub fn effective_tls_paths(&self) -> (Option<&str>, Option<&str>) {
        if self.tls_enabled {
            (self.tls_cert_path.as_deref(), self.tls_key_path.as_deref())
        } else {
            (None, None)
        }
    }

    pub fn resolve_pqc_master_seed(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KernelError> {
        if let Some(ref raw_hex) = self.pqc_master_seed_hex {
            let seed = parse_pqc_master_seed_hex(raw_hex)
                .map_err(|e| KernelError::validation(e.to_string()))?;
            return Ok(Some(seed));
        }
        if let Some(ref path) = self.pqc_master_seed_file {
            let seed =
                load_pqc_master_seed(path).map_err(|e| KernelError::validation(e.to_string()))?;
            return Ok(Some(seed));
        }
        if self.vault_url.is_some()
            && let Some(ref vtok) = self.vault_token
        {
            let seed = derive_master_seed_from_vault_token(&self.vault_kek_mount, vtok)
                .map_err(|e| KernelError::validation(e.to_string()))?;
            return Ok(Some(seed));
        }
        if self.is_production() {
            return Err(KernelError::ServiceUnavailable(
                "IAM_PQC_MASTER_SEED_HEX (or IAM_VAULT_URL + IAM_VAULT_TOKEN) is required in production"
                    .to_owned(),
            ));
        }
        Ok(None)
    }

    pub fn resolve_hmac_secret(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KernelError> {
        if let Some(ref raw) = self.bot_defense_hmac_secret {
            let trimmed = raw.trim();
            if trimmed.len() >= 64
                && let Ok(decoded) = hex::decode(trimmed)
                && decoded.len() >= 32
            {
                return Ok(Some(Zeroizing::new(decoded)));
            }
            if trimmed.len() >= 32 {
                return Ok(Some(Zeroizing::new(trimmed.as_bytes().to_vec())));
            }
            return Err(KernelError::validation(
                "IAM_BOT_DEFENSE_HMAC_SECRET must be >= 32 bytes (or >= 64 hex chars)",
            ));
        }
        if self.is_production() {
            return Err(KernelError::ServiceUnavailable(
                "IAM_BOT_DEFENSE_HMAC_SECRET is required in production".to_owned(),
            ));
        }
        Ok(None)
    }
}
