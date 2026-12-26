use std::fmt;
use std::str::FromStr;

use kernel_types::KernelError;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct IamServerConfig {
    pub env_mode: String,
    pub http_bind: String,
    pub grpc_bind: String,
    pub metrics_bind: String,
    pub database_url: Option<String>,
    pub db_max_conns: u32,
    pub db_min_conns: u32,
    pub db_acquire_timeout_ms: u64,
    pub db_idle_timeout_secs: u64,
    pub argon2_max_concurrent: usize,
    pub argon2_acquire_timeout_ms: u64,
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
    pub issuer_base_url: String,
    pub control_plane_audience: String,
    pub webauthn_rp_id: String,
    pub webauthn_origin: String,
    pub tls_enabled: bool,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub bootstrap_setup_token: Option<String>,
    pub bot_defense_hmac_secret: Option<Zeroizing<String>>,
    pub bot_tier0_rps_limit: Option<u32>,
    pub bot_tier2_timeout_ms: Option<u16>,
    pub pqc_master_seed_hex: Option<Zeroizing<String>>,
    pub pqc_master_seed_file: Option<String>,
    pub vault_mode: String,
    pub vault_mode_explicit: bool,
    pub local_vault_dir: String,
    pub allow_local_sealed_vault: bool,
    pub vault_url: Option<String>,
    pub vault_kek_mount: String,
    pub vault_token: Option<Zeroizing<String>>,
    pub vault_ca_cert_path: Option<String>,
    pub vault_timeout_ms: u64,
    pub lan_allowlist_cidrs: Vec<String>,
    pub trust_proxy_headers: bool,
    pub trusted_proxy_cidrs: Vec<String>,
}

impl fmt::Debug for IamServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IamServerConfig")
            .field("env_mode", &self.env_mode)
            .field("http_bind", &self.http_bind)
            .field("grpc_bind", &self.grpc_bind)
            .field("issuer_base_url", &self.issuer_base_url)
            .field("tls_enabled", &self.tls_enabled)
            .field("vault_mode", &self.vault_mode)
            .finish()
    }
}

fn lookup_first(lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| lookup(k))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn lookup_num<T: FromStr + Ord + Copy>(
    lookup: &dyn Fn(&str) -> Option<String>,
    keys: &[&str],
    default: T,
    min: T,
    max: T,
) -> T {
    lookup_first(lookup, keys)
        .and_then(|v| v.parse::<T>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_csv(raw: Option<String>, default_csv: &str) -> Vec<String> {
    raw.map(|csv| {
        csv.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    })
    .filter(|v| !v.is_empty())
    .unwrap_or_else(|| default_csv.split(',').map(str::to_owned).collect())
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
        cfg.vault_mode = "memory".to_owned();
        cfg.issuer_base_url = issuer_base_url.to_owned();
        cfg.webauthn_rp_id = rp_id.to_owned();
        cfg.webauthn_origin = rp_origin.to_owned();
        cfg
    }

    #[must_use]
    pub fn from_lookup<F: Fn(&str) -> Option<String>>(lookup: F) -> Self {
        let env_mode = lookup_first(&lookup, &["IAM_ENV"])
            .unwrap_or_else(|| "development".to_owned())
            .to_ascii_lowercase();
        let raw_cert = lookup_first(&lookup, &["IAM_TLS_CERT_PATH"]);
        let raw_key = lookup_first(&lookup, &["IAM_TLS_KEY_PATH"]);
        let tls_enabled = lookup_first(&lookup, &["IAM_TLS_ENABLED"])
            .as_deref()
            .and_then(parse_bool)
            .unwrap_or_else(|| raw_cert.is_some() && raw_key.is_some());
        let (tls_cert_path, tls_key_path) = if tls_enabled {
            (raw_cert, raw_key)
        } else {
            (None, None)
        };
        let db_max_conns = lookup_num(
            &lookup,
            &["IAM_SERVER_DB_MAX_CONNS", "IAM_DB_MAX_CONNECTIONS"],
            20,
            1,
            100,
        );
        let db_min_conns = lookup_num(
            &lookup,
            &["IAM_SERVER_DB_MIN_CONNS", "IAM_DB_MIN_CONNECTIONS"],
            2,
            0,
            db_max_conns,
        );
        let vault_url = lookup_first(&lookup, &["IAM_VAULT_URL"]);
        let vault_token = lookup_first(&lookup, &["IAM_VAULT_TOKEN"]).map(Zeroizing::new);
        let exp_vmode = lookup_first(&lookup, &["IAM_VAULT_MODE"]).map(|m| m.to_ascii_lowercase());
        let vault_mode_explicit = exp_vmode.is_some();
        let vault_mode = exp_vmode.unwrap_or_else(|| {
            if env_mode == "quickstart" {
                "local_sealed_file".to_owned()
            } else if vault_url.is_some() && vault_token.is_some() {
                "http_kv_v2".to_owned()
            } else {
                "memory".to_owned()
            }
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
            db_max_conns,
            db_min_conns,
            db_acquire_timeout_ms: lookup_num(
                &lookup,
                &["IAM_DB_ACQUIRE_TIMEOUT_MS"],
                1_500,
                100,
                30_000,
            ),
            db_idle_timeout_secs: lookup_num(
                &lookup,
                &["IAM_DB_IDLE_TIMEOUT_SECS"],
                300,
                10,
                3_600,
            ),
            argon2_max_concurrent: lookup_num(&lookup, &["IAM_ARGON2_MAX_CONCURRENT"], 8, 1, 32),
            argon2_acquire_timeout_ms: lookup_num(
                &lookup,
                &["IAM_ARGON2_ACQUIRE_TIMEOUT_MS"],
                250,
                10,
                2_000,
            ),
            argon2_memory_kib: lookup_num(
                &lookup,
                &["IAM_ARGON2_MEMORY_KIB"],
                65_536,
                19_456,
                65_536,
            ),
            argon2_iterations: lookup_num(&lookup, &["IAM_ARGON2_ITERATIONS"], 3, 1, 5),
            argon2_parallelism: lookup_num(&lookup, &["IAM_ARGON2_PARALLELISM"], 1, 1, 4),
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
            bot_tier0_rps_limit: lookup_first(&lookup, &["IAM_BOT_TIER0_RPS_LIMIT"])
                .and_then(|v| v.parse::<u32>().ok())
                .map(|v| v.clamp(1, 10_000)),
            bot_tier2_timeout_ms: lookup_first(&lookup, &["IAM_BOT_TIER2_TIMEOUT_MS"])
                .and_then(|v| v.parse::<u16>().ok())
                .map(|v| v.clamp(200, 1_500)),
            pqc_master_seed_hex: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_HEX"])
                .map(Zeroizing::new),
            pqc_master_seed_file: lookup_first(&lookup, &["IAM_PQC_MASTER_SEED_FILE"]),
            vault_mode,
            vault_mode_explicit,
            local_vault_dir: lookup_first(&lookup, &["IAM_LOCAL_VAULT_DIR"])
                .unwrap_or_else(|| "/tmp/salus-sealed-vault".to_owned()),
            allow_local_sealed_vault: lookup_first(&lookup, &["IAM_ALLOW_LOCAL_SEALED_VAULT"])
                .as_deref()
                .and_then(parse_bool)
                .unwrap_or(false),
            vault_url,
            vault_kek_mount: lookup_first(&lookup, &["IAM_VAULT_KEK_MOUNT"])
                .unwrap_or_else(|| "sovereign-iam/pqc-kek".to_owned()),
            vault_token,
            vault_ca_cert_path: lookup_first(&lookup, &["IAM_VAULT_CA_CERT_PATH"]),
            vault_timeout_ms: lookup_num(&lookup, &["IAM_VAULT_TIMEOUT_MS"], 1_500, 200, 5_000),
            lan_allowlist_cidrs: parse_csv(
                lookup_first(&lookup, &["IAM_LAN_ALLOWLIST_CIDR"]),
                "10.20.30.0/24",
            ),
            trust_proxy_headers: lookup_first(&lookup, &["IAM_TRUST_PROXY_HEADERS"])
                .as_deref()
                .and_then(parse_bool)
                .unwrap_or(false),
            trusted_proxy_cidrs: parse_csv(
                lookup_first(
                    &lookup,
                    &["IAM_TRUSTED_PROXIES", "IAM_TRUSTED_PROXIES_CIDR"],
                ),
                "127.0.0.1/32,::1/128",
            ),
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
    pub fn cookie_secure(&self) -> bool {
        self.tls_enabled || self.issuer_base_url.starts_with("https://")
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
        crate::state_vault::resolve_server_pqc_seed(self)
    }

    pub fn resolve_hmac_secret(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KernelError> {
        crate::state_vault::resolve_server_hmac_secret(self)
    }
}
