use std::fmt;
use std::str::FromStr;

use kernel_types::KernelError;
use sqlx::postgres::PgConnectOptions;
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct IamServerConfig {
    pub env_mode: String,
    pub http_bind: String,
    pub grpc_bind: String,
    pub metrics_bind: String,
    pub database_url: Option<String>,
    pub read_replica_database_url: Option<String>,
    pub db_pool_mode: String,
    pub db_statement_cache_capacity: usize,
    pub db_max_conns: u32,
    pub db_min_conns: u32,
    pub db_acquire_timeout_ms: u64,
    pub db_idle_timeout_secs: u64,
    pub rate_limit_backend: String,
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
    pub pqc_master_seed_previous_hex: Option<Zeroizing<String>>,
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
            .field("db_pool_mode", &self.db_pool_mode)
            .field(
                "db_statement_cache_capacity",
                &self.effective_statement_cache_capacity(),
            )
            .field("rate_limit_backend", &self.rate_limit_backend)
            .field(
                "has_read_replica",
                &self.read_replica_database_url.is_some(),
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

#[derive(Debug, Clone)]
struct PgUrlHints {
    sanitized_url: String,
    pgbouncer_enabled: bool,
    statement_cache_capacity: Option<usize>,
}

fn inspect_pg_url_hints(raw_url: &str) -> PgUrlHints {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return PgUrlHints {
            sanitized_url: raw_url.to_owned(),
            pgbouncer_enabled: false,
            statement_cache_capacity: None,
        };
    };

    let mut pgbouncer_enabled = false;
    let mut statement_cache_capacity = None;
    let mut retained: Vec<(String, String)> = Vec::new();

    for (k, v) in parsed.query_pairs() {
        let lower = k.to_ascii_lowercase();
        match lower.as_str() {
            "pgbouncer" => {
                if parse_bool(&v) == Some(true) {
                    pgbouncer_enabled = true;
                }
            }
            "statement_cache_capacity" | "statement-cache-capacity" => {
                if let Ok(cap) = v.trim().parse::<usize>() {
                    statement_cache_capacity = Some(cap.min(4_096));
                }
            }
            _ => retained.push((k.into_owned(), v.into_owned())),
        }
    }

    parsed.set_query(None);
    if !retained.is_empty() {
        let mut qp = parsed.query_pairs_mut();
        for (k, v) in &retained {
            qp.append_pair(k, v);
        }
    }

    PgUrlHints {
        sanitized_url: parsed.into(),
        pgbouncer_enabled,
        statement_cache_capacity,
    }
}

fn normalize_pool_mode(raw: Option<String>, url_hints: Option<&PgUrlHints>) -> String {
    if let Some(mode) = raw {
        match mode.trim().to_ascii_lowercase().as_str() {
            "transaction" | "pgbouncer" | "tx" => return "transaction".to_owned(),
            "session" => return "session".to_owned(),
            "direct" => return "direct".to_owned(),
            _ => {}
        }
    }
    if let Some(hints) = url_hints
        && (hints.pgbouncer_enabled || hints.statement_cache_capacity == Some(0))
    {
        return "transaction".to_owned();
    }
    "direct".to_owned()
}

fn normalize_rate_limit_backend(raw: Option<String>) -> String {
    match raw
        .as_deref()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("memory" | "in_memory" | "ram") => "memory".to_owned(),
        _ => "postgres".to_owned(),
    }
}

/// Builds SQLx `PgConnectOptions` aligned with `PgBouncer` transaction-mode pooling (`AD-03`).
/// When `IAM_DB_POOL_MODE` is `"transaction"`/`"pgbouncer"` or the URL specifies
/// `?pgbouncer=true` / `?statement_cache_capacity=0`, server-side prepared-statement caching
/// is deterministically disabled (`statement_cache_capacity = 0`).
pub fn build_pg_connect_options(
    db_url: &str,
    cfg: &IamServerConfig,
) -> Result<PgConnectOptions, KernelError> {
    let hints = inspect_pg_url_hints(db_url);
    let effective_cap = if cfg.is_transaction_pool_mode() || hints.pgbouncer_enabled {
        0
    } else if let Some(url_cap) = hints.statement_cache_capacity {
        url_cap.min(cfg.effective_statement_cache_capacity())
    } else {
        cfg.effective_statement_cache_capacity()
    };

    let opts = PgConnectOptions::from_str(&hints.sanitized_url)
        .map_err(|e| KernelError::validation(format!("invalid PostgreSQL connection URL: {e}")))?
        .statement_cache_capacity(effective_cap);
    Ok(opts)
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
        cfg.pqc_master_seed_previous_hex = None;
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
        let database_url = lookup_first(&lookup, &["DATABASE_URL", "IAM_DATABASE_URL"]);
        let read_replica_database_url = lookup_first(&lookup, &["IAM_READ_REPLICA_DATABASE_URL"]);
        let url_hints = database_url.as_deref().map(inspect_pg_url_hints);
        let db_pool_mode = normalize_pool_mode(
            lookup_first(&lookup, &["IAM_DB_POOL_MODE"]),
            url_hints.as_ref(),
        );
        let default_stmt_cap = if db_pool_mode == "transaction" {
            0
        } else {
            url_hints
                .as_ref()
                .and_then(|h| h.statement_cache_capacity)
                .unwrap_or(100)
        };
        let db_statement_cache_capacity = if db_pool_mode == "transaction" {
            0
        } else {
            lookup_num(
                &lookup,
                &["IAM_DB_STATEMENT_CACHE_CAPACITY"],
                default_stmt_cap,
                0,
                4_096,
            )
        };
        let rate_limit_backend =
            normalize_rate_limit_backend(lookup_first(&lookup, &["IAM_RATE_LIMIT_BACKEND"]));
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
            database_url,
            read_replica_database_url,
            db_pool_mode,
            db_statement_cache_capacity,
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
            rate_limit_backend,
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
            pqc_master_seed_previous_hex: lookup_first(
                &lookup,
                &["IAM_PQC_MASTER_SEED_PREVIOUS_HEX"],
            )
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
    pub fn is_transaction_pool_mode(&self) -> bool {
        matches!(
            self.db_pool_mode.trim().to_ascii_lowercase().as_str(),
            "transaction" | "pgbouncer" | "tx"
        )
    }

    #[must_use]
    pub fn effective_statement_cache_capacity(&self) -> usize {
        if self.is_transaction_pool_mode() {
            return 0;
        }
        if let Some(ref url) = self.database_url {
            let hints = inspect_pg_url_hints(url);
            if hints.pgbouncer_enabled || hints.statement_cache_capacity == Some(0) {
                return 0;
            }
        }
        self.db_statement_cache_capacity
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
