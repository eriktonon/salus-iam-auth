use std::path::Path;

use kernel_pqc::{
    ALG_ED25519_RFC9864, HybridSigner, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073,
    compute_jwk_thumbprint_s256, dpop_jwk_for_signer, fill_os_random, parse_pqc_master_seed_hex,
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{CliError, write_secret_file_0600};

#[derive(Debug, Deserialize)]
pub struct BootstrapManifest {
    pub root: RootBootstrapSpec,
    pub tenant: TargetTenantSpec,
    pub oidc_web_app: ClientAppSpec,
    pub s2s_pqc_app: ClientAppSpec,
    #[serde(default)]
    pub users: Vec<BootstrapUserSpec>,
}

#[derive(Debug, Deserialize)]
pub struct RootBootstrapSpec {
    pub org_name: String,
    pub tenant_slug: String,
    pub admin_email: String,
    pub admin_display_name: String,
    pub admin_password: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TargetTenantSpec {
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub allow_self_registration: bool,
    pub session_ttl_seconds: Option<i32>,
    pub bot_defense_mode: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ClientAppSpec {
    pub name: String,
    pub app_kind: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    pub allowed_grant_types: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub require_dpop: bool,
    pub first_party_skip_consent: Option<bool>,
    pub default_audience: Option<String>,
    pub default_scope: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BootstrapUserSpec {
    pub email: String,
    pub display_name: String,
    pub role: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    pub password: Option<String>,
}

/// Generates a fresh `0600` `.env` file populated with CSPRNG secrets for `< 60s` local quickstart.
pub fn run_quickstart_init(env_out: &Path, force: bool) -> Result<(), CliError> {
    if env_out.exists() && !force {
        return Err(CliError::Usage(format!(
            "'{}' already exists; pass --force to regenerate secrets",
            env_out.display()
        )));
    }

    let mut pg_pw_bytes = Zeroizing::new([0u8; 24]);
    let mut master_seed_bytes = Zeroizing::new([0u8; 64]);
    let mut bootstrap_tok_bytes = Zeroizing::new([0u8; 32]);
    let mut bot_hmac_bytes = Zeroizing::new([0u8; 32]);
    fill_os_random(pg_pw_bytes.as_mut());
    fill_os_random(master_seed_bytes.as_mut());
    fill_os_random(bootstrap_tok_bytes.as_mut());
    fill_os_random(bot_hmac_bytes.as_mut());

    let pg_pw_hex = Zeroizing::new(hex::encode(*pg_pw_bytes));
    let master_seed_hex = Zeroizing::new(hex::encode(*master_seed_bytes));
    let bootstrap_tok_hex = Zeroizing::new(hex::encode(*bootstrap_tok_bytes));
    let bot_hmac_hex = Zeroizing::new(hex::encode(*bot_hmac_bytes));

    let env_body = Zeroizing::new(format!(
        "# Salus IAM Auth — Quickstart Environment (CSPRNG Generated, chmod 0600)\n\
         IAM_ENV=quickstart\n\
         IAM_LOG_LEVEL=info\n\
         IAM_LOG_FORMAT=json\n\
         IAM_VERSION=1.2.1\n\
         IAM_VCS_REF=main\n\
         IAM_IMAGE_TAG=1.2.1\n\
         IAM_ISSUER_BASE_URL=http://127.0.0.1:8460\n\
         IAM_HTTPS_PORT=8460\n\
         IAM_GRPC_PORT=8461\n\
         IAM_METRICS_PORT=8462\n\
         IAM_DB_HOST_PORT=8469\n\
         IAM_HTTPS_BIND_ADDR=0.0.0.0:8460\n\
         IAM_GRPC_BIND_ADDR=0.0.0.0:8461\n\
         IAM_METRICS_BIND_ADDR=0.0.0.0:8462\n\
         IAM_WORKER_HEALTH_PORT=8462\n\
         POSTGRES_DB=sovereign_iam\n\
         POSTGRES_USER=sovereign_iam\n\
         POSTGRES_PASSWORD={}\n\
         IAM_PG_SSLMODE=prefer\n\
         IAM_PG_MAX_CONNECTIONS=60\n\
         IAM_SERVER_DB_MAX_CONNS=20\n\
         IAM_WORKER_DB_MAX_CONNS=8\n\
         IAM_SERVER_DB_MIN_CONNS=2\n\
         IAM_WORKER_DB_MIN_CONNS=1\n\
         IAM_DB_ACQUIRE_TIMEOUT_MS=1500\n\
         IAM_DB_IDLE_TIMEOUT_SECS=300\n\
         IAM_ARGON2_MAX_CONCURRENT=8\n\
         IAM_ARGON2_ACQUIRE_TIMEOUT_MS=250\n\
         IAM_ARGON2_MEMORY_KIB=65536\n\
         IAM_ARGON2_ITERATIONS=3\n\
         IAM_ARGON2_PARALLELISM=1\n\
         IAM_VAULT_MODE=local_sealed_file\n\
         IAM_LOCAL_VAULT_DIR=/var/lib/sovereign-iam/vault\n\
         IAM_VAULT_URL=\n\
         IAM_VAULT_KEK_MOUNT=sovereign-iam/pqc-kek\n\
         IAM_VAULT_ROLE_ID=\n\
         IAM_VAULT_TOKEN=\n\
         IAM_VAULT_TIMEOUT_MS=1500\n\
         IAM_PQC_STRICT_KAT=true\n\
         IAM_TLS_ENABLED=false\n\
         IAM_TLS_MIN_VERSION=1.3\n\
         IAM_TLS_HYBRID_GROUP=X25519MLKEM768\n\
         IAM_PQC_MASTER_SEED_HEX={}\n\
         IAM_BOOTSTRAP_SETUP_TOKEN={}\n\
         IAM_BOT_DEFENSE_HMAC_SECRET={}\n\
         IAM_TRUST_PROXY_HEADERS=false\n\
         IAM_TRUSTED_PROXIES=127.0.0.1/32,::1/128\n\
         IAM_CONTROL_PLANE_AUDIENCE=sovereign-iam-api\n\
         IAM_BOT_TIER0_RPS_LIMIT=30\n\
         IAM_BOT_TIER2_TIMEOUT_MS=1500\n\
         IAM_LAN_ALLOWLIST_CIDR=10.20.30.0/24\n\
         IAM_OUTBOX_POLL_INTERVAL_MS=500\n\
         IAM_OUTBOX_BATCH_SIZE=32\n\
         IAM_WORM_ANCHOR_INTERVAL_SECS=60\n\
         IAM_WORM_ANCHOR_BATCH_EVENTS=1000\n",
        pg_pw_hex.as_str(),
        master_seed_hex.as_str(),
        bootstrap_tok_hex.as_str(),
        bot_hmac_hex.as_str(),
    ));
    write_secret_file_0600(env_out, env_body.as_bytes())?;

    println!(
        "{}",
        json!({
            "status": "initialized",
            "env_file": env_out.display().to_string(),
            "permissions": "0600",
            "iam_env": "quickstart",
            "iam_vault_mode": "local_sealed_file",
            "secret_lengths_hex": {
                "POSTGRES_PASSWORD": pg_pw_hex.len(),
                "IAM_PQC_MASTER_SEED_HEX": master_seed_hex.len(),
                "IAM_BOOTSTRAP_SETUP_TOKEN": bootstrap_tok_hex.len(),
                "IAM_BOT_DEFENSE_HMAC_SECRET": bot_hmac_hex.len(),
            },
            "next_step": "docker compose -f docker-compose.quickstart.yml up -d",
        })
    );
    Ok(())
}

/// Writes `0600` Relying Party OIDC/S2S `.env` files and S2S PQC DPoP agent JSON artifacts (`--out-creds`).
pub fn emit_consumer_cred_files(
    dir: &Path,
    base_url: &str,
    tenant_id: &str,
    m: &BootstrapManifest,
    web: &(String, Option<String>),
    s2s: &(String, Option<String>),
    users: &[Value],
) -> Result<Vec<String>, CliError> {
    let slug = &m.tenant.slug;
    let issuer = format!("{base_url}/t/{slug}");
    let oidc_env_path = dir.join(format!("{slug}-oidc.env"));
    let oidc_env = Zeroizing::new(format!(
        "SALUS_OIDC_ISSUER={issuer}\n\
         SALUS_OIDC_DISCOVERY_URL={issuer}/.well-known/openid-configuration\n\
         SALUS_OIDC_JWKS_URL={issuer}/.well-known/jwks.json\n\
         SALUS_PQC_JWKS_URL={issuer}/.well-known/pqc-jwks.json\n\
         SALUS_TENANT_ID={tenant_id}\n\
         SALUS_TENANT_SLUG={slug}\n\
         SALUS_OIDC_CLIENT_ID={}\n\
         SALUS_OIDC_CLIENT_SECRET={}\n\
         SALUS_OIDC_REDIRECT_URIS={}\n",
        web.0,
        web.1.as_deref().unwrap_or("REUSED_EXISTING_SECRET"),
        m.oidc_web_app.redirect_uris.join(","),
    ));
    write_secret_file_0600(&oidc_env_path, oidc_env.as_bytes())?;

    let mut dpop_seed = Zeroizing::new([0u8; 32]);
    fill_os_random(dpop_seed.as_mut());
    let dpop_seed_hex = Zeroizing::new(hex::encode(*dpop_seed));
    let expanded_seed =
        parse_pqc_master_seed_hex(&dpop_seed_hex).map_err(|e| CliError::Crypto(e.to_string()))?;
    let signer = HybridSigner::from_master_seed("salus-agent-dpop", expanded_seed.as_slice())
        .map_err(|e| CliError::Crypto(e.to_string()))?;
    let jkt_ed = compute_jwk_thumbprint_s256(
        &dpop_jwk_for_signer(&signer, ALG_ED25519_RFC9864)
            .map_err(|e| CliError::Crypto(e.to_string()))?,
    );
    let jkt_mldsa = compute_jwk_thumbprint_s256(
        &dpop_jwk_for_signer(&signer, SUITE_SIG_MLDSA65_AKP)
            .map_err(|e| CliError::Crypto(e.to_string()))?,
    );
    let jkt_comp = compute_jwk_thumbprint_s256(
        &dpop_jwk_for_signer(&signer, SUITE_SIG_RFC10073)
            .map_err(|e| CliError::Crypto(e.to_string()))?,
    );

    let agent_path = dir.join("salus-agent-creds.json");
    let aud = m
        .s2s_pqc_app
        .default_audience
        .as_deref()
        .or_else(|| m.s2s_pqc_app.allowed_audiences.first().map(String::as_str))
        .unwrap_or("lastro-api");
    let s2s_secret = s2s.1.as_deref().unwrap_or("REUSED_EXISTING_SECRET");
    let s2s_env_path = dir.join(format!("{slug}-s2s.env"));
    let s2s_env = Zeroizing::new(format!(
        "SALUS_S2S_ISSUER={issuer}\n\
         SALUS_S2S_CLIENT_ID={}\n\
         SALUS_S2S_CLIENT_SECRET={s2s_secret}\n\
         SALUS_S2S_AUDIENCE={aud}\n\
         WALLY_SALUS_ISSUER_URL={issuer}\n\
         WALLY_SALUS_AUDIENCE={aud}\n\
         WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api\n\
         WALLY_SALUS_CLIENT_ID={}\n\
         WALLY_SALUS_CLIENT_SECRET={s2s_secret}\n\
         WALLY_SALUS_REQUIRED=true\n",
        s2s.0, s2s.0,
    ));
    write_secret_file_0600(&s2s_env_path, s2s_env.as_bytes())?;

    let scope = m.s2s_pqc_app.default_scope.clone().unwrap_or_else(|| {
        m.s2s_pqc_app
            .allowed_scopes
            .iter()
            .map(|s| s.replace(":*", ":<asset_id>"))
            .collect::<Vec<_>>()
            .join(" ")
    });
    let agent_json = Zeroizing::new(serde_json::to_vec_pretty(&json!({
        "issuer": issuer,
        "issuer_url": issuer,
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "tenant_id": tenant_id,
        "tenant_slug": slug,
        "client_id": s2s.0,
        "client_secret": s2s.1,
        "require_dpop": m.s2s_pqc_app.require_dpop,
        "audience": aud,
        "scope": scope,
        "dpop_seed_hex": dpop_seed_hex.as_str(),
        "dpop_jkt_ed25519": jkt_ed,
        "dpop_jkt_mldsa65": jkt_mldsa,
        "dpop_jkt_mldsa65_ed25519_sha512": jkt_comp,
        "provisioned_users": users,
    }))?);
    write_secret_file_0600(&agent_path, agent_json.as_slice())?;
    Ok(vec![
        oidc_env_path.display().to_string(),
        s2s_env_path.display().to_string(),
        agent_path.display().to_string(),
    ])
}
