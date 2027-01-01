#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cli_args;
pub mod cmd_bootstrap;
pub mod cmd_healthcheck;
pub mod cmd_quickstart;
pub mod cmd_rewrap_master;
pub mod cmd_token_dpop;
pub mod cmd_verify_bench;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use kernel_pqc::{build_pqc_tls_client_config, fill_os_random};
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::cli_args::{SalusCommand, parse_cli_args, render_help_text};

#[derive(Debug, Error)]
pub enum CliError {
    #[error("invalid CLI arguments: {0}")]
    Usage(String),
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP control-plane error: {0}")]
    Http(String),
    #[error("PQC cryptographic operation failed: {0}")]
    Crypto(String),
    #[error("offline verification failed: {0}")]
    Verify(String),
}

pub fn build_http_client(ca_cert: Option<&Path>, timeout_secs: u64) -> Result<Client, CliError> {
    let extra_ca = match ca_cert {
        Some(p) => Some(fs::read(p)?),
        None => None,
    };
    let tls_cfg = build_pqc_tls_client_config(extra_ca.as_deref(), false)
        .map_err(|e| CliError::Crypto(e.to_string()))?;
    Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(timeout_secs.clamp(2, 60)))
        .no_proxy()
        .build()
        .map_err(|e| CliError::Http(format!("HTTP client build error: {e}")))
}

pub async fn http_get_json(
    client: &Client,
    url: &str,
    cookie: Option<&str>,
) -> Result<(StatusCode, Value), CliError> {
    let mut req = client.get(url);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| CliError::Http(format!("GET {url}: {e}")))?;
    Ok((
        resp.status(),
        resp.json::<Value>().await.unwrap_or(Value::Null),
    ))
}

pub async fn http_post_json(
    client: &Client,
    url: &str,
    hdrs: &[(&str, &str)],
    body: &Value,
) -> Result<(StatusCode, header::HeaderMap, Value), CliError> {
    let mut req = client.post(url).json(body);
    for (k, v) in hdrs {
        req = req.header(*k, *v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| CliError::Http(format!("POST {url}: {e}")))?;
    let (st, rh) = (resp.status(), resp.headers().clone());
    Ok((st, rh, resp.json::<Value>().await.unwrap_or(Value::Null)))
}

pub async fn wait_for_readiness(client: &Client, base: &str) -> Result<(), CliError> {
    for _ in 0..60 {
        if let (Ok((hs, hj)), Ok((rs, rj))) = (
            http_get_json(client, &format!("{base}/health"), None).await,
            http_get_json(client, &format!("{base}/ready"), None).await,
        ) && hs == StatusCode::OK
            && rs == StatusCode::OK
            && hj["pqc_kat_verified"] == Value::Bool(true)
            && rj["ready"] == Value::Bool(true)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(CliError::Http(format!(
        "timed out (30s) waiting for {base}/health & {base}/ready"
    )))
}

pub async fn login_tier0_admin(
    client: &Client,
    base: &str,
    slug: &str,
    email: &str,
    pw: &str,
) -> Result<Zeroizing<String>, CliError> {
    let chal_req = json!({ "tenant_slug": slug, "action": "authn_login", "client_capabilities": ["hmac_nonce_v1"] });
    let (_, _, ch) = http_post_json(
        client,
        &format!("{base}/api/v1/defense/challenge"),
        &[],
        &chal_req,
    )
    .await?;
    let ver_req = json!({
        "challenge_id": ch["challenge_id"], "tenant_slug": slug, "action": "authn_login",
        "proof": { "kind": "hmac_nonce_v1", "nonce_b64u": ch["nonce_b64u"], "hmac_tag_b64u": ch["hmac_tag_b64u"] }
    });
    let (_, _, ver) = http_post_json(
        client,
        &format!("{base}/api/v1/defense/verify"),
        &[],
        &ver_req,
    )
    .await?;
    let att = ver["attestation_token"]
        .as_str()
        .ok_or_else(|| CliError::Http("missing attestation_token".into()))?;
    let (st, hdrs, _) = http_post_json(
        client,
        &format!("{base}/t/{slug}/authn/login"),
        &[("x-bot-attestation", att)],
        &json!({ "email": email, "password": pw }),
    )
    .await?;
    if st != StatusCode::OK {
        return Err(CliError::Http(format!("admin login returned {st}")));
    }
    let ck = hdrs
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .ok_or_else(|| CliError::Http("missing Set-Cookie".into()))?;
    Ok(Zeroizing::new(ck.to_owned()))
}

pub fn write_secret_file_0600(target: &Path, content: &[u8]) -> Result<(), CliError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    if parent != Path::new(".") {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd);
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("salus");
    let tmp = parent.join(format!(".{stem}.{}.tmp", hex::encode(rnd)));
    let res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            opts.mode(0o600);
            let mut f = opts.open(&tmp)?;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            f.write_all(content)?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut f = opts.open(&tmp)?;
            f.write_all(content)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, target)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(CliError::Io(e));
    }
    Ok(())
}

async fn dispatch(cmd: SalusCommand) -> Result<(), CliError> {
    match cmd {
        SalusCommand::Help => println!("{}", render_help_text()),
        SalusCommand::Version => println!("salus {}", env!("CARGO_PKG_VERSION")),
        SalusCommand::QuickstartInit { env_out, force } => {
            cmd_quickstart::run_quickstart_init(&env_out, force)?
        }
        SalusCommand::BootstrapApply(o) => cmd_bootstrap::run_bootstrap_apply(o).await?,
        SalusCommand::DpopProof(o) => cmd_token_dpop::run_dpop_proof(o)?,
        SalusCommand::TokenExchange(o) => cmd_token_dpop::run_token_exchange(o).await?,
        SalusCommand::VerifyToken {
            token,
            jwks_file,
            issuer,
            audience,
        } => cmd_verify_bench::run_verify_token(&token, &jwks_file, &issuer, &audience)?,
        SalusCommand::VerifyDpop {
            proof,
            method,
            url,
            access_token,
            jkt,
            max_skew_secs,
        } => cmd_verify_bench::run_verify_dpop(
            &proof,
            &method,
            &url,
            access_token.as_deref(),
            jkt.as_deref(),
            max_skew_secs,
        )?,
        SalusCommand::KatBench { iterations } => cmd_verify_bench::run_kat_bench(iterations)?,
        SalusCommand::Healthcheck(o) => cmd_healthcheck::run_healthcheck(o).await?,
        SalusCommand::KeysRewrapMaster(o) => cmd_rewrap_master::run_rewrap_master(o).await?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli_args(&raw) {
        Ok(cmd) => match dispatch(cmd).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", json!({ "status": "error", "message": e.to_string() }));
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("error: {e}\n\n{}", render_help_text());
            ExitCode::from(2)
        }
    }
}
