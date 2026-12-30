use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kernel_pqc::build_pqc_tls_client_config;
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

use crate::cli_args::HealthcheckOpts;
use crate::{CliError, http_get_json};

pub async fn run_healthcheck(opts: HealthcheckOpts) -> Result<(), CliError> {
    if opts.worker {
        let port = env_port("IAM_WORKER_HEALTH_PORT", 8462)?;
        if is_tcp_port_listening_in_proc(port) {
            let url = format!("http://127.0.0.1:{port}/health");
            probe_health_endpoint(&url, None, None, opts.timeout_secs, false).await?;
            println!(
                "{}",
                json!({ "status": "ok", "mode": "worker_http", "port": port, "pqc_kat_verified": true })
            );
            return Ok(());
        }
        let pid = find_healthy_worker_pid(Path::new("/proc"), std::process::id())?;
        println!(
            "{}",
            json!({ "status": "ok", "mode": "worker_proc", "pid": pid })
        );
        return Ok(());
    }

    if let Some(raw_url) = opts.url {
        let trimmed = raw_url.trim_end_matches('/');
        let endpoint = if trimmed.ends_with("/health") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/health")
        };
        let port = env_port("IAM_HTTPS_INTERNAL_PORT", 8460)?;
        let sni_pair = opts
            .sni
            .map(|h| (h, SocketAddr::from(([127, 0, 0, 1], port))));
        probe_health_endpoint(
            &endpoint,
            opts.ca_cert.as_deref(),
            sni_pair.as_ref(),
            opts.timeout_secs,
            true,
        )
        .await?;
    } else {
        let port = env_port("IAM_HTTPS_INTERNAL_PORT", 8460)?;
        if env_bool("IAM_TLS_ENABLED", false) {
            let sni = opts
                .sni
                .or_else(|| non_empty_env("IAM_TLS_HEALTH_SNI"))
                .unwrap_or_else(|| "localhost".to_owned());
            let ca = opts
                .ca_cert
                .or_else(|| non_empty_env("IAM_TLS_CA_CERT").map(PathBuf::from))
                .or_else(|| {
                    let default_ca = PathBuf::from("/etc/ssl/certs/ca-certificates.crt");
                    default_ca.is_file().then_some(default_ca)
                });
            let endpoint = format!("https://{sni}:{port}/health");
            let pair = (sni, SocketAddr::from(([127, 0, 0, 1], port)));
            probe_health_endpoint(
                &endpoint,
                ca.as_deref(),
                Some(&pair),
                opts.timeout_secs,
                true,
            )
            .await?;
        } else {
            let endpoint = format!("http://127.0.0.1:{port}/health");
            probe_health_endpoint(&endpoint, None, None, opts.timeout_secs, true).await?;
        }
    }

    println!(
        "{}",
        json!({ "status": "ok", "mode": "server", "pqc_kat_verified": true })
    );
    Ok(())
}

async fn probe_health_endpoint(
    url: &str,
    ca_cert: Option<&Path>,
    sni_loopback: Option<&(String, SocketAddr)>,
    timeout_secs: u64,
    require_status_ok: bool,
) -> Result<(), CliError> {
    let extra_ca = match ca_cert {
        Some(p) if p.is_file() => Some(fs::read(p)?),
        Some(p) => {
            return Err(CliError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("CA certificate not found: {}", p.display()),
            )));
        }
        None => None,
    };
    let tls_cfg = build_pqc_tls_client_config(extra_ca.as_deref(), false)
        .map_err(|e| CliError::Crypto(e.to_string()))?;
    let dur = Duration::from_secs(timeout_secs.clamp(1, 30));
    let mut builder = Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .redirect(Policy::none())
        .connect_timeout(dur)
        .timeout(dur)
        .no_proxy();
    if let Some((host, addr)) = sni_loopback {
        builder = builder.resolve(host, *addr);
    }
    let client = builder
        .build()
        .map_err(|e| CliError::Http(format!("healthcheck client build failed: {e}")))?;
    let (st, body) = http_get_json(&client, url, None).await?;
    if st != StatusCode::OK {
        return Err(CliError::Http(format!(
            "healthcheck {url} returned HTTP {st}"
        )));
    }
    if body["pqc_kat_verified"] != Value::Bool(true) {
        return Err(CliError::Verify(
            "healthcheck failed: pqc_kat_verified is not true".into(),
        ));
    }
    if require_status_ok && body["status"].as_str() != Some("ok") {
        return Err(CliError::Verify(
            "healthcheck failed: status is not 'ok'".into(),
        ));
    }
    Ok(())
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    match non_empty_env(key) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        None => default,
    }
}

fn env_port(key: &str, default: u16) -> Result<u16, CliError> {
    match non_empty_env(key) {
        Some(v) => v
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| CliError::Usage(format!("invalid port in {key}='{v}'"))),
        None => Ok(default),
    }
}

fn is_tcp_port_listening_in_proc(port: u16) -> bool {
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|path| {
        fs::read_to_string(path)
            .map(|raw| tcp_table_has_listening_port(&raw, port))
            .unwrap_or(false)
    })
}

pub(crate) fn tcp_table_has_listening_port(table: &str, port: u16) -> bool {
    let suffix = format!(":{port:04X}");
    table.lines().skip(1).any(|line| {
        let mut cols = line.split_whitespace();
        let _slot = cols.next();
        let local = cols.next().unwrap_or_default();
        let _rem = cols.next();
        let state = cols.next().unwrap_or_default();
        state.eq_ignore_ascii_case("0A") && local.to_ascii_uppercase().ends_with(&suffix)
    })
}

pub(crate) fn find_healthy_worker_pid(proc_root: &Path, self_pid: u32) -> Result<u32, CliError> {
    let entries = fs::read_dir(proc_root)?;
    for entry in entries.flatten() {
        let Some(pid_str) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(cmd_bytes) = fs::read(pid_dir.join("cmdline")) else {
            continue;
        };
        let Some(arg0) = cmd_bytes
            .split(|b| *b == 0)
            .next()
            .and_then(|s| std::str::from_utf8(s).ok())
        else {
            continue;
        };
        if !(arg0 == "iam-worker" || arg0.ends_with("/iam-worker")) {
            continue;
        }
        let status_txt = fs::read_to_string(pid_dir.join("status")).unwrap_or_default();
        let bad_state = status_txt.lines().any(|line| {
            line.strip_prefix("State:")
                .and_then(|rest| rest.trim_start().chars().next())
                .is_some_and(|ch| matches!(ch, 'Z' | 'T'))
        });
        if !bad_state {
            return Ok(pid);
        }
    }
    Err(CliError::Verify(
        "no active non-zombie iam-worker process found".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[test]
    fn parses_proc_tcp_listen_and_worker_zombie_states() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue\n\
            0: 0100007F:210E 00000000:0000 0A 00000000:00000000\n\
            1: 0100007F:210C 0100007F:C350 01 00000000:00000000\n";
        assert!(tcp_table_has_listening_port(sample, 8462));
        assert!(!tcp_table_has_listening_port(sample, 8460));

        let fake_proc = std::env::temp_dir().join(format!("salus-hc-proc-{}", Uuid::now_v7()));
        let z_dir = fake_proc.join("410");
        fs::create_dir_all(&z_dir).unwrap();
        fs::write(z_dir.join("cmdline"), b"/usr/local/bin/iam-worker\0").unwrap();
        fs::write(
            z_dir.join("status"),
            "Name:\tiam-worker\nState:\tZ (zombie)\n",
        )
        .unwrap();
        assert!(find_healthy_worker_pid(&fake_proc, 1).is_err());

        let ok_dir = fake_proc.join("411");
        fs::create_dir_all(&ok_dir).unwrap();
        fs::write(ok_dir.join("cmdline"), b"/usr/local/bin/iam-worker\0").unwrap();
        fs::write(
            ok_dir.join("status"),
            "Name:\tiam-worker\nState:\tS (sleeping)\n",
        )
        .unwrap();
        assert_eq!(find_healthy_worker_pid(&fake_proc, 1).unwrap(), 411);
        let _ = fs::remove_dir_all(&fake_proc);
    }

    #[tokio::test]
    async fn probes_live_http_health_and_rejects_unverified_kats() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for body in [
                r#"{"status":"ok","pqc_kat_verified":true}"#,
                r#"{"status":"ok","pqc_kat_verified":false}"#,
            ] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let url = format!("http://{addr}");
        run_healthcheck(HealthcheckOpts {
            worker: false,
            url: Some(url.clone()),
            ca_cert: None,
            sni: None,
            timeout_secs: 3,
        })
        .await
        .unwrap();

        let err = run_healthcheck(HealthcheckOpts {
            worker: false,
            url: Some(url),
            ca_cert: None,
            sni: None,
            timeout_secs: 3,
        })
        .await;
        assert!(err.is_err());
        srv.await.unwrap();
    }
}
