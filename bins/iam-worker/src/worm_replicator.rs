use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bc_audit_worm::{
    AuditLedgerRepository, WORM_SINK_RFC5424_SYSLOG, WORM_SINK_S3_OBJECT_LOCK, WormAnchorRecord,
    WormReplicationCheckpoint,
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use kernel_pqc::build_pqc_tls_client_config;
use kernel_types::{KernelError, TenantId};
use reqwest::Client;
use reqwest::redirect::Policy;
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

use crate::config::IamWorkerConfig;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_TEMPLATE_SYSLOG_PLACEHOLDER: &str = "siem.salus.internal:1514";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WormReplicationTickStats {
    pub s3_replicated: u64,
    pub syslog_exported: u64,
    pub s3_transient_failures: u64,
    pub syslog_transient_failures: u64,
}

#[derive(Clone)]
pub struct S3ObjectLockSinkConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub object_lock_mode: String,
    pub retention_days: u32,
    pub ca_cert_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsSigV4SignedPut {
    pub url: String,
    pub object_key: String,
    pub host_header: String,
    pub amz_date: String,
    pub content_sha256_hex: String,
    pub checksum_sha256_b64: String,
    pub object_lock_mode: String,
    pub retain_until_iso: String,
    pub authorization: String,
}

enum SyslogTransport {
    Tcp {
        host: String,
        port: u16,
    },
    Tls {
        host: String,
        port: u16,
        connector: TlsConnector,
    },
}

struct SinkBackoffState {
    consecutive_failures: u32,
    next_retry_at: Instant,
}

/// Idempotent out-of-band WORM replicator pushing `SLH-DSA-SHAKE-128f` anchors to:
/// 1. S3 Object Lock (`COMPLIANCE` / `GOVERNANCE`, AWS SigV4 + `x-amz-checksum-sha256`), and
/// 2. TLS 1.3 / TCP RFC 5424 + RFC 6587 octet-counted Syslog / Wazuh SIEM collectors.
pub struct WormReplicationService {
    audit_repo: Arc<dyn AuditLedgerRepository>,
    s3_sink: Option<(S3ObjectLockSinkConfig, Client)>,
    syslog_sink: Option<(String, SyslogTransport)>,
    retry_base_backoff: Duration,
    backoffs: Mutex<HashMap<(String, TenantId), SinkBackoffState>>,
}

impl WormReplicationService {
    pub fn from_worker_config(
        cfg: &IamWorkerConfig,
        audit_repo: Arc<dyn AuditLedgerRepository>,
    ) -> Result<Option<Arc<Self>>, KernelError> {
        let s3_sink = build_s3_sink_from_config(cfg)?;
        let syslog_sink = build_syslog_sink_from_config(cfg)?;
        if s3_sink.is_none() && syslog_sink.is_none() {
            return Ok(None);
        }
        Ok(Some(Arc::new(Self {
            audit_repo,
            s3_sink,
            syslog_sink,
            retry_base_backoff: Duration::from_millis(
                cfg.worm_retry_base_backoff_ms.clamp(10, 30_000),
            ),
            backoffs: Mutex::new(HashMap::new()),
        })))
    }

    #[must_use]
    pub const fn has_s3_sink(&self) -> bool {
        self.s3_sink.is_some()
    }

    #[must_use]
    pub const fn has_syslog_sink(&self) -> bool {
        self.syslog_sink.is_some()
    }

    pub async fn replicate_pending_anchors(
        &self,
        batch_limit: u32,
    ) -> Result<WormReplicationTickStats, KernelError> {
        if self.s3_sink.is_none() && self.syslog_sink.is_none() {
            return Ok(WormReplicationTickStats::default());
        }
        let tenants = self.audit_repo.list_anchored_tenants().await?;
        if tenants.is_empty() {
            return Ok(WormReplicationTickStats::default());
        }

        let mut stats = WormReplicationTickStats::default();
        let cap = batch_limit.clamp(1, 500);

        for tenant_id in tenants {
            if let Some((ref s3_cfg, ref http_client)) = self.s3_sink
                && self
                    .is_backoff_ready(WORM_SINK_S3_OBJECT_LOCK, tenant_id)
                    .await
            {
                let cursor = self
                    .audit_repo
                    .get_replication_cursor(WORM_SINK_S3_OBJECT_LOCK, tenant_id)
                    .await?;
                let pending = self
                    .audit_repo
                    .list_worm_anchors_after_seq(tenant_id, cursor, cap)
                    .await?;
                let mut current_cursor = cursor;
                for anchor in pending {
                    match upload_anchor_s3_object_lock(http_client, s3_cfg, &anchor, Utc::now())
                        .await
                    {
                        Ok(payload_sha256) => {
                            current_cursor = anchor.last_seq;
                            self.audit_repo
                                .upsert_replication_cursor(WormReplicationCheckpoint {
                                    sink_kind: WORM_SINK_S3_OBJECT_LOCK.to_owned(),
                                    tenant_id,
                                    last_sequence_num: anchor.last_seq,
                                    last_anchor_id: Some(anchor.id),
                                    last_payload_sha256: Some(payload_sha256),
                                    retry_count: 0,
                                    last_error: None,
                                })
                                .await?;
                            self.clear_backoff(WORM_SINK_S3_OBJECT_LOCK, tenant_id)
                                .await;
                            stats.s3_replicated = stats.s3_replicated.saturating_add(1);
                        }
                        Err(err) => {
                            let (delay, failures) = self
                                .record_backoff_failure(WORM_SINK_S3_OBJECT_LOCK, tenant_id)
                                .await;
                            let _ = self
                                .audit_repo
                                .upsert_replication_cursor(WormReplicationCheckpoint {
                                    sink_kind: WORM_SINK_S3_OBJECT_LOCK.to_owned(),
                                    tenant_id,
                                    last_sequence_num: current_cursor,
                                    last_anchor_id: None,
                                    last_payload_sha256: None,
                                    retry_count: i32::try_from(failures).unwrap_or(i32::MAX),
                                    last_error: Some(err.to_string()),
                                })
                                .await;
                            stats.s3_transient_failures =
                                stats.s3_transient_failures.saturating_add(1);
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                anchor_id = %anchor.id,
                                seq = anchor.last_seq,
                                retry_in_ms = delay.as_millis(),
                                error = %err,
                                "S3 Object Lock WORM replication failed transiently; preserving cursor for retry"
                            );
                            break;
                        }
                    }
                }
            }

            if let Some((_, ref transport)) = self.syslog_sink
                && self
                    .is_backoff_ready(WORM_SINK_RFC5424_SYSLOG, tenant_id)
                    .await
            {
                let cursor = self
                    .audit_repo
                    .get_replication_cursor(WORM_SINK_RFC5424_SYSLOG, tenant_id)
                    .await?;
                let pending = self
                    .audit_repo
                    .list_worm_anchors_after_seq(tenant_id, cursor, cap)
                    .await?;
                let mut current_cursor = cursor;
                for anchor in pending {
                    match send_anchor_rfc5424_syslog(transport, &anchor).await {
                        Ok(payload_sha256) => {
                            current_cursor = anchor.last_seq;
                            self.audit_repo
                                .upsert_replication_cursor(WormReplicationCheckpoint {
                                    sink_kind: WORM_SINK_RFC5424_SYSLOG.to_owned(),
                                    tenant_id,
                                    last_sequence_num: anchor.last_seq,
                                    last_anchor_id: Some(anchor.id),
                                    last_payload_sha256: Some(payload_sha256),
                                    retry_count: 0,
                                    last_error: None,
                                })
                                .await?;
                            self.clear_backoff(WORM_SINK_RFC5424_SYSLOG, tenant_id)
                                .await;
                            stats.syslog_exported = stats.syslog_exported.saturating_add(1);
                        }
                        Err(err) => {
                            let (delay, failures) = self
                                .record_backoff_failure(WORM_SINK_RFC5424_SYSLOG, tenant_id)
                                .await;
                            let _ = self
                                .audit_repo
                                .upsert_replication_cursor(WormReplicationCheckpoint {
                                    sink_kind: WORM_SINK_RFC5424_SYSLOG.to_owned(),
                                    tenant_id,
                                    last_sequence_num: current_cursor,
                                    last_anchor_id: None,
                                    last_payload_sha256: None,
                                    retry_count: i32::try_from(failures).unwrap_or(i32::MAX),
                                    last_error: Some(err.to_string()),
                                })
                                .await;
                            stats.syslog_transient_failures =
                                stats.syslog_transient_failures.saturating_add(1);
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                anchor_id = %anchor.id,
                                seq = anchor.last_seq,
                                retry_in_ms = delay.as_millis(),
                                error = %err,
                                "RFC 5424 Syslog WORM export failed transiently; preserving cursor for retry"
                            );
                            break;
                        }
                    }
                }
            }
        }

        Ok(stats)
    }

    async fn is_backoff_ready(&self, sink_kind: &str, tenant_id: TenantId) -> bool {
        let guard = self.backoffs.lock().await;
        guard
            .get(&(sink_kind.to_owned(), tenant_id))
            .is_none_or(|st| Instant::now() >= st.next_retry_at)
    }

    async fn clear_backoff(&self, sink_kind: &str, tenant_id: TenantId) {
        let mut guard = self.backoffs.lock().await;
        guard.remove(&(sink_kind.to_owned(), tenant_id));
    }

    async fn record_backoff_failure(
        &self,
        sink_kind: &str,
        tenant_id: TenantId,
    ) -> (Duration, u32) {
        let mut guard = self.backoffs.lock().await;
        let entry = guard
            .entry((sink_kind.to_owned(), tenant_id))
            .or_insert(SinkBackoffState {
                consecutive_failures: 0,
                next_retry_at: Instant::now(),
            });
        let shift = entry.consecutive_failures.min(7);
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let mult = 1_u32 << shift;
        let delay = self
            .retry_base_backoff
            .saturating_mul(mult)
            .min(Duration::from_secs(60));
        entry.next_retry_at = Instant::now() + delay;
        (delay, entry.consecutive_failures)
    }
}

/// Serializes canonical deterministic JSON document for an anchored `SLH-DSA-SHAKE-128f` receipt.
pub fn serialize_canonical_worm_anchor(anchor: &WormAnchorRecord) -> Result<Vec<u8>, KernelError> {
    serde_json::to_vec(&anchor.to_summary())
        .map_err(|e| KernelError::Internal(format!("serialize WORM anchor JSON: {e}")))
}

/// Builds a pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signed `PUT` request
/// including S3 Object Lock retention headers and dual SHA-256 integrity digests.
pub fn build_sigv4_s3_object_lock_put(
    cfg: &S3ObjectLockSinkConfig,
    anchor: &WormAnchorRecord,
    payload: &[u8],
    now: DateTime<Utc>,
) -> Result<AwsSigV4SignedPut, KernelError> {
    let bucket = cfg.bucket.trim_matches('/');
    if bucket.is_empty() {
        return Err(KernelError::validation("IAM_WORM_BUCKET must be non-empty"));
    }
    let object_key = format!(
        "worm-anchors/{}/seq-{:012}-{}.json",
        anchor.tenant_id, anchor.last_seq, anchor.id
    );
    let base = cfg.endpoint.trim_end_matches('/');
    let full_url = format!("{base}/{bucket}/{object_key}");
    let parsed = Url::parse(&full_url)
        .map_err(|e| KernelError::validation(format!("invalid IAM_WORM_S3_ENDPOINT URL: {e}")))?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| KernelError::validation("IAM_WORM_S3_ENDPOINT missing host"))?;
    let host_header = match parsed.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str.to_owned(),
    };

    let sha256_raw = Sha256::digest(payload);
    let content_sha256_hex = hex::encode(sha256_raw);
    let checksum_sha256_b64 = STANDARD.encode(sha256_raw);

    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let retain_until = now + chrono::Duration::days(i64::from(cfg.retention_days.clamp(1, 36_500)));
    let retain_until_iso = retain_until.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let lock_mode = match cfg.object_lock_mode.as_str() {
        "GOVERNANCE" => "GOVERNANCE".to_owned(),
        _ => "COMPLIANCE".to_owned(),
    };

    let authorization = compute_aws_sigv4_put_authorization(
        &cfg.access_key,
        &cfg.secret_key,
        &cfg.region,
        parsed.path(),
        &host_header,
        &amz_date,
        &date_stamp,
        &content_sha256_hex,
        &checksum_sha256_b64,
        &lock_mode,
        &retain_until_iso,
    )?;

    Ok(AwsSigV4SignedPut {
        url: full_url,
        object_key,
        host_header,
        amz_date,
        content_sha256_hex,
        checksum_sha256_b64,
        object_lock_mode: lock_mode,
        retain_until_iso,
        authorization,
    })
}

/// Pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) calculation for S3 Object Lock `PUT`.
#[allow(clippy::too_many_arguments)]
pub fn compute_aws_sigv4_put_authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    canonical_uri: &str,
    host_header: &str,
    amz_date: &str,
    date_stamp: &str,
    content_sha256_hex: &str,
    checksum_sha256_b64: &str,
    lock_mode: &str,
    retain_until_iso: &str,
) -> Result<String, KernelError> {
    let encoded_uri = sigv4_encode_path(canonical_uri);
    let signed_headers = "content-type;host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date;x-amz-object-lock-mode;x-amz-object-lock-retain-until-date";
    let canonical_headers = format!(
        "content-type:application/json\n\
         host:{host_header}\n\
         x-amz-checksum-sha256:{checksum_sha256_b64}\n\
         x-amz-content-sha256:{content_sha256_hex}\n\
         x-amz-date:{amz_date}\n\
         x-amz-object-lock-mode:{lock_mode}\n\
         x-amz-object-lock-retain-until-date:{retain_until_iso}\n"
    );
    let canonical_request = format!(
        "PUT\n{encoded_uri}\n\n{canonical_headers}\n{signed_headers}\n{content_sha256_hex}"
    );
    let canonical_req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

    let k_secret = Zeroizing::new(format!("AWS4{secret_key}").into_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes())?;
    let k_region = hmac_sha256(k_date.as_slice(), region.as_bytes())?;
    let k_service = hmac_sha256(k_region.as_slice(), b"s3")?;
    let k_signing = hmac_sha256(k_service.as_slice(), b"aws4_request")?;
    let sig_hex = hex::encode(*hmac_sha256(
        k_signing.as_slice(),
        string_to_sign.as_bytes(),
    )?);

    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig_hex}"
    ))
}

/// Formats an RFC 5424 structured syslog message framed with RFC 6587 octet counting (`<len> <msg>`).
pub fn format_rfc5424_octet_counted_worm_anchor(
    anchor: &WormAnchorRecord,
) -> Result<String, KernelError> {
    let payload_bytes = serialize_canonical_worm_anchor(anchor)?;
    let payload_sha256 = hex::encode(Sha256::digest(&payload_bytes));
    let json_summary = String::from_utf8(payload_bytes)
        .map_err(|e| KernelError::Internal(format!("UTF-8 WORM summary error: {e}")))?;
    let ts = anchor.anchored_at.format("%Y-%m-%dT%H:%M:%S%.3fZ");

    let rfc5424_msg = format!(
        "<134>1 {ts} salus-iam iam-worker - WORM_ANCHOR \
         [salusWorm@49300 tenant_id=\"{}\" anchor_id=\"{}\" first_seq=\"{}\" seq=\"{}\" \
         merkle_sha3=\"{}\" slh_dsa_alg=\"{}\" payload_sha256=\"{}\"] {json_summary}",
        escape_sd_param(&anchor.tenant_id.to_string()),
        escape_sd_param(&anchor.id.to_string()),
        anchor.first_seq,
        anchor.last_seq,
        escape_sd_param(&anchor.merkle_root_sha3_256),
        escape_sd_param(&anchor.slh_dsa_suite),
        payload_sha256,
    );
    Ok(format!("{} {rfc5424_msg}", rfc5424_msg.len()))
}

async fn upload_anchor_s3_object_lock(
    client: &Client,
    cfg: &S3ObjectLockSinkConfig,
    anchor: &WormAnchorRecord,
    now: DateTime<Utc>,
) -> Result<String, KernelError> {
    let payload = serialize_canonical_worm_anchor(anchor)?;
    let signed = build_sigv4_s3_object_lock_put(cfg, anchor, &payload, now)?;

    let resp = client
        .put(&signed.url)
        .header("content-type", "application/json")
        .header("host", &signed.host_header)
        .header("x-amz-checksum-sha256", &signed.checksum_sha256_b64)
        .header("x-amz-content-sha256", &signed.content_sha256_hex)
        .header("x-amz-date", &signed.amz_date)
        .header("x-amz-object-lock-mode", &signed.object_lock_mode)
        .header(
            "x-amz-object-lock-retain-until-date",
            &signed.retain_until_iso,
        )
        .header("authorization", &signed.authorization)
        .body(payload)
        .send()
        .await
        .map_err(|e| KernelError::ServiceUnavailable(format!("S3 PUT send error: {e}")))?;

    let status = resp.status();
    if status != reqwest::StatusCode::OK && status != reqwest::StatusCode::CREATED {
        return Err(KernelError::ServiceUnavailable(format!(
            "S3 Object Lock PUT returned HTTP {status}"
        )));
    }

    if let Some(remote_chk) = resp
        .headers()
        .get("x-amz-checksum-sha256")
        .and_then(|v| v.to_str().ok())
    {
        if remote_chk.trim() != signed.checksum_sha256_b64 {
            return Err(KernelError::ServiceUnavailable(
                "S3 response x-amz-checksum-sha256 mismatch".to_owned(),
            ));
        }
    } else if let Some(etag) = resp.headers().get("etag").and_then(|v| v.to_str().ok())
        && etag.trim().trim_matches('"').is_empty()
    {
        return Err(KernelError::ServiceUnavailable(
            "S3 response returned empty ETag".to_owned(),
        ));
    }

    Ok(signed.content_sha256_hex)
}

async fn send_anchor_rfc5424_syslog(
    transport: &SyslogTransport,
    anchor: &WormAnchorRecord,
) -> Result<String, KernelError> {
    let payload_bytes = serialize_canonical_worm_anchor(anchor)?;
    let payload_sha256 = hex::encode(Sha256::digest(&payload_bytes));
    let frame = format_rfc5424_octet_counted_worm_anchor(anchor)?;
    let frame_bytes = frame.into_bytes();
    let io_timeout = Duration::from_secs(5);

    match transport {
        SyslogTransport::Tcp { host, port } => {
            let mut stream =
                tokio::time::timeout(io_timeout, TcpStream::connect((host.as_str(), *port)))
                    .await
                    .map_err(|_| {
                        KernelError::ServiceUnavailable("syslog TCP connect timeout".to_owned())
                    })?
                    .map_err(|e| {
                        KernelError::ServiceUnavailable(format!("syslog TCP connect: {e}"))
                    })?;
            tokio::time::timeout(io_timeout, async {
                stream.write_all(&frame_bytes).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| KernelError::ServiceUnavailable("syslog TCP write timeout".to_owned()))?
            .map_err(|e| KernelError::ServiceUnavailable(format!("syslog TCP write: {e}")))?;
        }
        SyslogTransport::Tls {
            host,
            port,
            connector,
        } => {
            let tcp = tokio::time::timeout(io_timeout, TcpStream::connect((host.as_str(), *port)))
                .await
                .map_err(|_| {
                    KernelError::ServiceUnavailable("syslog TLS TCP connect timeout".to_owned())
                })?
                .map_err(|e| {
                    KernelError::ServiceUnavailable(format!("syslog TLS TCP connect: {e}"))
                })?;
            let server_name = ServerName::try_from(host.clone()).map_err(|e| {
                KernelError::validation(format!("invalid syslog TLS server name '{host}': {e}"))
            })?;
            let mut tls_stream =
                tokio::time::timeout(io_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| {
                        KernelError::ServiceUnavailable("syslog TLS handshake timeout".to_owned())
                    })?
                    .map_err(|e| {
                        KernelError::ServiceUnavailable(format!("syslog TLS handshake: {e}"))
                    })?;
            tokio::time::timeout(io_timeout, async {
                tls_stream.write_all(&frame_bytes).await?;
                tls_stream.flush().await
            })
            .await
            .map_err(|_| KernelError::ServiceUnavailable("syslog TLS write timeout".to_owned()))?
            .map_err(|e| KernelError::ServiceUnavailable(format!("syslog TLS write: {e}")))?;
        }
    }
    Ok(payload_sha256)
}

fn build_s3_sink_from_config(
    cfg: &IamWorkerConfig,
) -> Result<Option<(S3ObjectLockSinkConfig, Client)>, KernelError> {
    let (Some(endpoint), Some(bucket), Some(access_key), Some(secret_key)) = (
        cfg.worm_s3_endpoint.as_ref(),
        cfg.worm_bucket.as_ref(),
        cfg.worm_s3_access_key.as_ref(),
        cfg.worm_s3_secret_key.as_ref(),
    ) else {
        return Ok(None);
    };
    if access_key.starts_with("CHANGE_ME_") || secret_key.starts_with("CHANGE_ME_") {
        return Ok(None);
    }

    let extra_ca = match cfg.worm_s3_ca_cert_path.as_deref() {
        Some(path) => match fs::read(path) {
            Ok(pem) => Some(pem),
            Err(e) if cfg.is_production() => {
                return Err(KernelError::ServiceUnavailable(format!(
                    "failed reading IAM_WORM_S3_CA_CERT_PATH '{path}': {e}"
                )));
            }
            Err(_) => None,
        },
        None => None,
    };
    let tls_cfg = build_pqc_tls_client_config(extra_ca.as_deref(), false)
        .map_err(|e| KernelError::Internal(format!("S3 PQC TLS client config: {e}")))?;
    let client = Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(|e| KernelError::Internal(format!("S3 HTTP client build: {e}")))?;

    Ok(Some((
        S3ObjectLockSinkConfig {
            endpoint: endpoint.clone(),
            bucket: bucket.clone(),
            region: cfg.worm_s3_region.clone(),
            access_key: access_key.clone(),
            secret_key: secret_key.clone(),
            object_lock_mode: cfg.worm_object_lock_mode.clone(),
            retention_days: cfg.worm_retention_days,
            ca_cert_path: cfg.worm_s3_ca_cert_path.clone(),
        },
        client,
    )))
}

fn build_syslog_sink_from_config(
    cfg: &IamWorkerConfig,
) -> Result<Option<(String, SyslogTransport)>, KernelError> {
    let Some(raw_ep) = cfg.wazuh_syslog_endpoint.as_deref() else {
        return Ok(None);
    };
    let trimmed = raw_ep.trim();
    if trimmed.is_empty() || trimmed == DEFAULT_TEMPLATE_SYSLOG_PLACEHOLDER {
        return Ok(None);
    }

    let (use_tls, addr_part, canonical_uri) = if let Some(rest) = trimmed.strip_prefix("tls://") {
        (true, rest, trimmed.to_owned())
    } else if let Some(rest) = trimmed.strip_prefix("tcp://") {
        (false, rest, trimmed.to_owned())
    } else {
        let inferred_tls = cfg.wazuh_syslog_ca_cert_path.is_some() || trimmed.ends_with(":6514");
        let scheme = if inferred_tls { "tls" } else { "tcp" };
        (inferred_tls, trimmed, format!("{scheme}://{trimmed}"))
    };

    let (host, port) = parse_host_port(addr_part)?;
    if use_tls {
        let extra_ca = match cfg.wazuh_syslog_ca_cert_path.as_deref() {
            Some(path) => match fs::read(path) {
                Ok(pem) => Some(pem),
                Err(e) if cfg.is_production() => {
                    return Err(KernelError::ServiceUnavailable(format!(
                        "failed reading IAM_WAZUH_SYSLOG_CA_CERT_PATH '{path}': {e}"
                    )));
                }
                Err(_) => None,
            },
            None => None,
        };
        let tls_cfg = build_pqc_tls_client_config(extra_ca.as_deref(), false)
            .map_err(|e| KernelError::Internal(format!("Syslog PQC TLS config: {e}")))?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        Ok(Some((
            canonical_uri,
            SyslogTransport::Tls {
                host,
                port,
                connector,
            },
        )))
    } else {
        Ok(Some((canonical_uri, SyslogTransport::Tcp { host, port })))
    }
}

fn parse_host_port(raw: &str) -> Result<(String, u16), KernelError> {
    let dummy = format!("tcp://{}", raw.trim_end_matches('/'));
    let parsed = Url::parse(&dummy)
        .map_err(|e| KernelError::validation(format!("invalid IAM_WAZUH_SYSLOG_ENDPOINT: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| KernelError::validation("IAM_WAZUH_SYSLOG_ENDPOINT missing host"))?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = parsed
        .port()
        .ok_or_else(|| KernelError::validation("IAM_WAZUH_SYSLOG_ENDPOINT missing :port"))?;
    Ok((host, port))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Zeroizing<[u8; 32]>, KernelError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| KernelError::Internal(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(data);
    let out: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(Zeroizing::new(out))
}

fn sigv4_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/');
        if is_unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    if out.is_empty() { "/".to_owned() } else { out }
}

fn escape_sd_param(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '"' | '\\' | ']') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}
