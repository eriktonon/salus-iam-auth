#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, State};
use axum::response::IntoResponse;
use axum::routing::put;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bc_audit_worm::{
    AuditEventCategory, AuditLedgerRepository, AuditOutcome, InMemoryAuditLedgerRepository,
    NewAuditEvent, WORM_SINK_RFC5424_SYSLOG, WORM_SINK_S3_OBJECT_LOCK, WormAnchorSummary,
};
use chrono::{DateTime, Utc};
use http::{HeaderMap, Request, StatusCode};
use iam_worker::{
    IamWorkerConfig, IamWorkerEngine, build_worker_probe_router,
    compute_aws_sigv4_put_authorization,
};
use kernel_outbox::{CloudEventV1, InMemoryOutboxRepository, OutboxPort};
use kernel_types::{CorrelationId, PaginationQuery, TenantId};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

#[tokio::test]
async fn worker_tick_drains_outbox_and_seals_slh_dsa_worm_anchors() {
    let tenant_id = TenantId::new();
    let outbox = Arc::new(InMemoryOutboxRepository::new());
    let audit = Arc::new(InMemoryAuditLedgerRepository::new());

    outbox
        .enqueue(
            CloudEventV1::new(
                tenant_id,
                "iam.principal.offboarded.v1",
                "urn:sovereign-iam:test",
                Some("principal:1".to_owned()),
                serde_json::json!({"ok": true}),
                CorrelationId::new(),
            ),
            "k1".to_owned(),
        )
        .await
        .unwrap();

    audit
        .append_chained_event(NewAuditEvent {
            tenant_id,
            event_category: AuditEventCategory::FederationScim,
            event_action: "scim.principal.offboarded".to_owned(),
            outcome: AuditOutcome::Allow,
            actor_principal_id: None,
            actor_client_id: Some("scim".to_owned()),
            target_type: Some("principal".to_owned()),
            target_id: Some("1".to_owned()),
            client_ip: None,
            transport_pqc_suite: None,
            correlation_id: CorrelationId::new(),
            traceparent: None,
            event_payload: serde_json::json!({}),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();

    let worker =
        IamWorkerEngine::new_with_ports("worker-test-01", outbox.clone(), audit.clone(), None)
            .unwrap();
    assert!(worker.kat_report.verified);

    let tick = worker.run_single_tick().await.unwrap();
    assert_eq!(tick.outbox_published, 1);
    assert_eq!(tick.worm_batches_anchored, 1);
    assert_eq!(outbox.pending_lag().await.unwrap(), 0);

    let (anchors, total) = audit
        .list_worm_anchors(tenant_id, PaginationQuery { page: 1, limit: 10 })
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(anchors[0].slh_dsa_suite, "SLH-DSA-SHAKE-128f");

    let probe_app = build_worker_probe_router(worker);
    let resp = probe_app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // [F-03] IAM_WORKER_HEALTH_PORT mapping & production fail-closed master seed check
    let prod_missing_seed = iam_worker::IamWorkerConfig::from_lookup(|k| match k {
        "IAM_ENV" => Some("production".to_owned()),
        "IAM_WORKER_HEALTH_PORT" => Some("8462".to_owned()),
        _ => None,
    });
    assert_eq!(prod_missing_seed.metrics_bind, "127.0.0.1:8462");
    assert!(prod_missing_seed.resolve_pqc_master_seed().is_err());
}

#[derive(Clone)]
struct MockS3State {
    access_key: String,
    secret_key: String,
    region: String,
    attempts: Arc<AtomicUsize>,
    stored_objects: Arc<Mutex<Vec<(String, WormAnchorSummary)>>>,
}

async fn mock_s3_put_handler(
    State(st): State<MockS3State>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let attempt = st.attempts.fetch_add(1, Ordering::SeqCst);

    let hdr = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };

    let Some(host) = hdr("host") else {
        return (StatusCode::BAD_REQUEST, "missing host").into_response();
    };
    let Some(amz_date) = hdr("x-amz-date") else {
        return (StatusCode::BAD_REQUEST, "missing x-amz-date").into_response();
    };
    let Some(lock_mode) = hdr("x-amz-object-lock-mode") else {
        return (StatusCode::BAD_REQUEST, "missing lock mode").into_response();
    };
    let Some(retain_until) = hdr("x-amz-object-lock-retain-until-date") else {
        return (StatusCode::BAD_REQUEST, "missing retain-until").into_response();
    };
    let Some(chk_b64) = hdr("x-amz-checksum-sha256") else {
        return (StatusCode::BAD_REQUEST, "missing checksum-sha256").into_response();
    };
    let Some(content_hex) = hdr("x-amz-content-sha256") else {
        return (StatusCode::BAD_REQUEST, "missing content-sha256").into_response();
    };
    let Some(authz) = hdr("authorization") else {
        return (StatusCode::FORBIDDEN, "missing authorization").into_response();
    };

    if lock_mode != "COMPLIANCE" {
        return (StatusCode::BAD_REQUEST, "expected COMPLIANCE lock mode").into_response();
    }
    let parsed_retain = DateTime::parse_from_rfc3339(&retain_until)
        .expect("retain_until must be RFC3339 ISO-8601 UTC")
        .with_timezone(&Utc);
    assert!(parsed_retain > Utc::now() + chrono::Duration::days(360));

    let body_sha256 = Sha256::digest(&body);
    if STANDARD.encode(body_sha256) != chk_b64 || hex::encode(body_sha256) != content_hex {
        return (StatusCode::BAD_REQUEST, "SHA-256 digest mismatch").into_response();
    }

    let date_stamp = &amz_date[..8];
    let expected_authz = compute_aws_sigv4_put_authorization(
        &st.access_key,
        &st.secret_key,
        &st.region,
        uri.path(),
        &host,
        &amz_date,
        date_stamp,
        &content_hex,
        &chk_b64,
        &lock_mode,
        &retain_until,
    )
    .unwrap();
    if authz != expected_authz {
        return (StatusCode::FORBIDDEN, "SigV4 signature mismatch").into_response();
    }

    // Simulate transient 503 failure on very first PUT attempt
    if attempt == 0 {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "simulated S3 transient 503",
        )
            .into_response();
    }

    let summary: WormAnchorSummary = serde_json::from_slice(&body).unwrap();
    st.stored_objects
        .lock()
        .await
        .push((uri.path().to_owned(), summary));

    (
        StatusCode::OK,
        [
            ("x-amz-checksum-sha256", chk_b64),
            ("etag", format!("\"{content_hex}\"")),
        ],
        "",
    )
        .into_response()
}

#[tokio::test]
async fn worm_replicator_s3_object_lock_sigv4_503_retry_and_rfc5424_syslog_e2e() {
    // 1. Spawn ephemeral S3 Object Lock mock server on 127.0.0.1:0
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    let s3_state = MockS3State {
        access_key: "AKIASALUSWORM0000001".to_owned(),
        secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned(),
        region: "sa-east-1".to_owned(),
        attempts: Arc::new(AtomicUsize::new(0)),
        stored_objects: Arc::new(Mutex::new(Vec::new())),
    };
    let s3_router = Router::new()
        .route(
            "/{bucket}/worm-anchors/{tenant_id}/{object_name}",
            put(mock_s3_put_handler),
        )
        .with_state(s3_state.clone());
    let s3_task = tokio::spawn(async move {
        let _ = axum::serve(s3_listener, s3_router).await;
    });

    // 2. Spawn ephemeral RFC 5424 / RFC 6587 TCP Syslog collector on 127.0.0.1:0
    let syslog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let syslog_addr = syslog_listener.local_addr().unwrap();
    let syslog_frames = Arc::new(Mutex::new(Vec::<String>::new()));
    let syslog_frames_bg = syslog_frames.clone();
    let syslog_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = syslog_listener.accept().await {
            let frames_ref = syslog_frames_bg.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if socket.read_to_end(&mut buf).await.is_ok() && !buf.is_empty() {
                    frames_ref
                        .lock()
                        .await
                        .push(String::from_utf8(buf).unwrap());
                }
            });
        }
    });

    // 3. Configure iam-worker with fast 15ms retry base backoff
    let s3_endpoint = format!("http://{s3_addr}");
    let syslog_endpoint = format!("tcp://{syslog_addr}");
    let seed_hex = "a3".repeat(64);
    let cfg = IamWorkerConfig::from_lookup(|k| match k {
        "IAM_ENV" => Some("development".to_owned()),
        "IAM_PQC_MASTER_SEED_HEX" => Some(seed_hex.clone()),
        "IAM_WORM_S3_ENDPOINT" => Some(s3_endpoint.clone()),
        "IAM_WORM_BUCKET" => Some("sovereign-iam-worm".to_owned()),
        "IAM_WORM_S3_REGION" => Some("sa-east-1".to_owned()),
        "IAM_WORM_S3_ACCESS_KEY" => Some("AKIASALUSWORM0000001".to_owned()),
        "IAM_WORM_S3_SECRET_KEY" => Some("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned()),
        "IAM_WORM_OBJECT_LOCK_MODE" => Some("COMPLIANCE".to_owned()),
        "IAM_WORM_RETENTION_DAYS" => Some("365".to_owned()),
        "IAM_WORM_RETRY_BASE_MS" => Some("15".to_owned()),
        "IAM_WAZUH_SYSLOG_ENDPOINT" => Some(syslog_endpoint.clone()),
        _ => None,
    });

    let tenant_id = TenantId::new();
    let outbox = Arc::new(InMemoryOutboxRepository::new());
    let audit = Arc::new(InMemoryAuditLedgerRepository::new());

    audit
        .append_chained_event(NewAuditEvent {
            tenant_id,
            event_category: AuditEventCategory::KeyRotation,
            event_action: "tenant.signing_key.rotated".to_owned(),
            outcome: AuditOutcome::Allow,
            actor_principal_id: None,
            actor_client_id: Some("salus-cli".to_owned()),
            target_type: Some("signing_key".to_owned()),
            target_id: Some("kid-01".to_owned()),
            client_ip: None,
            transport_pqc_suite: Some("X25519MLKEM768".to_owned()),
            correlation_id: CorrelationId::new(),
            traceparent: None,
            event_payload: serde_json::json!({"kid": "kid-01"}),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();

    let worker =
        IamWorkerEngine::new_with_ports_and_config(&cfg, outbox.clone(), audit.clone(), None)
            .unwrap();

    // Tick 1: WORM anchor #1 is sealed; S3 returns simulated 503 (cursor stays 0); Syslog succeeds!
    let tick1 = worker.run_single_tick().await.unwrap();
    assert_eq!(tick1.worm_batches_anchored, 1);
    assert_eq!(tick1.worm_anchors_replicated_s3, 0);
    assert_eq!(tick1.worm_anchors_exported_syslog, 1);
    assert_eq!(
        audit
            .get_replication_cursor(WORM_SINK_S3_OBJECT_LOCK, tenant_id)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        audit
            .get_replication_cursor(WORM_SINK_RFC5424_SYSLOG, tenant_id)
            .await
            .unwrap(),
        1
    );

    // Wait past 15ms exponential backoff window and run Tick 2: S3 recovers idempotently, Syslog does NOT duplicate!
    tokio::time::sleep(Duration::from_millis(25)).await;
    let tick2 = worker.run_single_tick().await.unwrap();
    assert_eq!(tick2.worm_batches_anchored, 0);
    assert_eq!(tick2.worm_anchors_replicated_s3, 1);
    assert_eq!(tick2.worm_anchors_exported_syslog, 0);
    assert_eq!(
        audit
            .get_replication_cursor(WORM_SINK_S3_OBJECT_LOCK, tenant_id)
            .await
            .unwrap(),
        1
    );

    // Append 2nd event and run Tick 3: ONLY anchor #2 (seq=2) is uploaded to S3 & Syslog (zero duplicate for seq=1!)
    audit
        .append_chained_event(NewAuditEvent {
            tenant_id,
            event_category: AuditEventCategory::TenantAdmin,
            event_action: "tenant.client_app.created".to_owned(),
            outcome: AuditOutcome::Allow,
            actor_principal_id: None,
            actor_client_id: Some("salus-cli".to_owned()),
            target_type: Some("client_app".to_owned()),
            target_id: Some("wally-west".to_owned()),
            client_ip: None,
            transport_pqc_suite: Some("X25519MLKEM768".to_owned()),
            correlation_id: CorrelationId::new(),
            traceparent: None,
            event_payload: serde_json::json!({"app": "wally-west"}),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();

    let tick3 = worker.run_single_tick().await.unwrap();
    assert_eq!(tick3.worm_batches_anchored, 1);
    assert_eq!(tick3.worm_anchors_replicated_s3, 1);
    assert_eq!(tick3.worm_anchors_exported_syslog, 1);
    assert_eq!(
        audit
            .get_replication_cursor(WORM_SINK_S3_OBJECT_LOCK, tenant_id)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        audit
            .get_replication_cursor(WORM_SINK_RFC5424_SYSLOG, tenant_id)
            .await
            .unwrap(),
        2
    );

    // Verify S3 objects stored: exactly 2 unique sequences (seq=1 and seq=2), zero duplicates!
    let stored = s3_state.stored_objects.lock().await;
    assert_eq!(stored.len(), 2);
    assert!(stored[0].0.contains(&format!(
        "/sovereign-iam-worm/worm-anchors/{tenant_id}/seq-000000000001-"
    )));
    assert_eq!(stored[0].1.last_seq, 1);
    assert_eq!(stored[0].1.slh_dsa_suite, "SLH-DSA-SHAKE-128f");
    assert!(stored[1].0.contains(&format!(
        "/sovereign-iam-worm/worm-anchors/{tenant_id}/seq-000000000002-"
    )));
    assert_eq!(stored[1].1.last_seq, 2);
    drop(stored);

    // Allow async TCP collector tasks to finish pushing frames, then validate RFC 5424 / RFC 6587 framing
    tokio::time::sleep(Duration::from_millis(20)).await;
    let frames = syslog_frames.lock().await;
    assert_eq!(frames.len(), 2);
    for raw_frame in frames.iter() {
        let (len_str, msg) = raw_frame.split_once(' ').unwrap();
        let expected_octets: usize = len_str.parse().unwrap();
        assert_eq!(msg.len(), expected_octets);
        assert!(msg.starts_with("<134>1 "));
        assert!(msg.contains(" salus-iam iam-worker - WORM_ANCHOR [salusWorm@49300 "));
        assert!(msg.contains("slh_dsa_alg=\"SLH-DSA-SHAKE-128f\""));
        let (_, json_tail) = msg.split_once("] ").unwrap();
        let parsed_summary: WormAnchorSummary = serde_json::from_str(json_tail).unwrap();
        assert_eq!(parsed_summary.tenant_id, tenant_id);
        assert_eq!(parsed_summary.slh_dsa_suite, "SLH-DSA-SHAKE-128f");
    }
    drop(frames);

    s3_task.abort();
    syslog_task.abort();
}

#[test]
fn worker_pgbouncer_transaction_mode_disables_statement_cache() {
    let url = "postgres://sovereign_iam:secret@salus-pgbouncer.salus-iam.svc.cluster.local:6432/sovereign_iam?pgbouncer=true&sslmode=disable";
    let cfg = IamWorkerConfig::from_lookup(|k| match k {
        "DATABASE_URL" => Some(url.to_owned()),
        _ => None,
    });
    assert!(cfg.is_transaction_pool_mode());
    assert_eq!(cfg.db_statement_cache_capacity, 0);
    let opts = cfg.build_pg_connect_options(url).unwrap();
    assert_eq!(opts.get_database(), Some("sovereign_iam"));
}
