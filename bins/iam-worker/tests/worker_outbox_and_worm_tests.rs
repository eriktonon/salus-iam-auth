#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;
use bc_audit_worm::{
    AuditEventCategory, AuditLedgerRepository, AuditOutcome, InMemoryAuditLedgerRepository,
    NewAuditEvent,
};
use chrono::Utc;
use http::{Request, StatusCode};
use iam_worker::{IamWorkerEngine, build_worker_probe_router};
use kernel_outbox::{CloudEventV1, InMemoryOutboxRepository, OutboxPort};
use kernel_types::{CorrelationId, PaginationQuery, TenantId};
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
