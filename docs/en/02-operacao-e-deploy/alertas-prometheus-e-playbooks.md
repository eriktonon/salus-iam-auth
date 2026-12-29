---
title: "Prometheus alerts and playbooks"
slug: "alertas-prometheus-e-playbooks"
sidebar_position: 5
category: "operacao-e-deploy"
order: 5
version: "1.1.0"
---

# Prometheus alerts and playbooks

The scrape target is `127.0.0.1:8462/metrics`. The 11 versioned rules live in [deploy/prometheus-alerts.yml](../../../deploy/prometheus-alerts.yml). Long playbooks live in [docs/runbook-sre.md](../runbook-sre.md), section 6. In `v1.1.0`, `PrometheusMetricsRegistry::render_prometheus_text` exports **all** backing series required by the 11 alert rules.

## Metrics exported on `:8462/metrics`

```bash
curl -fsS http://127.0.0.1:8462/metrics
```

| Series | Type | Use |
| :--- | :--- | :--- |
| `iam_pqc_kat_verified` | gauge | `1` if deterministic boot KATs passed |
| `iam_db_pool_connections_active` | gauge | active SQLx pool connections |
| `iam_db_pool_connections_idle` | gauge | idle SQLx pool connections |
| `iam_db_pool_connections_wait_ms` | gauge | PostgreSQL pool acquire wait latency |
| `iam_argon2_semaphore_available` | gauge | free Argon2id slots |
| `iam_argon2_semaphore_rejected_total` | counter | `429` rejects after wait `> 250 ms` |
| `iam_bot_defense_decisions_total{verdict}` | counter | `allow`, `elevate`, `block` |
| `iam_refresh_token_reuse_detected_total` | counter | single-use refresh token reuse detections (`family_id` kill) |
| `iam_security_events_total{event="REFRESH_TOKEN_REUSE_DETECTED"}` | counter | labeled security event counter |
| `iam_tls_certificate_not_after_timestamp_seconds` | gauge | active X.509 certificate `not_after` Unix timestamp (`0` when `IAM_TLS_ENABLED=false`) |
| `iam_authz_zookie_lag` | gauge | Zookie consistency lag |
| `iam_outbox_pending_events` | gauge | pending `kernel.outbox_events` queue depth |
| `iam_worm_anchors_sealed_total` | counter | `SLH-DSA` WORM batches sealed in `audit.worm_anchors` |
| `iam_authz_check_duration_seconds_{bucket,sum,count}{path="check"}` | histogram | sub-millisecond Zanzibar Check latency (`le="0.00025" .. "0.1"`, `+Inf`) |

## Rules in `prometheus-alerts.yml`

| Alert | Severity | Expression (summary) | Series active in `/metrics`? |
| :--- | :--- | :--- | :--- |
| `SovereignIamPqcKatVerificationFailed` | critical | `iam_pqc_kat_verified < 1` | yes |
| `SovereignIamRefreshTokenReuseAttackDetected` | critical | `increase(iam_refresh_token_reuse_detected_total[5m]) > 0` | yes |
| `SovereignIamTlsCertificateExpiringSoon` | warning | validity `< 21` days (`iam_tls_certificate_not_after_timestamp_seconds`) | yes (when TLS active) |
| `SovereignIamTlsCertificateExpiryCritical` | critical | validity `< 7` days (`iam_tls_certificate_not_after_timestamp_seconds`) | yes (when TLS active) |
| `SovereignIamArgon2BulkheadSaturated` | warning | `iam_argon2_semaphore_available == 0` for 1 min | yes |
| `SovereignIamArgon2BulkheadRejectingLogins` | critical | `rate(iam_argon2_semaphore_rejected_total[2m]) > 0.5` | yes |
| `SovereignIamPostgresPoolExhaustionRisk` | critical | pool `> 85%` or `iam_db_pool_connections_wait_ms > 50` | yes |
| `SovereignIamOutboxLagHigh` | warning | `iam_outbox_pending_events > 250` for 2 min | yes |
| `SovereignIamOutboxLagCritical` | critical | `> 1000` for 5 min | yes |
| `SovereignIamWormAnchorStalled` | warning | outbox `> 0` and zero anchors in 15 min | yes |
| `SovereignIamZanzibarCheckLatencySloBurn` | warning | Check p95 `iam_authz_check_duration_seconds_bucket` `> 2 ms` | yes |

There are 11 rules. Load the file into the environment Prometheus. Salus does not embed Prometheus.

## Minimum playbooks

### KAT failed

1. Remove `:8460` and `:8461` from traffic.
2. Check `curl -fsS http://127.0.0.1:8462/metrics | grep iam_pqc_kat_verified`.
3. Compare the image digest with the release artifact.
4. Restore traffic only after `/health` shows `pqc_kat_verified: true`.

### Refresh token reuse

The server increments `iam_refresh_token_reuse_detected_total` and atomically revokes the token family on reuse. Query forensic details in PostgreSQL:

```sql
SELECT tenant_id, actor_principal_id, client_ip, correlation_id, occurred_at
FROM audit.events
WHERE event_action = 'REFRESH_TOKEN_REUSE_DETECTED'
ORDER BY occurred_at DESC
LIMIT 20;
```

If the event exists and the IP differs, run SCIM offboarding: [SCIM 2.0: provisioning and offboarding](../03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md).

### TLS certificate

When TLS is enabled, monitor `iam_tls_certificate_not_after_timestamp_seconds` and check the certificate on disk via preflight:

```bash
openssl x509 -in ./certs/iam-server.crt -noout -enddate
./deploy/preflight-check.sh --upgrade
```

Code `74` means validity under 7 days.

### Argon2id saturated

```bash
curl -fsS http://127.0.0.1:8462/metrics | grep iam_argon2
curl -fsS http://127.0.0.1:8462/metrics | grep iam_bot_defense
```

A login that waits more than 250 ms gets `429 RATE_LIMITED` with `Retry-After: 2`. Inspect stuffing through BotDefense. Do not raise slots above the 512 MiB ceiling without revisiting the 768 MiB container limit.

### PostgreSQL pool

```sql
SELECT pid, usename, state, wait_event_type, now() - query_start AS duration, left(query, 140)
FROM pg_stat_activity
WHERE datname = 'sovereign_iam' AND state <> 'idle'
ORDER BY duration DESC;
```

Code caps: server 20, worker 8, Postgres 60.

### Outbox lag

```bash
docker compose ps iam-worker
docker compose logs --tail=200 iam-worker
```

```sql
SELECT event_type, failure_reason, COUNT(*)
FROM kernel.dlq_events
WHERE resolution_status = 'quarantined'
GROUP BY event_type, failure_reason;
```

### WORM anchor stalled

Check `iam_worm_anchors_sealed_total` and whether the worker is alive. The source of truth for anchors is `audit.worm_anchors`, not S3. See [WORM, hash chain and SLH-DSA](../04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md).

### Zanzibar latency

Monitor `histogram_quantile(0.95, rate(iam_authz_check_duration_seconds_bucket[5m]))` and inspect `latency_micros` directly on Check:

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"subject":"user:...","relation":"viewer","object":"folder:..."}' | jq .
```

The JSON returns `latency_micros`. Indexes and `VACUUM` are in the runbook, section 6.8, and in [docs/database-model.md](../database-model.md).
