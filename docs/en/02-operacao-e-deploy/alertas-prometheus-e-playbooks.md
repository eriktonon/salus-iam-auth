---
title: "Prometheus alerts and playbooks"
slug: "alertas-prometheus-e-playbooks"
sidebar_position: 5
category: "operacao-e-deploy"
order: 5
version: "1.0.0"
---

# Prometheus alerts and playbooks

The scrape target is `127.0.0.1:8462/metrics`. Versioned rules live in [deploy/prometheus-alerts.yml](../../../deploy/prometheus-alerts.yml). Long playbooks live in [docs/runbook-sre.md](../runbook-sre.md), section 6. This guide lists what the process exports today, what the alert file asks for, and the minimum playbook for each existing rule.

Do not invent alerts outside that file. Series missing from the current renderer are on the [roadmap](roadmap-limites-e-features.md).

## Metrics exported today

`PrometheusMetricsRegistry::render_prometheus_text` publishes:

```bash
curl -fsS http://127.0.0.1:8462/metrics
```

| Series | Type | Use |
| :--- | :--- | :--- |
| `iam_pqc_kat_verified` | gauge | `1` if boot KAT passed |
| `iam_db_pool_connections_active` | gauge | active pool connections |
| `iam_db_pool_connections_idle` | gauge | idle connections |
| `iam_argon2_semaphore_available` | gauge | free Argon2id slots |
| `iam_argon2_semaphore_rejected_total` | counter | rejects after wait `> 250 ms` |
| `iam_bot_defense_decisions_total{verdict}` | counter | `allow`, `elevate`, `block` |
| `iam_authz_zookie_lag` | gauge | Zookie lag |
| `iam_outbox_pending_events` | gauge | `kernel.outbox_events` queue |
| `iam_worm_anchors_sealed_total` | counter | sealed WORM batches |

The current renderer does not publish `iam_refresh_token_reuse_detected_total`, `iam_security_events_total`, `iam_tls_certificate_not_after_timestamp_seconds`, `iam_db_pool_connections_wait_ms` or `iam_authz_check_duration_seconds_bucket`. Rules that depend only on those series do not fire with this release `/metrics`.

## Rules in `prometheus-alerts.yml`

| Alert | Severity | Expression (summary) | Series present in `/metrics`? |
| :--- | :--- | :--- | :--- |
| `SovereignIamPqcKatVerificationFailed` | critical | `iam_pqc_kat_verified < 1` | yes |
| `SovereignIamRefreshTokenReuseAttackDetected` | critical | refresh reuse in 5 min | no |
| `SovereignIamTlsCertificateExpiringSoon` | warning | validity `< 21` days | no |
| `SovereignIamTlsCertificateExpiryCritical` | critical | validity `< 7` days | no |
| `SovereignIamArgon2BulkheadSaturated` | warning | `iam_argon2_semaphore_available == 0` for 1 min | yes |
| `SovereignIamArgon2BulkheadRejectingLogins` | critical | `rate(iam_argon2_semaphore_rejected_total[2m]) > 0.5` | yes |
| `SovereignIamPostgresPoolExhaustionRisk` | critical | pool `> 85%` or wait `> 50 ms` | partial (wait missing) |
| `SovereignIamOutboxLagHigh` | warning | `iam_outbox_pending_events > 250` for 2 min | yes |
| `SovereignIamOutboxLagCritical` | critical | `> 1000` for 5 min | yes |
| `SovereignIamWormAnchorStalled` | warning | outbox `> 0` and zero anchors in 15 min | yes |
| `SovereignIamZanzibarCheckLatencySloBurn` | warning | Check p95 `> 2 ms` | no |

There are 11 rules. Load the file into the environment Prometheus. Salus does not embed Prometheus.

## Minimum playbooks

### KAT failed

1. Remove `:8460` and `:8461` from traffic.
2. Check `curl -fsS http://127.0.0.1:8462/metrics | grep iam_pqc_kat_verified`.
3. Compare the image digest with the release artifact.
4. Restore traffic only after `/health` shows `pqc_kat_verified: true`.

### Refresh token reuse

The server already revokes the family when it detects reuse. Without the Prometheus series, use the database:

```sql
SELECT tenant_id, actor_principal_id, client_ip, correlation_id, occurred_at
FROM audit.events
WHERE event_action = 'REFRESH_TOKEN_REUSE_DETECTED'
ORDER BY occurred_at DESC
LIMIT 20;
```

If the event exists and the IP differs, run SCIM offboarding: [scim-provisioning-e-offboarding](../03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md).

### TLS certificate

The `not_after` series is not on current `/metrics`. With TLS on, use preflight and the certificate on disk:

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

Check `iam_worm_anchors_sealed_total` and whether the worker is alive. The source of truth for anchors is `audit.worm_anchors`, not S3. See [worm-hash-chain-e-slh-dsa](../04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md).

### Zanzibar latency

The histogram series is not on current `/metrics`. Measure on Check itself:

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"subject":"user:...","relation":"viewer","object":"folder:..."}' | jq .
```

The JSON returns `latency_micros`. Indexes and `VACUUM` are in the runbook, section 6.8, and in [docs/database-model.md](../database-model.md).
