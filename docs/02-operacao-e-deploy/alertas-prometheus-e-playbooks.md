---
title: "Alertas Prometheus e playbooks"
slug: "alertas-prometheus-e-playbooks"
sidebar_position: 5
category: "operacao-e-deploy"
order: 5
version: "1.1.0"
---

# Alertas Prometheus e playbooks

O scrape alvo é `127.0.0.1:8462/metrics`. As 11 regras versionadas estão em [deploy/prometheus-alerts.yml](../../deploy/prometheus-alerts.yml). Os playbooks longos estão em [docs/runbook-sre.md](../runbook-sre.md), seção 6. Na `v1.1.0`, `PrometheusMetricsRegistry::render_prometheus_text` exporta **todas** as séries exigidas pelas 11 regras de alerta.

## Métricas exportadas em `:8462/metrics`

```bash
curl -fsS http://127.0.0.1:8462/metrics
```

| Série | Tipo | Uso |
| :--- | :--- | :--- |
| `iam_pqc_kat_verified` | gauge | `1` se os KATs determinísticos de boot passaram |
| `iam_db_pool_connections_active` | gauge | conexões ativas do pool SQLx |
| `iam_db_pool_connections_idle` | gauge | conexões ociosas do pool SQLx |
| `iam_db_pool_connections_wait_ms` | gauge | tempo de espera de aquisição no pool PostgreSQL |
| `iam_argon2_semaphore_available` | gauge | slots Argon2id livres |
| `iam_argon2_semaphore_rejected_total` | counter | rejeições `429` por espera `> 250 ms` |
| `iam_bot_defense_decisions_total{verdict}` | counter | `allow`, `elevate`, `block` |
| `iam_refresh_token_reuse_detected_total` | counter | total de eventos de reuso single-use de refresh token (`family_id` kill) |
| `iam_security_events_total{event="REFRESH_TOKEN_REUSE_DETECTED"}` | counter | contador rotulado de eventos críticos de segurança |
| `iam_tls_certificate_not_after_timestamp_seconds` | gauge | timestamp Unix `not_after` do certificado X.509 ativo (`0` se `IAM_TLS_ENABLED=false`) |
| `iam_authz_zookie_lag` | gauge | atraso de consistência Zookie |
| `iam_outbox_pending_events` | gauge | fila pendente em `kernel.outbox_events` |
| `iam_worm_anchors_sealed_total` | counter | lotes `SLH-DSA` WORM selados em `audit.worm_anchors` |
| `iam_authz_check_duration_seconds_{bucket,sum,count}{path="check"}` | histogram | latência sub-milissegundo do Zanzibar Check (`le="0.00025" .. "0.1"`, `+Inf`) |

## Regras em `prometheus-alerts.yml`

| Alerta | Severidade | Expressão (resumo) | Série ativa em `/metrics`? |
| :--- | :--- | :--- | :--- |
| `SovereignIamPqcKatVerificationFailed` | critical | `iam_pqc_kat_verified < 1` | sim |
| `SovereignIamRefreshTokenReuseAttackDetected` | critical | `increase(iam_refresh_token_reuse_detected_total[5m]) > 0` | sim |
| `SovereignIamTlsCertificateExpiringSoon` | warning | validade `< 21` dias (`iam_tls_certificate_not_after_timestamp_seconds`) | sim (quando TLS ativo) |
| `SovereignIamTlsCertificateExpiryCritical` | critical | validade `< 7` dias (`iam_tls_certificate_not_after_timestamp_seconds`) | sim (quando TLS ativo) |
| `SovereignIamArgon2BulkheadSaturated` | warning | `iam_argon2_semaphore_available == 0` por 1 min | sim |
| `SovereignIamArgon2BulkheadRejectingLogins` | critical | `rate(iam_argon2_semaphore_rejected_total[2m]) > 0.5` | sim |
| `SovereignIamPostgresPoolExhaustionRisk` | critical | pool `> 85%` ou `iam_db_pool_connections_wait_ms > 50` | sim |
| `SovereignIamOutboxLagHigh` | warning | `iam_outbox_pending_events > 250` por 2 min | sim |
| `SovereignIamOutboxLagCritical` | critical | `> 1000` por 5 min | sim |
| `SovereignIamWormAnchorStalled` | warning | outbox `> 0` e zero âncoras em 15 min | sim |
| `SovereignIamZanzibarCheckLatencySloBurn` | warning | p95 `iam_authz_check_duration_seconds_bucket` `> 2 ms` | sim |

São 11 regras. Carregue o arquivo no Prometheus do ambiente. O Salus não embute Prometheus.

## Playbooks mínimos

### KAT falhou

1. Tire `:8460` e `:8461` do tráfego.
2. Confira `curl -fsS http://127.0.0.1:8462/metrics | grep iam_pqc_kat_verified`.
3. Compare o digest da imagem com o artefato de release.
4. Recoloque só depois de `/health` com `pqc_kat_verified: true`.

### Reuse de refresh token

O servidor incrementa `iam_refresh_token_reuse_detected_total` e revoga atomicamente a família quando detecta reuse. Consulte os detalhes forenses no banco:

```sql
SELECT tenant_id, actor_principal_id, client_ip, correlation_id, occurred_at
FROM audit.events
WHERE event_action = 'REFRESH_TOKEN_REUSE_DETECTED'
ORDER BY occurred_at DESC
LIMIT 20;
```

Se o evento existir e o IP divergir, execute offboarding SCIM: [scim-provisioning-e-offboarding](../03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md).

### Certificado TLS

Com TLS ligado, monitore `iam_tls_certificate_not_after_timestamp_seconds` e valide em disco com o preflight:

```bash
openssl x509 -in ./certs/iam-server.crt -noout -enddate
./deploy/preflight-check.sh --upgrade
```

Código `74` indica validade menor que 7 dias.

### Argon2id saturado

```bash
curl -fsS http://127.0.0.1:8462/metrics | grep iam_argon2
curl -fsS http://127.0.0.1:8462/metrics | grep iam_bot_defense
```

Login que espera mais de 250 ms recebe `429 RATE_LIMITED` com `Retry-After: 2`. Inspecione stuffing via BotDefense. Não aumente slots além do teto de 512 MiB sem rever o limite de 768 MiB do container.

### Pool PostgreSQL

```sql
SELECT pid, usename, state, wait_event_type, now() - query_start AS duration, left(query, 140)
FROM pg_stat_activity
WHERE datname = 'sovereign_iam' AND state <> 'idle'
ORDER BY duration DESC;
```

Caps no código: server 20, worker 8, Postgres 60.

### Outbox atrasado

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

### Âncora WORM parada

Confira `iam_worm_anchors_sealed_total` e se o worker está vivo. A fonte de verdade da âncora é `audit.worm_anchors`, não S3. Ver [worm-hash-chain-e-slh-dsa](../04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md).

### Latência Zanzibar

Monitore `histogram_quantile(0.95, rate(iam_authz_check_duration_seconds_bucket[5m]))` e meça diretamente no Check:

```bash
# o JSON devolve latency_micros
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"subject":"user:...","relation":"viewer","object":"folder:..."}' | jq .
```

Índices e `VACUUM` estão no runbook, seção 6.8, e em [docs/database-model.md](../database-model.md).
