---
title: "WORM, hash chain e SLH-DSA"
slug: "worm-hash-chain-e-slh-dsa"
sidebar_position: 4
category: "criptografia-pos-quantica"
order: 4
version: "1.1.0"
---

# WORM, hash chain e SLH-DSA

Eventos de segurança entram em `audit.events` com cadeia `SHA3-256`. Triggers PostgreSQL bloqueiam `UPDATE`, `DELETE` e `TRUNCATE`. O `iam-worker` sela lotes Merkle com `Ed25519+ML-DSA-65` e `SLH-DSA-SHAKE-128f` (`17088` bytes de assinatura). O teste `worker_tick_drains_outbox_and_seals_slh_dsa_worm_anchors` cobre o tick do worker.

Leitura e verificação forense: [verificacao-forense-ancoras-worm](verificacao-forense-ancoras-worm.md). Consultas longas: [docs/runbook-sre.md](../runbook-sre.md), seção 7. Modelo: [modelo-postgresql-7-schemas](../02-operacao-e-deploy/modelo-postgresql-7-schemas.md).

## O que persiste hoje

O worker grava âncoras pelo `PgAuditLedgerRepository` em produção. A cada tick (`IAM_OUTBOX_POLL_INTERVAL_MS`, default 500 ms) o worker drena o outbox (`IAM_OUTBOX_BATCH_SIZE`, default 32) e, a cada intervalo `IAM_WORM_ANCHOR_INTERVAL_SECS` (default 60 s), sela lotes de até `IAM_WORM_ANCHOR_BATCH_EVENTS` (default 1000) em `bins/iam-worker/src/main.rs`.

Leitura autenticada:

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/audit/anchors?page=1&limit=20" \
  -H "Authorization: Bearer ${AUDIT_TOKEN}" | jq .
```

O handler exige token híbrido e escopo `iam:audit:read` (ou `iam:admin`). Cada recibo traz `slh_dsa_suite` e `slh_dsa_sig_b64u`.

Métrica: `iam_worm_anchors_sealed_total` em `127.0.0.1:8462/metrics`.

```bash
curl -fsS http://127.0.0.1:8462/metrics | grep iam_worm_anchors_sealed_total
docker compose logs --tail=100 iam-worker
```

## S3 Object Lock e Syslog TLS RFC 5424 (`v1.3.0`)

Na `v1.3.0`, `bins/iam-worker/src/worm_replicator.rs` replica cada âncora `audit.worm_anchors` de forma idempotente para dois sinks externos independentes, persistindo o cursor por `(sink_kind, tenant_id)` em `audit.worm_replication_checkpoints`:

- **S3 Object Lock (`AWS4-HMAC-SHA256`):** Ativo quando `IAM_WORM_S3_ENDPOINT`, `IAM_WORM_BUCKET`, `IAM_WORM_S3_ACCESS_KEY` e `IAM_WORM_S3_SECRET_KEY` estão definidos. Envia `PUT /{bucket}/worm-anchors/{tenant_id}/seq-{last_seq:012}-{anchor_id}.json` com `x-amz-object-lock-mode` (`COMPLIANCE` padrão ou `GOVERNANCE` via `IAM_WORM_OBJECT_LOCK_MODE`), `x-amz-object-lock-retain-until-date` (`IAM_WORM_RETENTION_DAYS`, padrão `365`), `x-amz-checksum-sha256` (Base64) e `x-amz-content-sha256` (Hex).
- **Syslog TLS 1.3 / TCP RFC 5424 (`RFC 6587`):** Ativo quando `IAM_WAZUH_SYSLOG_ENDPOINT` aponta para `tls://host:6514` (com `IAM_WAZUH_SYSLOG_CA_CERT_PATH` opcional sobre `rustls` `X25519MLKEM768`) ou `tcp://host:1514`, emitindo `<134>1 ... WORM_ANCHOR [salusWorm@49300 ...]` com framing octet-counted.

Falhas transitórias aplicam backoff exponencial (`IAM_WORM_RETRY_BASE_MS`) sem regredir o cursor nem interromper a selagem local no PostgreSQL. Guia completo: [docs/ha-pgbouncer-worm-s3-guide.md](../ha-pgbouncer-worm-s3-guide.md).

## Cadeia

Cada evento carrega `chain_seq`, `prev_event_hash` e `event_sha3_256`. O primeiro elo usa `prev_event_hash` de 64 zeros.

```sql
SELECT chain_seq, prev_event_hash, event_sha3_256, event_action, occurred_at
FROM audit.events
WHERE tenant_id = '<tenant-uuid>'
ORDER BY chain_seq ASC
LIMIT 20;
```

A consulta de integridade (runbook 7.1) deve devolver 0 linhas numa cadeia íntegra.

Teste de trigger em homologação:

```sql
BEGIN;
DELETE FROM audit.events WHERE chain_seq = 1;
-- ERROR: WORM_IMMUTABILITY_VIOLATION
ROLLBACK;
```

Roles da `V8`: server e worker fazem `SELECT, INSERT` em `audit.events`. Só o worker faz `INSERT` em `audit.worm_anchors`. Ninguém recebe `UPDATE`/`DELETE` nessas tabelas.

Backup do banco inclui o schema `audit` e `scripts/db-restore.sh` valida os 4 triggers WORM pós-restore. Ver [backup-restore-upgrade-e-rotacao](../02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md).
