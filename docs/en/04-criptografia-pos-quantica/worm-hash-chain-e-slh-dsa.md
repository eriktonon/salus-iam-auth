---
title: "WORM, hash chain and SLH-DSA"
slug: "worm-hash-chain-e-slh-dsa"
sidebar_position: 4
category: "criptografia-pos-quantica"
order: 4
version: "1.1.0"
---

# WORM, hash chain and SLH-DSA

Security events enter `audit.events` with a `SHA3-256` chain. PostgreSQL triggers block `UPDATE`, `DELETE` and `TRUNCATE`. `iam-worker` seals Merkle batches with `Ed25519+ML-DSA-65` and `SLH-DSA-SHAKE-128f` (`17088` signature bytes). Test `worker_tick_drains_outbox_and_seals_slh_dsa_worm_anchors` covers the worker tick.

Read and forensic verification: [Forensic verification of WORM anchors](verificacao-forense-ancoras-worm.md). Long queries: [docs/runbook-sre.md](../runbook-sre.md), section 7. Model: [PostgreSQL model: 7 schemas and 27 tables](../02-operacao-e-deploy/modelo-postgresql-7-schemas.md).

## What persists today

The worker writes anchors through `PgAuditLedgerRepository` in production. On every tick (`IAM_OUTBOX_POLL_INTERVAL_MS`, default 500 ms) the worker drains the outbox (`IAM_OUTBOX_BATCH_SIZE`, default 32), and on every `IAM_WORM_ANCHOR_INTERVAL_SECS` interval (default 60 s) it seals batches of up to `IAM_WORM_ANCHOR_BATCH_EVENTS` (default 1000) in `bins/iam-worker/src/main.rs`.

Authenticated read:

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/audit/anchors?page=1&limit=20" \
  -H "Authorization: Bearer ${AUDIT_TOKEN}" | jq .
```

The handler requires a hybrid token plus `iam:audit:read` (or `iam:admin`). Each receipt carries `slh_dsa_suite` and `slh_dsa_sig_b64u`.

Metric: `iam_worm_anchors_sealed_total` on `127.0.0.1:8462/metrics`.

```bash
curl -fsS http://127.0.0.1:8462/metrics | grep iam_worm_anchors_sealed_total
docker compose logs --tail=100 iam-worker
```

## S3 Object Lock and TLS RFC 5424 Syslog (`v1.3.0`)

In `v1.3.0`, `bins/iam-worker/src/worm_replicator.rs` streams every `audit.worm_anchors` receipt idempotently to two independent external sinks, persisting per-`(sink_kind, tenant_id)` watermarks in `audit.worm_replication_checkpoints`:

- **S3 Object Lock (`AWS4-HMAC-SHA256`):** Enabled when `IAM_WORM_S3_ENDPOINT`, `IAM_WORM_BUCKET`, `IAM_WORM_S3_ACCESS_KEY`, and `IAM_WORM_S3_SECRET_KEY` are configured. Issues `PUT /{bucket}/worm-anchors/{tenant_id}/seq-{last_seq:012}-{anchor_id}.json` with `x-amz-object-lock-mode` (`COMPLIANCE` default or `GOVERNANCE` via `IAM_WORM_OBJECT_LOCK_MODE`), `x-amz-object-lock-retain-until-date` (`IAM_WORM_RETENTION_DAYS`, default `365`), `x-amz-checksum-sha256` (Base64), and `x-amz-content-sha256` (Hex).
- **TLS 1.3 / TCP RFC 5424 Syslog (`RFC 6587`):** Enabled when `IAM_WAZUH_SYSLOG_ENDPOINT` targets `tls://host:6514` (with optional `IAM_WAZUH_SYSLOG_CA_CERT_PATH` over `rustls` `X25519MLKEM768`) or `tcp://host:1514`, emitting `<134>1 ... WORM_ANCHOR [salusWorm@49300 ...]` with octet-counted framing.

Transient network or HTTP `5xx` errors trigger exponential backoff (`IAM_WORM_RETRY_BASE_MS`) without losing the cursor or stalling local PostgreSQL WORM sealing. Full recipe: [docs/en/ha-pgbouncer-worm-s3-guide.md](../ha-pgbouncer-worm-s3-guide.md).

## Chain

Each event carries `chain_seq`, `prev_event_hash` and `event_sha3_256`. The first link uses a 64-zero `prev_event_hash`.

```sql
SELECT chain_seq, prev_event_hash, event_sha3_256, event_action, occurred_at
FROM audit.events
WHERE tenant_id = '<tenant-uuid>'
ORDER BY chain_seq ASC
LIMIT 20;
```

The integrity query (runbook 7.1) must return 0 rows on an intact chain.

Trigger test in staging:

```sql
BEGIN;
DELETE FROM audit.events WHERE chain_seq = 1;
-- ERROR: WORM_IMMUTABILITY_VIOLATION
ROLLBACK;
```

`V8` roles: server and worker get `SELECT, INSERT` on `audit.events`. Only the worker gets `INSERT` on `audit.worm_anchors`. Nobody gets `UPDATE`/`DELETE` on those tables.

Database backup includes schema `audit` and `scripts/db-restore.sh` asserts all 4 active WORM triggers post-restore. See [Backup, restore, upgrade and rotation](../02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md).
