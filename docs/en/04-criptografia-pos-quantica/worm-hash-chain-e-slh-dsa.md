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

## S3 Object Lock

`.env.example` and `docker-compose.yml` define `IAM_WORM_S3_ENDPOINT` and `IAM_WORM_BUCKET`. No `.rs` file reads those variables. S3 Object Lock export is on the [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Do not configure a bucket and assume the worker replicates anchors there. The source of truth in this release is PostgreSQL (`audit.worm_anchors`).

The SRE runbook still mentions the bucket in playbooks. For operations, this guide and the roadmap win.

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
