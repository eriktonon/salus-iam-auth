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

## S3 Object Lock

`.env.example` e `docker-compose.yml` definem `IAM_WORM_S3_ENDPOINT` e `IAM_WORM_BUCKET`. Nenhum arquivo `.rs` lê essas variáveis. A exportação para S3 Object Lock está no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Não configure um bucket e assuma que o worker replica âncoras para lá. A fonte de verdade desta release é o PostgreSQL (`audit.worm_anchors`).

O runbook SRE ainda menciona o bucket em playbooks. Para operação, prevalece este guia e o roadmap.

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
