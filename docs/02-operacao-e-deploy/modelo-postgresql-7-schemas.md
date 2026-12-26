---
title: "Modelo PostgreSQL: 7 schemas e 27 tabelas"
slug: "modelo-postgresql-7-schemas"
sidebar_position: 6
category: "operacao-e-deploy"
order: 6
version: "1.1.0"
---

# Modelo PostgreSQL: 7 schemas e 27 tabelas

O Salus persiste em PostgreSQL 16 na porta `127.0.0.1:8469`. Há 7 schemas isolados e 27 tabelas, criados por `migrations/V1..V9`. Cada migration tem rollback em `migrations/rollback/`. O diagrama ER, planos `EXPLAIN` e tuning longo estão em [docs/database-model.md](../database-model.md). Este guia é o mapa operacional: o que existe, como conferir, e quais roles a `V8` cria.

Não há FK nem `JOIN` entre schemas. Dentro de um schema, filhos referenciam `(tenant_id, parent_id)`.

## Schemas e tabelas

| Migration | Schema | Tabelas / Evoluções |
| :--- | :--- | :--- |
| `V1__kernel_outbox_and_inbox.sql` | `kernel` | `outbox_events`, `dlq_events`, `inbox_dedup` |
| `V2__tenants_and_signing_keys.sql` | `tenants` | `tenants`, `client_apps`, `signing_keys` |
| `V3__defense_nonces_and_attestations.sql` | `defense` | `consumed_nonces`, `client_device_keys`, `risk_policies` |
| `V4__authn_principals_passkeys_oauth2.sql` | `authn` | `principals`, `passkey_credentials`, `sessions`, `par_requests`, `authorization_codes`, `refresh_tokens`, `revoked_hybrid_jtis` |
| `V5__federation_idps_and_scim.sql` | `federation` | `identity_providers`, `linked_identities`, `scim_tokens`, `scim_groups`, `scim_group_members` |
| `V6__authz_zanzibar_schemas_and_tuples.sql` | `authz` | `authorization_schemas`, `tuples`, `tuple_changelog` |
| `V7__audit_worm_hash_chain.sql` | `audit` | `events`, `worm_anchors` |
| `V8__least_privilege_db_roles.sql` | roles | `sovereign_iam_server_role`, `sovereign_iam_worker_role`, `sovereign_iam_auditor_ro_role` |
| `V9__auth2027_dpop_xwing_and_consent.sql` | `authn` / `tenants` | Tabela `authn.oidc_consents`, colunas `require_dpop` e `first_party_skip_consent`, `dpop_jkt`, `totp_last_used_step` e suítes X-Wing / RFC 10073 |

Contagem: 3+3+3+8+5+3+2 = 27 tabelas.

`federation.identity_providers` tem `CHECK (auto_merge_by_email = FALSE)`. `audit.events` e `audit.worm_anchors` têm trigger `audit.prevent_worm_mutation()` contra `UPDATE`, `DELETE` e `TRUNCATE`.

## Conferir depois do Compose

O healthcheck do banco já exige 7 schemas. Confirme no host:

```bash
set -a && . ./.env && set +a
PGPASSWORD="${POSTGRES_PASSWORD}" psql -h 127.0.0.1 -p 8469 -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -c \
  "SELECT schema_name FROM information_schema.schemata
   WHERE schema_name IN ('kernel','tenants','defense','authn','federation','authz','audit')
   ORDER BY 1;"
```

```sql
SELECT table_schema, COUNT(*) AS tables
FROM information_schema.tables
WHERE table_schema IN ('kernel','tenants','defense','authn','federation','authz','audit')
  AND table_type = 'BASE TABLE'
GROUP BY table_schema
ORDER BY table_schema;
```

```sql
SELECT rolname, rolcanlogin, rolsuper
FROM pg_roles
WHERE rolname LIKE 'sovereign_iam_%'
ORDER BY 1;
```

As três roles da `V8` são `NOLOGIN NOSUPERUSER`. O Compose ainda conecta com `POSTGRES_USER` (`sovereign_iam`). As roles de grupo existem para grant least-privilege; o processo atual não troca de role no DSN.

Timeouts da `V8`:

| Role | `statement_timeout` | extra |
| :--- | :--- | :--- |
| `sovereign_iam_server_role` | `3s` | `idle_in_transaction_session_timeout = 2s` |
| `sovereign_iam_worker_role` | `15s` | idle `5s` |
| `sovereign_iam_auditor_ro_role` | `10s` | `default_transaction_read_only = on` |

Auditor recebe `SELECT` em `audit.events`, `audit.worm_anchors` e `tenants.signing_keys`. Server e worker recebem `SELECT, INSERT` em `audit.events`. Só o worker recebe `INSERT` em `audit.worm_anchors`.

## Pools e timeouts do Compose

| Processo | Pool no código | Postgres Compose |
| :--- | :--- | :--- |
| `iam-server` | `max_connections(20)` em `bins/iam-server/src/main.rs` | `max_connections=60` |
| `iam-worker` | `max_connections(8)` em `bins/iam-worker/src/main.rs` | |
| reserva | | 32 conexões |

O Compose define `statement_timeout=5000ms`, `idle_in_transaction_session_timeout=3000ms`, `lock_timeout=1500ms`, `password_encryption=scram-sha-256`.

As variáveis `IAM_SERVER_DB_MAX_CONNS`, `IAM_WORKER_DB_MAX_CONNS`, `IAM_DB_ACQUIRE_TIMEOUT_MS` e `IAM_DB_IDLE_TIMEOUT_SECS` são lidas por `config.rs` em ambos os binários (`20` e `8` por padrão). Ver [instalacao-docker-compose-e-variaveis](instalacao-docker-compose-e-variaveis.md).

## Consultas operacionais

Sessões Phantom ativas de um principal:

```sql
SELECT id, issued_at, expires_at, revoked_at
FROM authn.sessions
WHERE tenant_id = '<tenant-uuid>' AND principal_id = '<principal-uuid>'
ORDER BY issued_at DESC;
```

Fila outbox:

```sql
SELECT status, COUNT(*) FROM kernel.outbox_events GROUP BY status;
```

Âncoras WORM recentes:

```sql
SELECT id, first_seq, last_seq, merkle_root_sha3_256, anchored_at
FROM audit.worm_anchors
WHERE tenant_id = '<tenant-uuid>'
ORDER BY anchored_at DESC
LIMIT 20;
```

Teste de imutabilidade (homologação, sempre com `ROLLBACK`):

```sql
BEGIN;
DELETE FROM audit.events WHERE chain_seq = 1;
-- ERROR: WORM_IMMUTABILITY_VIOLATION
ROLLBACK;
```

## Backup e Restore

`scripts/db-backup.sh` dumpa os 7 schemas e `scripts/db-restore.sh` executa restore fail-closed com validação dos 7 schemas e 4 triggers WORM. Ver [backup-restore-upgrade-e-rotacao](backup-restore-upgrade-e-rotacao.md).
