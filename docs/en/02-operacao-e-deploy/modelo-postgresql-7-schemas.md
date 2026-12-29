---
title: "PostgreSQL model: 7 schemas and 27 tables"
slug: "modelo-postgresql-7-schemas"
sidebar_position: 6
category: "operacao-e-deploy"
order: 6
version: "1.1.0"
---

# PostgreSQL model: 7 schemas and 27 tables

Salus persists in PostgreSQL 16 on `127.0.0.1:8469`. There are 7 isolated schemas and 27 tables, created by `migrations/V1..V9`. Each migration has a rollback in `migrations/rollback/`. The ER diagram, `EXPLAIN` plans, and long tuning notes are in [docs/database-model.md](../database-model.md). This guide is the operational map: what exists, how to check it, and which roles `V8` creates.

There is no cross-schema FK or `JOIN`. Inside a schema, children reference `(tenant_id, parent_id)`.

## Schemas and tables

| Migration | Schema | Tables / Additions |
| :--- | :--- | :--- |
| `V1__kernel_outbox_and_inbox.sql` | `kernel` | `outbox_events`, `dlq_events`, `inbox_dedup` |
| `V2__tenants_and_signing_keys.sql` | `tenants` | `tenants`, `client_apps`, `signing_keys` |
| `V3__defense_nonces_and_attestations.sql` | `defense` | `consumed_nonces`, `client_device_keys`, `risk_policies` |
| `V4__authn_principals_passkeys_oauth2.sql` | `authn` | `principals`, `passkey_credentials`, `sessions`, `par_requests`, `authorization_codes`, `refresh_tokens`, `revoked_hybrid_jtis` |
| `V5__federation_idps_and_scim.sql` | `federation` | `identity_providers`, `linked_identities`, `scim_tokens`, `scim_groups`, `scim_group_members` |
| `V6__authz_zanzibar_schemas_and_tuples.sql` | `authz` | `authorization_schemas`, `tuples`, `tuple_changelog` |
| `V7__audit_worm_hash_chain.sql` | `audit` | `events`, `worm_anchors` |
| `V8__least_privilege_db_roles.sql` | roles | `sovereign_iam_server_role`, `sovereign_iam_worker_role`, `sovereign_iam_auditor_ro_role` |
| `V9__auth2027_dpop_xwing_and_consent.sql` | `authn` / `tenants` | Table `authn.oidc_consents`, columns `require_dpop` & `first_party_skip_consent`, `dpop_jkt`, `totp_last_used_step`, and X-Wing / RFC 10073 suites |

Count: 3+3+3+8+5+3+2 = 27 tables.

`federation.identity_providers` has `CHECK (auto_merge_by_email = FALSE)`. `audit.events` and `audit.worm_anchors` have trigger `audit.prevent_worm_mutation()` against `UPDATE`, `DELETE` and `TRUNCATE`.

## Check after Compose

The database healthcheck already requires 7 schemas. Confirm on the host:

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

The three `V8` roles are `NOLOGIN NOSUPERUSER`. Compose still connects as `POSTGRES_USER` (`sovereign_iam`). The group roles exist for least-privilege grants; the current process does not switch role in the DSN.

`V8` timeouts:

| Role | `statement_timeout` | extra |
| :--- | :--- | :--- |
| `sovereign_iam_server_role` | `3s` | `idle_in_transaction_session_timeout = 2s` |
| `sovereign_iam_worker_role` | `15s` | idle `5s` |
| `sovereign_iam_auditor_ro_role` | `10s` | `default_transaction_read_only = on` |

The auditor gets `SELECT` on `audit.events`, `audit.worm_anchors` and `tenants.signing_keys`. Server and worker get `SELECT, INSERT` on `audit.events`. Only the worker gets `INSERT` on `audit.worm_anchors`.

## Pools and Compose timeouts

| Process | Pool in code | Compose Postgres |
| :--- | :--- | :--- |
| `iam-server` | `max_connections(20)` in `bins/iam-server/src/main.rs` | `max_connections=60` |
| `iam-worker` | `max_connections(8)` in `bins/iam-worker/src/main.rs` | |
| reserve | | 32 connections |

Compose sets `statement_timeout=5000ms`, `idle_in_transaction_session_timeout=3000ms`, `lock_timeout=1500ms`, `password_encryption=scram-sha-256`.

`IAM_SERVER_DB_MAX_CONNS`, `IAM_WORKER_DB_MAX_CONNS`, `IAM_DB_ACQUIRE_TIMEOUT_MS`, and `IAM_DB_IDLE_TIMEOUT_SECS` are read by `config.rs` in both binaries (defaulting to `20` and `8`). See [Docker Compose installation and environment variables](instalacao-docker-compose-e-variaveis.md).

## Operational queries

Active Phantom sessions for a principal:

```sql
SELECT id, issued_at, expires_at, revoked_at
FROM authn.sessions
WHERE tenant_id = '<tenant-uuid>' AND principal_id = '<principal-uuid>'
ORDER BY issued_at DESC;
```

Outbox queue:

```sql
SELECT status, COUNT(*) FROM kernel.outbox_events GROUP BY status;
```

Recent WORM anchors:

```sql
SELECT id, first_seq, last_seq, merkle_root_sha3_256, anchored_at
FROM audit.worm_anchors
WHERE tenant_id = '<tenant-uuid>'
ORDER BY anchored_at DESC
LIMIT 20;
```

Immutability test (staging, always with `ROLLBACK`):

```sql
BEGIN;
DELETE FROM audit.events WHERE chain_seq = 1;
-- ERROR: WORM_IMMUTABILITY_VIOLATION
ROLLBACK;
```

## Backup and Restore

`scripts/db-backup.sh` dumps the 7 schemas and `scripts/db-restore.sh` runs fail-closed restore asserting all 7 schemas and 4 active WORM triggers. See [Backup, restore, upgrade and rotation](backup-restore-upgrade-e-rotacao.md).
