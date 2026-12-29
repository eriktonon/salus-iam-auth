---
title: "Backup, restore, upgrade and rotation"
slug: "backup-restore-upgrade-e-rotacao"
sidebar_position: 3
category: "operacao-e-deploy"
order: 3
version: "1.1.0"
---

# Backup, restore, upgrade and rotation

This guide covers `scripts/db-backup.sh`, fail-closed disaster recovery with `scripts/db-restore.sh`, stack upgrades, and per-tenant signing key rotation in `v1.1.0`. Online re-wrapping of `IAM_PQC_MASTER_SEED_HEX` remains on the [roadmap](roadmap-limites-e-features.md).

The long runbook stays in [docs/runbook-sre.md](../runbook-sre.md).

## Backup with `scripts/db-backup.sh`

The script requires `DATABASE_URL` or `PGHOST`, applies `umask 077`, dumps the 7 schemas (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`) in custom format (`--compress=6`), writes plain DDL, writes SHA-256 manifests and validates the TOC with `pg_restore --list`.

```bash
set -a && . ./.env && set +a
export DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer"

./scripts/db-backup.sh --tag pre-upgrade
./scripts/db-backup.sh --verify-only ./backups/sovereign-iam-pre-upgrade-<TIMESTAMP>.dump
./scripts/db-backup.sh --out-dir /var/backups/salus --tag nightly
```

Typical output in `./backups/`:

- `sovereign-iam-<tag>-<UTC>.dump`
- `sovereign-iam-<tag>-<UTC>.schema.sql`
- `.sha256` files and `.manifest.sha256`

`--verify-only` checks the file and the `.sha256`. It does not reconnect to the database and does not restore data.

Missing `pg_dump` on PATH exits `127`. Missing `DATABASE_URL` and `PGHOST` exits `1`.

Keep the `.dump`, `.schema.sql` and `.sha256` files off the host. Without `IAM_PQC_MASTER_SEED_HEX` (or the equivalent Vault material) sealed keys in the dump cannot be opened.

## Fail-closed restore with `scripts/db-restore.sh`

In `v1.1.0`, `scripts/db-restore.sh` validates `SHA-256` checksum manifests and `pg_restore --list` TOC readability before opening any database connection, takes an automatic pre-restore safety snapshot, runs `pg_restore --clean --if-exists --no-owner --single-transaction` (filtering `SET transaction_timeout` emitted by `pg_restore 17+` clients against PostgreSQL 16), re-applies `V8` least-privilege role grants, and asserts all **7 schemas** and **4 active WORM triggers** post-restore:

```bash
DUMP_PATH="./backups/sovereign-iam-pre-upgrade-<TIMESTAMP>.dump"

# 1. Non-destructive offline verification (SHA-256 manifest + pg_restore TOC)
./scripts/db-restore.sh --verify-only --dump-file "${DUMP_PATH}"

# 2. Transactional fail-closed restore (requires --confirm-destructive-restore)
docker compose stop iam-server iam-worker
./scripts/db-restore.sh \
  --dump-file "${DUMP_PATH}" \
  --target-db-url "${DATABASE_URL}" \
  --confirm-destructive-restore
docker compose start iam-server iam-worker

curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
```

Rollback of a specific migration uses SQL in `migrations/rollback/` (from `V9` down to `V1`):

```bash
psql "${DATABASE_URL}" --single-transaction -v ON_ERROR_STOP=1 \
  -f migrations/rollback/V9__rollback.sql
```

Apply rollback from newest to oldest. Do not mix a partial rollback with a full restore without a prior snapshot.

## Stack upgrade

```bash
./deploy/preflight-check.sh --upgrade
./scripts/db-backup.sh --tag "pre-upgrade-$(date -u +%Y%m%d)"
docker compose pull || docker compose build --pull
docker compose up -d --no-deps iam-server iam-worker
curl -fsS http://127.0.0.1:8462/metrics | grep iam_pqc_kat_verified
curl -fsS http://127.0.0.1:8460/health | jq .
```

`--upgrade` accepts ports `:8460..8469` already bound by the same stack. Volume `sovereign_iam_pgdata` stays. New files in `migrations/` run at initdb only on an empty volume. On an already initialized volume, apply new SQL explicitly after the snapshot.

Ordered stop: `docker compose stop -t 30 iam-server iam-worker`, then `docker compose stop -t 30 sovereign-iam-db`.

## Tenant key rotation

`POST /api/v1/tenants/{tenant_id}/keys:rotate` exists and has an e2e test in `bins/iam-server/tests/e2e_story2_oauth21_and_rfc8693.rs`. The call requires a control-plane Bearer (`sovereign-iam-api`) with scope `keys:rotate` or `iam:admin`. An S2S token with another audience gets `401`.

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/keys:rotate" \
  -H "Authorization: Bearer ${CONTROL_PLANE_HYBRID_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" | jq .
```

The response includes `new_active_key_id` and `retiring_key_id`. The previous key becomes `retiring`. Classic and PQC JWKS publish `active` and `retiring` during the grace window.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq '.keys[] | {kid, alg}'
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq '.keys[] | {kid, alg}'
```

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Wrong audience or missing token |
| `403` | `FORBIDDEN` | Missing `keys:rotate` and `iam:admin` |
| `404` | `NOT_FOUND` | Unknown tenant |

On the local HTTP template use `http://127.0.0.1:8460`. With TLS on, use `https://iam.example.internal:8460`.

## Vault token and TLS certificate rotation

1. Issue a new ephemeral token in HTTP KV v2.
2. Update `IAM_VAULT_TOKEN` in `.env`.
3. Recreate `iam-server` and `iam-worker`: `docker compose up -d --force-recreate --no-deps iam-server iam-worker`.
4. Confirm `/ready` with `vault_ok: true`.

A certificate with less than 7 days of validity blocks preflight when TLS is on. File procedure: [PQC TLS, preflight and probes](tls-pqc-preflight-e-probes.md).

## What this release does not rotate

There is no endpoint or script to rotate `IAM_PQC_MASTER_SEED_HEX` and reencrypt envelopes. Changing the seed in `.env` without a reencrypt procedure leaves old material unreadable. That item is on the roadmap.
