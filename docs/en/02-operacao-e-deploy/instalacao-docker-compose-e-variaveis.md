---
title: "Docker Compose installation and environment variables"
slug: "instalacao-docker-compose-e-variaveis"
sidebar_position: 1
category: "operacao-e-deploy"
order: 1
version: "1.1.0"
---

# Docker Compose installation and environment variables

This guide starts the enterprise stack in [docker-compose.yml](../../../docker-compose.yml) (for `< 60 s` standalone evaluation without an external Vault using `IAM_VAULT_MODE=local_sealed_file`, see [60-Second Quickstart with salus-cli, Local Sealed Vault and Hosted Login](quickstart-60s-salus-cli-e-hosted-login.md)). The local template uses HTTP on `:8460` because `.env.example` sets `IAM_TLS_ENABLED=false`. Kubernetes manifests and systemd units are not in this repository. See [roadmap](roadmap-limites-e-features.md).

Prerequisites and bootstrap also live in [README.md](../../../README.md). Day-2: [docs/runbook-sre.md](../runbook-sre.md). Container hardening: [Container hardening, preflight and Dockerfile](hardening-container-preflight-e-dockerfile.md).

## Prerequisites

- Linux with `MemAvailable >= 2560 MiB`. A zero-swap host needs `MemTotal >= 16000 MiB`, unless `MIN_ZEROSWAP_TOTAL_RAM_MIB` is overridden.
- Docker Engine `27+` and Compose v2.
- `openssl`, `curl`, `jq`. Host `pg_dump` and `pg_restore` for `scripts/db-backup.sh`.
- Ports `:8460..8469` free.

Compose memory caps: PostgreSQL `1024 MiB`, `iam-server` `768 MiB`, `iam-worker` `256 MiB`.

## 1. Copy the template and inject secrets

```bash
cp .env.example .env

PG_PASS="$(openssl rand -hex 32)"
VAULT_TOK="$(openssl rand -hex 32)"
PQC_SEED="$(openssl rand -hex 64)"
BOOT_TOK="$(openssl rand -hex 32)"
BOT_HMAC="$(openssl rand -hex 32)"

sed -i \
  -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" \
  -e "s|^IAM_VAULT_ROLE_ID=.*|IAM_VAULT_ROLE_ID=local-dev-approle|" \
  -e "s|^IAM_VAULT_TOKEN=.*|IAM_VAULT_TOKEN=${VAULT_TOK}|" \
  -e "s|^IAM_PQC_MASTER_SEED_HEX=.*|IAM_PQC_MASTER_SEED_HEX=${PQC_SEED}|" \
  -e "s|^IAM_BOOTSTRAP_SETUP_TOKEN=.*|IAM_BOOTSTRAP_SETUP_TOKEN=${BOOT_TOK}|" \
  -e "s|^IAM_BOT_DEFENSE_HMAC_SECRET=.*|IAM_BOT_DEFENSE_HMAC_SECRET=${BOT_HMAC}|" \
  .env

chmod 0600 .env
```

`docker-compose.yml` aborts if `POSTGRES_PASSWORD`, `IAM_PQC_MASTER_SEED_HEX`, `IAM_BOOTSTRAP_SETUP_TOKEN`, or `IAM_BOT_DEFENSE_HMAC_SECRET` is empty (`${VAR:?}`); `IAM_VAULT_TOKEN` is required when `IAM_VAULT_MODE=http_kv_v2` and optional when `IAM_VAULT_MODE=local_sealed_file`. `deploy/preflight-check.sh` blocks leftover `CHANGE_ME_*` with code `73`.

`IAM_PQC_MASTER_SEED_HEX` needs at least 64 bytes (128 hex chars). `IAM_BOT_DEFENSE_HMAC_SECRET` needs at least 32 bytes, or 64 hex chars.

## 2. Runtime Configuration Variables (`iam-server` and `iam-worker`)

These variables are read directly by `bins/iam-server/src/config.rs` and `bins/iam-worker/src/config.rs`:

| Variable | Template / Default | Process effect |
| :--- | :--- | :--- |
| `IAM_ENV` | `production` | `production`/`prod` enforces `DATABASE_URL`, master seed, HMAC, and bootstrap token (`quickstart` defaults to `local_sealed_file`) |
| `IAM_VAULT_MODE` / `IAM_LOCAL_VAULT_DIR` | `http_kv_v2` / `/tmp/salus-sealed-vault` | `http_kv_v2` (`HttpKvVaultAdapter` against Vault/OpenBao KV v2) or `local_sealed_file` (`0700`/`0600` standalone `LocalSealedVaultAdapter` under `ENVELOPE_VERSION_V2`) |
| `IAM_VAULT_URL` / `IAM_VAULT_TOKEN` / `IAM_VAULT_KEK_MOUNT` / `IAM_VAULT_CA_CERT_PATH` / `IAM_VAULT_TIMEOUT_MS` | vault URL / `1500` ms | HTTP KV v2 Vault endpoint and timeout (required when `IAM_VAULT_MODE=http_kv_v2`) |
| `IAM_TLS_ENABLED` / `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH` | `false` / in-container paths | `false` serves HTTP on `:8460` and `:8461`. `true` activates TLS 1.3 `X25519MLKEM768` |
| `IAM_ISSUER_BASE_URL` | `https://localhost:8460` | Emitted in `iss`, Discovery, and enables cookie `Secure` flag when starting with `https://` |
| `IAM_HTTPS_BIND_ADDR` / `IAM_GRPC_BIND_ADDR` / `IAM_METRICS_BIND_ADDR` | `0.0.0.0:8460`, `0.0.0.0:8461`, `0.0.0.0:8462` | Internal binds. On the host, `:8462` and `:8469` bind strictly to `127.0.0.1` |
| `DATABASE_URL` / `IAM_DATABASE_URL` | built by Compose | PostgreSQL 16 connection string |
| `IAM_SERVER_DB_MAX_CONNS` / `IAM_SERVER_DB_MIN_CONNS` | `20` / `2` | `PgPoolOptions` connection limits on `iam-server` (`1..=100`) |
| `IAM_WORKER_DB_MAX_CONNS` / `IAM_WORKER_DB_MIN_CONNS` | `8` / `1` | `PgPoolOptions` connection limits on `iam-worker` (`1..=32`) |
| `IAM_DB_ACQUIRE_TIMEOUT_MS` / `IAM_DB_IDLE_TIMEOUT_SECS` | `1500` / `300` | SQLx pool acquire and idle timeouts |
| `IAM_ARGON2_MAX_CONCURRENT` / `IAM_ARGON2_ACQUIRE_TIMEOUT_MS` | `8` / `250` | Argon2id semaphore bulkhead (queue wait `> 250 ms` returns `429 RATE_LIMITED`) |
| `IAM_ARGON2_MEMORY_KIB` / `IAM_ARGON2_ITERATIONS` / `IAM_ARGON2_PARALLELISM` | `65536` / `3` / `1` | Argon2id parameters (`19456..=65536 KiB`, `512 MiB` ceiling across 8 slots) |
| `IAM_PQC_MASTER_SEED_HEX` / `IAM_PQC_MASTER_SEED_FILE` | placeholder (`>= 128` hex) | Master seed for deterministic KEK and `SLH-DSA` WORM key derivation |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | placeholder | Authorizes `POST /api/v1/bootstrap` (`X-Bootstrap-Token`) |
| `IAM_BOT_DEFENSE_HMAC_SECRET` / `IAM_BOT_TIER0_RPS_LIMIT` / `IAM_BOT_TIER2_TIMEOUT_MS` | placeholder / `30` / `1500` | HMAC key, Tier-0 RPS ceiling, and Tier-2 outbound verifier timeout |
| `IAM_LAN_ALLOWLIST_CIDR` | `10.20.30.0/24` | Subnets allowed by `SovereignLanClient` |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | `false` / `127.0.0.1/32,::1/128` | Parses `X-Forwarded-For` / `X-Real-Ip` only when peer matches `IAM_TRUSTED_PROXIES` |
| `IAM_CONTROL_PLANE_AUDIENCE` | `sovereign-iam-api` | Audience required on administrative control-plane endpoints |
| `IAM_WEBAUTHN_RP_ID` / `IAM_WEBAUTHN_ORIGIN` | `localhost` / `https://localhost:8460` | Relying Party ID and Origin validated during WebAuthn Passkey ceremonies |
| `IAM_OUTBOX_POLL_INTERVAL_MS` / `IAM_OUTBOX_BATCH_SIZE` | `500` / `32` | `iam-worker` Transactional Outbox poll interval and batch size |
| `IAM_WORM_ANCHOR_INTERVAL_SECS` / `IAM_WORM_ANCHOR_BATCH_EVENTS` | `60` / `1000` | Cadence and maximum batch size for `SLH-DSA-SHAKE-128f` WORM anchors in `iam-worker` |
| `IAM_WORKER_HEALTH_PORT` | `8462` | Internal HTTP probe bind port for `iam-worker` |

Template `.env.example` sets `IAM_VAULT_URL=https://10.20.30.10:8200`. Point it at your environment's vault (or switch to `IAM_VAULT_MODE=local_sealed_file` for standalone single-host deployments).

## 3. Declarative Preflight Constants and Roadmap-Reserved Variables

Only six keys in `.env.example` act as declarative preflight guards or reserved roadmap placeholders:

| Variable | Behavior in `v1.1.0` |
| :--- | :--- |
| `IAM_PQC_STRICT_KAT` | Deterministic `SHA3-256` KATs (`verify_nist_kats()`) always execute fail-closed at startup before socket bind. |
| `IAM_TLS_HYBRID_GROUP` / `IAM_TLS_MIN_VERSION` | Checked by `deploy/preflight-check.sh`; the `rustls` provider enforces TLS 1.3 and prioritizes `X25519MLKEM768` in code. |
| `IAM_WORM_S3_ENDPOINT` / `IAM_WORM_BUCKET` / `IAM_WAZUH_SYSLOG_ENDPOINT` | Reserved for external replication (roadmap); WORM anchors persist in PostgreSQL `audit.worm_anchors`. |

Full inventory of open limits: [roadmap](roadmap-limites-e-features.md).

## 4. Preflight and start

```bash
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d --build
docker compose ps
```

Block codes: `71` RAM, `72` port, `73` leftover `CHANGE_ME_*`, `74` invalid TLS with `IAM_TLS_ENABLED=true`. Detail: [PQC TLS, preflight and probes](tls-pqc-preflight-e-probes.md).

The database healthcheck requires 7 schemas. The server healthcheck requires `"pqc_kat_verified": true` and `"status": "ok"`.

## 5. Probes on the HTTP template

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
curl -fsS http://127.0.0.1:8462/metrics | head
```

`/health` needs `"status":"ok"` and `"pqc_kat_verified": true`. `/ready` needs KAT, PostgreSQL and Vault. An unreachable vault fails `/ready` even when `/health` is ok.

Do not use `https://` against the local template. The HTTP listener answers `wrong version number` to a TLS handshake.

## 6. Bootstrap and Discovery

The slug is `tenant_slug` in bootstrap. The example uses `acme-root`. Discovery answers only for a slug that already exists.

```bash
set -a && . ./.env && set +a

ADMIN_PASS="$(openssl rand -base64 24)"
curl -fsS -X POST http://127.0.0.1:8460/api/v1/bootstrap \
  -H "Content-Type: application/json" \
  -H "X-Bootstrap-Token: ${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  -d "{
    \"org_name\": \"Acme Security\",
    \"tenant_slug\": \"acme-root\",
    \"admin_email\": \"admin@example.internal\",
    \"admin_password\": \"${ADMIN_PASS}\",
    \"admin_display_name\": \"Platform Administrator\"
  }" | jq .

curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/openid-configuration | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/jwks.json | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/pqc-jwks.json | jq .
```

Login requires BotDefense. Flow: [Phantom login, Argon2id and sessions](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Missing `X-Bootstrap-Token` |
| `403` | `FORBIDDEN` | Token differs from `IAM_BOOTSTRAP_SETUP_TOKEN` |
| `400` | `VALIDATION_ERROR` | Slug outside `^[a-z0-9][a-z0-9-]{1,62}$` |
| `409` | `CONFLICT` | Slug already exists |

## 7. Initial snapshot

```bash
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag initial-bootstrap
```

Restore: [Backup, restore, upgrade and rotation](backup-restore-upgrade-e-rotacao.md).
