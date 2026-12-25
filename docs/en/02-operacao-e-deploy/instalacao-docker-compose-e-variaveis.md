---
title: "Docker Compose installation and environment variables"
slug: "instalacao-docker-compose-e-variaveis"
sidebar_position: 1
category: "operacao-e-deploy"
order: 1
version: "1.0.0"
---

# Docker Compose installation and environment variables

This guide starts the stack in [docker-compose.yml](../../../docker-compose.yml). The documented runtime is Docker Compose. The local template uses HTTP on `:8460` because `.env.example` sets `IAM_TLS_ENABLED=false`. Kubernetes manifests and systemd units are not in this repository. See [roadmap](roadmap-limites-e-features.md).

Prerequisites and bootstrap also live in [README.md](../../../README.md). Day-2: [docs/runbook-sre.md](../runbook-sre.md). Container hardening: [hardening-container-preflight-e-dockerfile](hardening-container-preflight-e-dockerfile.md).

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

`docker-compose.yml` aborts if `POSTGRES_PASSWORD`, `IAM_VAULT_TOKEN`, `IAM_PQC_MASTER_SEED_HEX`, `IAM_BOOTSTRAP_SETUP_TOKEN` or `IAM_BOT_DEFENSE_HMAC_SECRET` is empty (`${VAR:?}`). `deploy/preflight-check.sh` blocks leftover `CHANGE_ME_*` with code `73`.

`IAM_PQC_MASTER_SEED_HEX` needs at least 64 bytes (128 hex chars). `IAM_BOT_DEFENSE_HMAC_SECRET` needs at least 32 bytes, or 64 hex chars.

## 2. Variables the runtime reads

These keys are read in `bins/iam-server/src/config.rs` or `bins/iam-worker/src/config.rs`:

| Variable | Template | Process effect |
| :--- | :--- | :--- |
| `IAM_ENV` | `production` | `production`/`prod` requires seed, HMAC and bootstrap token |
| `IAM_TLS_ENABLED` | `false` | `false` serves HTTP on `:8460` and `:8461`. `true` requires cert and key |
| `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH` | in-container paths | Read only when TLS is on |
| `IAM_ISSUER_BASE_URL` | `https://localhost:8460` | Goes into `iss` and Discovery. Set the public URL |
| `IAM_HTTPS_BIND_ADDR` / `IAM_GRPC_BIND_ADDR` / `IAM_METRICS_BIND_ADDR` | `0.0.0.0:8460`, `0.0.0.0:8461`, `0.0.0.0:8462` | Internal binds. Host metrics stay on `127.0.0.1` |
| `DATABASE_URL` / `IAM_DATABASE_URL` | built by Compose | Missing URL with `IAM_ENV=production` aborts |
| `IAM_PQC_MASTER_SEED_HEX` | placeholder | Envelope seed. No rotation API |
| `IAM_PQC_MASTER_SEED_FILE` | absent from template | File alternative to the hex seed |
| `IAM_VAULT_URL` / `IAM_VAULT_TOKEN` / `IAM_VAULT_KEK_MOUNT` / `IAM_VAULT_TIMEOUT_MS` | lab URL | HTTP KV v2. Without URL+token the store falls back to memory |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | placeholder | Authorizes `POST /api/v1/bootstrap` |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | placeholder | Signs Tier 0 challenges |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | `false` / loopback | Only then reads `X-Forwarded-For` / `X-Real-Ip` |
| `IAM_CONTROL_PLANE_AUDIENCE` | `sovereign-iam-api` | Control-plane audience |
| `IAM_WEBAUTHN_RP_ID` / `IAM_WEBAUTHN_ORIGIN` | `localhost` / `https://localhost:8460` | Passkey ceremony. Absent from `.env.example`; code defaults apply |
| `IAM_OUTBOX_POLL_INTERVAL_MS` / `IAM_OUTBOX_BATCH_SIZE` | `500` / `32` | Worker tick and batch |
| `IAM_WORKER_HEALTH_PORT` | `8462` | Worker probe bind |

Template `.env.example` sets `IAM_VAULT_URL=https://10.20.30.10:8200`. Point it at the environment vault. Public docs use `https://iam.example.internal:8460`.

## 3. Template variables with no Rust reader

Compose injects these keys. No `.rs` file reads them. The process uses internal constants.

| Variable | What the code actually does |
| :--- | :--- |
| `IAM_PQC_STRICT_KAT` | Boot always calls `verify_nist_kats()` |
| `IAM_TLS_HYBRID_GROUP` / `IAM_TLS_MIN_VERSION` | TLS uses the flag and certificate paths |
| `IAM_WORM_S3_ENDPOINT` / `IAM_WORM_BUCKET` | Anchors persist in `audit.worm_anchors` |
| `IAM_WORM_ANCHOR_INTERVAL_SECS` / `IAM_WORM_ANCHOR_BATCH_EVENTS` | Worker anchors every tick (`poll_interval_ms`) with internal batch `256` |
| `IAM_WAZUH_SYSLOG_ENDPOINT` | No syslog export in the current worker |
| `IAM_ARGON2_*` | `Argon2Bulkhead::production_default()` (8 slots, 64 MiB, 250 ms) |
| `IAM_SERVER_DB_MAX_CONNS` / `IAM_WORKER_DB_MAX_CONNS` | `main.rs` fixes pools at 20 and 8 |
| `IAM_LAN_ALLOWLIST_CIDR` | Composition root starts `SovereignLanClient` with an empty allowlist |
| `IAM_BOT_TIER0_RPS_LIMIT` / `IAM_BOT_TIER2_TIMEOUT_MS` | Risk policy comes from the `defense` repository |

Full gap list: [roadmap](roadmap-limites-e-features.md).

## 4. Preflight and start

```bash
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d --build
docker compose ps
```

Block codes: `71` RAM, `72` port, `73` leftover `CHANGE_ME_*`, `74` invalid TLS with `IAM_TLS_ENABLED=true`. Detail: [tls-pqc-preflight-e-probes](tls-pqc-preflight-e-probes.md).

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

Login requires BotDefense. Flow: [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).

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

Restore: [backup-restore-upgrade-e-rotacao](backup-restore-upgrade-e-rotacao.md).
