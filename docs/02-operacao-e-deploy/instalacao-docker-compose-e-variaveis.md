---
title: "Instalação com Docker Compose e variáveis de ambiente"
slug: "instalacao-docker-compose-e-variaveis"
sidebar_position: 1
category: "operacao-e-deploy"
order: 1
version: "1.0.0"
---

# Instalação com Docker Compose e variáveis de ambiente

Este guia sobe a stack descrita em [docker-compose.yml](../../docker-compose.yml). O runtime documentado é Docker Compose. O template local usa HTTP em `:8460` porque `.env.example` traz `IAM_TLS_ENABLED=false`. Manifests Kubernetes e unit systemd não existem neste repositório. Ver [roadmap](roadmap-limites-e-features.md).

Pré-requisitos e o fluxo de bootstrap também estão no [README.md](../../README.md). Day-2 está em [docs/runbook-sre.md](../runbook-sre.md). Endurecimento de container: [hardening-container-preflight-e-dockerfile](hardening-container-preflight-e-dockerfile.md).

## Pré-requisitos

- Linux com `MemAvailable >= 2560 MiB`. Host sem swap precisa de `MemTotal >= 16000 MiB`, salvo override `MIN_ZEROSWAP_TOTAL_RAM_MIB`.
- Docker Engine `27+` e Compose v2.
- `openssl`, `curl`, `jq`. `pg_dump` e `pg_restore` no host para `scripts/db-backup.sh`.
- Portas `:8460..8469` livres.

Tetos de memória no Compose: PostgreSQL `1024 MiB`, `iam-server` `768 MiB`, `iam-worker` `256 MiB`.

## 1. Copiar o template e injetar segredos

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

`docker-compose.yml` aborta se `POSTGRES_PASSWORD`, `IAM_VAULT_TOKEN`, `IAM_PQC_MASTER_SEED_HEX`, `IAM_BOOTSTRAP_SETUP_TOKEN` ou `IAM_BOT_DEFENSE_HMAC_SECRET` estiverem vazios (`${VAR:?}`). `deploy/preflight-check.sh` bloqueia `CHANGE_ME_*` com código `73`.

`IAM_PQC_MASTER_SEED_HEX` precisa de pelo menos 64 bytes (128 caracteres hex). `IAM_BOT_DEFENSE_HMAC_SECRET` precisa de pelo menos 32 bytes, ou 64 caracteres hex.

## 2. Variáveis que o runtime lê

Estas variáveis entram em `bins/iam-server/src/config.rs` ou `bins/iam-worker/src/config.rs`:

| Variável | Template | Efeito no processo |
| :--- | :--- | :--- |
| `IAM_ENV` | `production` | `production`/`prod` exige seed, HMAC e bootstrap token |
| `IAM_TLS_ENABLED` | `false` | `false` sobe HTTP em `:8460` e `:8461`. `true` exige cert e chave |
| `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH` | caminhos no container | Lidos só quando TLS está ligado |
| `IAM_ISSUER_BASE_URL` | `https://localhost:8460` | Entra no `iss` e no Discovery. Ajuste ao URL público |
| `IAM_HTTPS_BIND_ADDR` / `IAM_GRPC_BIND_ADDR` / `IAM_METRICS_BIND_ADDR` | `0.0.0.0:8460`, `0.0.0.0:8461`, `0.0.0.0:8462` | Binds internos. No host, métricas ficam em `127.0.0.1` |
| `DATABASE_URL` / `IAM_DATABASE_URL` | montada pelo Compose | Sem URL e `IAM_ENV=production`, o processo aborta |
| `IAM_PQC_MASTER_SEED_HEX` | placeholder | Seed de envelope. Sem API de rotação |
| `IAM_PQC_MASTER_SEED_FILE` | ausente no template | Alternativa de arquivo à seed hex |
| `IAM_VAULT_URL` / `IAM_VAULT_TOKEN` / `IAM_VAULT_KEK_MOUNT` / `IAM_VAULT_TIMEOUT_MS` | URL de laboratório | HTTP KV v2. Sem URL+token, o store cai para memória |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | placeholder | Autoriza `POST /api/v1/bootstrap` |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | placeholder | Assina challenge Tier 0 |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | `false` / loopback | Só então lê `X-Forwarded-For` / `X-Real-Ip` |
| `IAM_CONTROL_PLANE_AUDIENCE` | `sovereign-iam-api` | Audience das rotas de plano de controle |
| `IAM_WEBAUTHN_RP_ID` / `IAM_WEBAUTHN_ORIGIN` | `localhost` / `https://localhost:8460` | Cerimônia Passkey. Ausentes no `.env.example`; o código usa esses defaults |
| `IAM_OUTBOX_POLL_INTERVAL_MS` / `IAM_OUTBOX_BATCH_SIZE` | `500` / `32` | Tick e lote do worker |
| `IAM_WORKER_HEALTH_PORT` | `8462` | Bind de probe do worker |

O template `.env.example` aponta `IAM_VAULT_URL=https://10.20.30.10:8200`. Troque pelo cofre do ambiente. Documentação pública usa `https://iam.example.internal:8460`.

## 3. Variáveis presentes no template que o Rust não lê

Compose injeta estas chaves. Nenhum `.rs` as consulta. O processo usa constantes internas.

| Variável | O que o código faz de fato |
| :--- | :--- |
| `IAM_PQC_STRICT_KAT` | Boot sempre chama `verify_nist_kats()` |
| `IAM_TLS_HYBRID_GROUP` / `IAM_TLS_MIN_VERSION` | TLS usa a flag e os caminhos de certificado |
| `IAM_WORM_S3_ENDPOINT` / `IAM_WORM_BUCKET` | Âncora persiste em `audit.worm_anchors` |
| `IAM_WORM_ANCHOR_INTERVAL_SECS` / `IAM_WORM_ANCHOR_BATCH_EVENTS` | Worker ancora a cada tick (`poll_interval_ms`) com lote interno `256` |
| `IAM_WAZUH_SYSLOG_ENDPOINT` | Sem export syslog no worker atual |
| `IAM_ARGON2_*` | `Argon2Bulkhead::production_default()` (8 slots, 64 MiB, 250 ms) |
| `IAM_SERVER_DB_MAX_CONNS` / `IAM_WORKER_DB_MAX_CONNS` | `main.rs` fixa pool 20 e 8 |
| `IAM_LAN_ALLOWLIST_CIDR` | `SovereignLanClient` sobe com allowlist vazia no composition root |
| `IAM_BOT_TIER0_RPS_LIMIT` / `IAM_BOT_TIER2_TIMEOUT_MS` | Política de risco vem do repositório `defense` |

Lista completa de gaps: [roadmap](roadmap-limites-e-features.md).

## 4. Preflight e subida

```bash
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d --build
docker compose ps
```

Códigos de bloqueio: `71` RAM, `72` porta, `73` `CHANGE_ME_*`, `74` TLS inválido com `IAM_TLS_ENABLED=true`. Detalhe em [tls-pqc-preflight-e-probes](tls-pqc-preflight-e-probes.md).

O healthcheck do banco exige os 7 schemas. O healthcheck do server exige `"pqc_kat_verified": true` e `"status": "ok"`.

## 5. Probes no template HTTP

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
curl -fsS http://127.0.0.1:8462/metrics | head
```

`/health` precisa de `"status":"ok"` e `"pqc_kat_verified": true`. `/ready` exige KAT, PostgreSQL e Vault. Vault inacessível derruba `/ready` mesmo com `/health` ok.

Não use `https://` contra o template local. O listener HTTP responde `wrong version number` a um handshake TLS.

## 6. Bootstrap e Discovery

O slug é o valor de `tenant_slug` no bootstrap. O exemplo abaixo usa `acme-root`. Discovery só responde para um slug já criado.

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

Login exige BotDefense. Fluxo: [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Sem `X-Bootstrap-Token` |
| `403` | `FORBIDDEN` | Token diferente de `IAM_BOOTSTRAP_SETUP_TOKEN` |
| `400` | `VALIDATION_ERROR` | Slug fora de `^[a-z0-9][a-z0-9-]{1,62}$` |
| `409` | `CONFLICT` | Slug já existe |

## 7. Snapshot inicial

```bash
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag initial-bootstrap
```

Restore está em [backup-restore-upgrade-e-rotacao](backup-restore-upgrade-e-rotacao.md).
