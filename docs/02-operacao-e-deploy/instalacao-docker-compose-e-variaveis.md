---
title: "Instalação com Docker Compose e variáveis de ambiente"
slug: "instalacao-docker-compose-e-variaveis"
sidebar_position: 1
category: "operacao-e-deploy"
order: 1
version: "1.1.0"
---

# Instalação com Docker Compose e variáveis de ambiente

Este guia sobe a stack corporativa descrita em [docker-compose.yml](../../docker-compose.yml) (para avaliação standalone em `< 60 s` sem Vault externo usando `IAM_VAULT_MODE=local_sealed_file`, consulte [quickstart-60s-salus-cli-e-hosted-login](quickstart-60s-salus-cli-e-hosted-login.md)). O template local usa HTTP em `:8460` porque `.env.example` traz `IAM_TLS_ENABLED=false`. Manifests Kubernetes e unit systemd não existem neste repositório. Ver [roadmap](roadmap-limites-e-features.md).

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

`docker-compose.yml` aborta se `POSTGRES_PASSWORD`, `IAM_PQC_MASTER_SEED_HEX`, `IAM_BOOTSTRAP_SETUP_TOKEN` ou `IAM_BOT_DEFENSE_HMAC_SECRET` estiverem vazios (`${VAR:?}`); `IAM_VAULT_TOKEN` é obrigatório quando `IAM_VAULT_MODE=http_kv_v2` e opcional quando `IAM_VAULT_MODE=local_sealed_file`. `deploy/preflight-check.sh` bloqueia `CHANGE_ME_*` com código `73`.

`IAM_PQC_MASTER_SEED_HEX` precisa de pelo menos 64 bytes (128 caracteres hex). `IAM_BOT_DEFENSE_HMAC_SECRET` precisa de pelo menos 32 bytes, ou 64 caracteres hex.

## 2. Variáveis lidas pelo runtime (`iam-server` e `iam-worker`)

Estas variáveis são lidas diretamente em `bins/iam-server/src/config.rs` e `bins/iam-worker/src/config.rs`:

| Variável | Template / Default | Efeito no processo |
| :--- | :--- | :--- |
| `IAM_ENV` | `production` | `production`/`prod` exige `DATABASE_URL`, master seed, HMAC e bootstrap token (`quickstart` ativa `local_sealed_file` por padrão) |
| `IAM_VAULT_MODE` / `IAM_LOCAL_VAULT_DIR` | `http_kv_v2` / `/tmp/salus-sealed-vault` | `http_kv_v2` (`HttpKvVaultAdapter` contra Vault/OpenBao KV v2) ou `local_sealed_file` (`LocalSealedVaultAdapter` `0700`/`0600` sob `ENVELOPE_VERSION_V2`) |
| `IAM_VAULT_URL` / `IAM_VAULT_TOKEN` / `IAM_VAULT_KEK_MOUNT` / `IAM_VAULT_CA_CERT_PATH` / `IAM_VAULT_TIMEOUT_MS` | URL do cofre / `1500` ms | Conexão HTTP KV v2 (obrigatória em `http_kv_v2`) |
| `IAM_TLS_ENABLED` / `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH` | `false` / paths no container | `false` sobe HTTP em `:8460` e `:8461`. `true` ativa TLS 1.3 `X25519MLKEM768` |
| `IAM_ISSUER_BASE_URL` | `https://localhost:8460` | Entra no claim `iss`, no Discovery e define atributo `Secure` do cookie quando começa com `https://` |
| `IAM_HTTPS_BIND_ADDR` / `IAM_GRPC_BIND_ADDR` / `IAM_METRICS_BIND_ADDR` | `0.0.0.0:8460`, `0.0.0.0:8461`, `0.0.0.0:8462` | Binds internos. No host, `:8462` e `:8469` ficam restritos a `127.0.0.1` |
| `DATABASE_URL` / `IAM_DATABASE_URL` | montada pelo Compose | DSN PostgreSQL 16 |
| `IAM_SERVER_DB_MAX_CONNS` / `IAM_SERVER_DB_MIN_CONNS` | `20` / `2` | Limites do pool `PgPoolOptions` no `iam-server` (`1..=100`) |
| `IAM_WORKER_DB_MAX_CONNS` / `IAM_WORKER_DB_MIN_CONNS` | `8` / `1` | Limites do pool `PgPoolOptions` no `iam-worker` (`1..=32`) |
| `IAM_DB_ACQUIRE_TIMEOUT_MS` / `IAM_DB_IDLE_TIMEOUT_SECS` | `1500` / `300` | Timeout de aquisição e ociosidade dos pools SQLx |
| `IAM_ARGON2_MAX_CONCURRENT` / `IAM_ARGON2_ACQUIRE_TIMEOUT_MS` | `8` / `250` | Semáforo Argon2id (espera `> 250 ms` devolve `429 RATE_LIMITED`) |
| `IAM_ARGON2_MEMORY_KIB` / `IAM_ARGON2_ITERATIONS` / `IAM_ARGON2_PARALLELISM` | `65536` / `3` / `1` | Parâmetros criptográficos do Argon2id (`19456..=65536 KiB`, teto `512 MiB` com 8 slots) |
| `IAM_PQC_MASTER_SEED_HEX` / `IAM_PQC_MASTER_SEED_FILE` | placeholder (`>= 128` hex) | Master seed para derivação determinística da KEK e chaves `SLH-DSA` WORM |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | placeholder | Autoriza `POST /api/v1/bootstrap` (`X-Bootstrap-Token`) |
| `IAM_BOT_DEFENSE_HMAC_SECRET` / `IAM_BOT_TIER0_RPS_LIMIT` / `IAM_BOT_TIER2_TIMEOUT_MS` | placeholder / `30` / `1500` | Segredo HMAC, teto RPS Tier 0 e timeout HTTP do verificador Tier 2 |
| `IAM_LAN_ALLOWLIST_CIDR` | `10.20.30.0/24` | Sub-redes permitidas no `SovereignLanClient` |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | `false` / `127.0.0.1/32,::1/128` | Interpreta `X-Forwarded-For` / `X-Real-Ip` somente de proxies confiáveis |
| `IAM_CONTROL_PLANE_AUDIENCE` | `sovereign-iam-api` | Audience exigida nas rotas administrativas de plano de controle |
| `IAM_WEBAUTHN_RP_ID` / `IAM_WEBAUTHN_ORIGIN` | `localhost` / `https://localhost:8460` | Relying Party ID e Origin validados nas cerimônias WebAuthn Passkey |
| `IAM_OUTBOX_POLL_INTERVAL_MS` / `IAM_OUTBOX_BATCH_SIZE` | `500` / `32` | Intervalo de polling e tamanho de lote do Transactional Outbox no `iam-worker` |
| `IAM_WORM_ANCHOR_INTERVAL_SECS` / `IAM_WORM_ANCHOR_BATCH_EVENTS` | `60` / `1000` | Cadência e tamanho máximo de lote das âncoras `SLH-DSA-SHAKE-128f` no `iam-worker` |
| `IAM_WORKER_HEALTH_PORT` | `8462` | Porta de probe HTTP interna do `iam-worker` |

O template `.env.example` aponta `IAM_VAULT_URL=https://10.20.30.10:8200`. Troque pelo cofre do ambiente (ou use `IAM_VAULT_MODE=local_sealed_file` em implantações standalone).

## 3. Constantes declarativas e variáveis reservadas para roadmap

Apenas seis chaves do `.env.example` atuam como metadados declarativos do `preflight-check.sh` ou reserva de roadmap:

| Variável | Comportamento na `v1.1.0` |
| :--- | :--- |
| `IAM_PQC_STRICT_KAT` | Os KATs determinísticos `SHA3-256` (`verify_nist_kats()`) executam sempre em modo fail-closed no boot. |
| `IAM_TLS_HYBRID_GROUP` / `IAM_TLS_MIN_VERSION` | Validados por `deploy/preflight-check.sh`; o provider `rustls` fixa TLS 1.3 e prioriza `X25519MLKEM768` em código. |
| `IAM_WORM_S3_ENDPOINT` / `IAM_WORM_BUCKET` / `IAM_WAZUH_SYSLOG_ENDPOINT` | Reservadas para exportação externa futura (roadmap); âncoras WORM são persistidas em `audit.worm_anchors` no PostgreSQL 16. |

Inventário completo de limites abertos: [roadmap](roadmap-limites-e-features.md).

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
