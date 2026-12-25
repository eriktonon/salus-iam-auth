---
title: "Backup, restore, upgrade e rotação"
slug: "backup-restore-upgrade-e-rotacao"
sidebar_position: 3
category: "operacao-e-deploy"
order: 3
version: "1.0.0"
---

# Backup, restore, upgrade e rotação

Este guia cobre o que o repositório já executa. Restore ensaiado, script `db-restore.sh` e rotação da master seed estão no [roadmap](roadmap-limites-e-features.md).

O runbook longo continua em [docs/runbook-sre.md](../runbook-sre.md).

## Backup com `scripts/db-backup.sh`

O script exige `DATABASE_URL` ou `PGHOST`, aplica `umask 077`, dumpa os 7 schemas (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`) em formato custom (`--compress=6`), grava DDL puro, escreve manifestos SHA-256 e valida o TOC com `pg_restore --list`.

```bash
set -a && . ./.env && set +a
export DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer"

./scripts/db-backup.sh --tag pre-upgrade
./scripts/db-backup.sh --verify-only ./backups/sovereign-iam-pre-upgrade-<TIMESTAMP>.dump
./scripts/db-backup.sh --out-dir /var/backups/salus --tag nightly
```

Saída típica em `./backups/`:

- `sovereign-iam-<tag>-<UTC>.dump`
- `sovereign-iam-<tag>-<UTC>.schema.sql`
- arquivos `.sha256` e `.manifest.sha256`

`--verify-only` confere o arquivo e o `.sha256`. Não reconecta no banco e não restaura dados.

Sem `pg_dump` no PATH o script sai `127`. Sem `DATABASE_URL` e sem `PGHOST` sai `1`.

Guarde o `.dump`, o `.schema.sql` e os `.sha256` fora do host. Sem `IAM_PQC_MASTER_SEED_HEX` (ou o material Vault equivalente) as chaves seladas no dump não voltam a abrir.

## Restore manual com `pg_restore`

Não existe `scripts/db-restore.sh`. Não há teste automatizado de restore ponta a ponta. O runbook documenta o comando manual:

```bash
DUMP_PATH="./backups/sovereign-iam-pre-upgrade-<TIMESTAMP>.dump"

./scripts/db-backup.sh --verify-only "${DUMP_PATH}"
docker compose stop iam-server iam-worker
pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname="${DATABASE_URL}" "${DUMP_PATH}"
docker compose start iam-server iam-worker
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
```

Trate esse restore como procedimento operacional ainda não ensaiado nesta árvore de docs. Confirme `/health` e `/ready` depois de subir os processos. Confira também:

```sql
SELECT COUNT(*) FROM information_schema.schemata
WHERE schema_name IN ('kernel','tenants','defense','authn','federation','authz','audit');
-- esperado: 7
```

Rollback de uma migration específica usa o SQL em `migrations/rollback/`:

```bash
psql "${DATABASE_URL}" --single-transaction -v ON_ERROR_STOP=1 \
  -f migrations/rollback/V8__rollback.sql
```

Aplique o rollback da versão mais nova para a mais antiga. Não misture rollback parcial com restore integral sem snapshot prévio.

## Upgrade da stack

```bash
./deploy/preflight-check.sh --upgrade
./scripts/db-backup.sh --tag "pre-upgrade-$(date -u +%Y%m%d)"
docker compose pull || docker compose build --pull
docker compose up -d --no-deps iam-server iam-worker
curl -fsS http://127.0.0.1:8462/metrics | grep iam_pqc_kat_verified
curl -fsS http://127.0.0.1:8460/health | jq .
```

`--upgrade` aceita portas `:8460..8469` já ocupadas pela própria stack. O volume `sovereign_iam_pgdata` permanece. Migrations novas em `migrations/` entram no initdb só em volume vazio. Em volume já inicializado, aplique SQL novo de forma explícita depois do snapshot.

Parada ordenada: `docker compose stop -t 30 iam-server iam-worker`, depois `docker compose stop -t 30 sovereign-iam-db`.

## Rotação de chaves de tenant

`POST /api/v1/tenants/{tenant_id}/keys:rotate` existe e tem teste e2e em `bins/iam-server/tests/e2e_story2_oauth21_and_rfc8693.rs`. A chamada exige Bearer do plano de controle (`sovereign-iam-api`) com escopo `keys:rotate` ou `iam:admin`. Token S2S com outra audience recebe `401`.

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/keys:rotate" \
  -H "Authorization: Bearer ${CONTROL_PLANE_HYBRID_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" | jq .
```

Resposta inclui `new_active_key_id` e `retiring_key_id`. A chave anterior passa a `retiring`. JWKS clássico e PQC publicam `active` e `retiring` durante a janela de graça.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq '.keys[] | {kid, alg}'
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq '.keys[] | {kid, alg}'
```

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Audience errada ou token ausente |
| `403` | `FORBIDDEN` | Sem `keys:rotate` nem `iam:admin` |
| `404` | `NOT_FOUND` | Tenant inexistente |

No template HTTP local, use `http://127.0.0.1:8460`. Com TLS ligado, use `https://iam.example.internal:8460`.

## Rotação de token Vault e certificado TLS

1. Emita token efêmero novo no HTTP KV v2.
2. Atualize `IAM_VAULT_TOKEN` no `.env`.
3. Recrie `iam-server` e `iam-worker`: `docker compose up -d --force-recreate --no-deps iam-server iam-worker`.
4. Confirme `/ready` com `vault_ok: true`.

Certificado com validade menor que 7 dias bloqueia o preflight quando TLS está ligado. Procedimento de arquivo: [tls-pqc-preflight-e-probes](tls-pqc-preflight-e-probes.md).

## O que esta release não rotaciona

Não há endpoint nem script para rotacionar `IAM_PQC_MASTER_SEED_HEX` e reencryptar envelopes. Trocar a seed no `.env` sem procedimento de reencrypt deixa material antigo ilegível. Esse item está no roadmap.
