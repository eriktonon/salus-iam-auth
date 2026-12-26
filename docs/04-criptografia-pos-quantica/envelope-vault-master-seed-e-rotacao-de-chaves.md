---
title: "Envelope Vault, master seed e rotação de chaves"
slug: "envelope-vault-master-seed-e-rotacao-de-chaves"
sidebar_position: 3
category: "criptografia-pos-quantica"
order: 3
version: "1.1.0"
---

# Envelope Vault, master seed e rotação de chaves

Chaves privadas de tenant ficam seladas em `ENVELOPE_VERSION_V2` (**CFRG X-Wing** / `X25519 + ML-KEM-768` com **NIST SP 800-227 `MAL-BIND`** → `HKDF-SHA3-256` → `AES-256-GCM`) e AAD canônico `tenant_id || purpose || record_id`. Na `v1.1.0`, `IAM_VAULT_MODE` seleciona entre `http_kv_v2` (`HttpKvVaultAdapter` contra HashiCorp Vault ou OpenBao KV v2) e `local_sealed_file` (`LocalSealedVaultAdapter` standalone `0700`/`0600` sem Vault externo).

O runbook Day-2 detalha AppRole, renovação de token e CBOM pós-rotação em [docs/runbook-sre.md](../runbook-sre.md). Rotação da master seed está no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Master seed

`IAM_PQC_MASTER_SEED_HEX` precisa de pelo menos 64 bytes (128 caracteres hex) em produção. Alternativas lidas pelo código: `IAM_PQC_MASTER_SEED_FILE`, ou derivação a partir de `IAM_VAULT_URL` + `IAM_VAULT_TOKEN`. O processo carrega o material em `Zeroizing`. Sem seed e sem Vault, o boot fora de `IAM_ENV=test` falha.

```bash
# gerar seed de laboratório
openssl rand -hex 64
```

`/ready` consulta o cofre configurado. Store em memória pode responder health ok sem Vault externo; em produção o Compose exige `IAM_VAULT_TOKEN`.

Não há código para rotacionar a seed nem para reencryptar envelopes já gravados. Trocar a seed no `.env` sem reencrypt deixa `tenants.signing_keys` ilegível.

## Rotação de chaves de tenant

Rota: `POST /api/v1/tenants/{tenant_id}/keys:rotate`.

Requisitos observados no teste e2e `e2e_story2_oauth21_and_rfc8693`:

- Bearer híbrido com audience do plano de controle `sovereign-iam-api`
- Escopo `keys:rotate` ou `iam:admin`
- Token S2S com audience externa recebe `401` (anti confused deputy)

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/keys:rotate" \
  -H "Authorization: Bearer ${CONTROL_PLANE_HYBRID_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" | jq .
```

Resposta inclui `new_active_key_id` e `retiring_key_id`. A chave anterior fica `retiring` e continua verificável enquanto tokens antigos estiverem no TTL.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq '.keys[] | {kid, alg, kty}'
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq '.keys[] | {kid, alg, kty}'
```

Com TLS desligado no template, use HTTP. Com TLS ligado, use `https://iam.example.internal:8460`.

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Audience errada |
| `403` | `FORBIDDEN` | Sem escopo |
| `404` | `NOT_FOUND` | Tenant inexistente |

## Vault (`http_kv_v2` e `local_sealed_file`)

Variáveis lidas em `bins/iam-server/src/config.rs`: `IAM_VAULT_MODE` (`http_kv_v2` ou `local_sealed_file`), `IAM_LOCAL_VAULT_DIR`, `IAM_VAULT_URL`, `IAM_VAULT_KEK_MOUNT` (default `sovereign-iam/pqc-kek`), `IAM_VAULT_TOKEN`, `IAM_VAULT_CA_CERT_PATH`, `IAM_VAULT_TIMEOUT_MS` (default 1500, clamp 200..5000) e `IAM_LAN_ALLOWLIST_CIDR` (aplicada ao `SovereignLanClient`).

Renovação de token efêmero em `http_kv_v2`: emitir token novo no Vault, atualizar `.env`, recriar `iam-server` e `iam-worker`. Não misture essa troca com troca da master seed.

```bash
curl -fsS http://127.0.0.1:8460/ready | jq '{ready, vault_ok, postgres_ok}'
```

## Conferir chaves seladas

```sql
SELECT kid, status, suite_id, key_purpose, created_at
FROM tenants.signing_keys
WHERE tenant_id = '<tenant-uuid>'
ORDER BY created_at;
```

A coluna de material privado guarda envelope, não a chave em claro. Sem a seed correta o unwrap falha fechado.
