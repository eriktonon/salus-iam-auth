---
title: "Vault envelope, master seed and key rotation"
slug: "envelope-vault-master-seed-e-rotacao-de-chaves"
sidebar_position: 3
category: "criptografia-pos-quantica"
order: 3
version: "1.0.0"
---

# Vault envelope, master seed and key rotation

Tenant private keys are sealed with a hybrid envelope (`X25519 + ML-KEM-768` → `HKDF-SHA3-256` → `AES-256-GCM`) and AAD `tenant_id || purpose || record_id`. `HttpKvVaultAdapter` talks HTTP KV v2 (HashiCorp Vault or OpenBao) at `IAM_VAULT_URL` when URL and token are present. Without both, the composition root uses `InMemorySecretStore`.

Day-2 AppRole, token renewal and post-rotation CBOM: [docs/runbook-sre.md](../runbook-sre.md). Master seed rotation: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Master seed

`IAM_PQC_MASTER_SEED_HEX` needs at least 64 bytes (128 hex chars) in production. Alternatives the code reads: `IAM_PQC_MASTER_SEED_FILE`, or derivation from `IAM_VAULT_URL` + `IAM_VAULT_TOKEN`. The process loads the material in `Zeroizing`. Without a seed and without Vault, boot outside `IAM_ENV=test` fails.

```bash
openssl rand -hex 64
```

`/ready` queries the configured vault. An in-memory store can report health ok without an external Vault; Compose still requires `IAM_VAULT_TOKEN` in production.

There is no code to rotate the seed or reencrypt envelopes already stored. Changing the seed in `.env` without reencrypt leaves `tenants.signing_keys` unreadable.

## Tenant key rotation

Route: `POST /api/v1/tenants/{tenant_id}/keys:rotate`.

Requirements observed in e2e test `e2e_story2_oauth21_and_rfc8693`:

- Hybrid Bearer with control-plane audience `sovereign-iam-api`
- Scope `keys:rotate` or `iam:admin`
- S2S token with an external audience gets `401` (confused deputy)

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/keys:rotate" \
  -H "Authorization: Bearer ${CONTROL_PLANE_HYBRID_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" | jq .
```

The response includes `new_active_key_id` and `retiring_key_id`. The previous key becomes `retiring` and stays verifiable while old tokens remain inside TTL.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq '.keys[] | {kid, alg, kty}'
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq '.keys[] | {kid, alg, kty}'
```

With TLS off on the template, use HTTP. With TLS on, use `https://iam.example.internal:8460`.

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Wrong audience |
| `403` | `FORBIDDEN` | Missing scope |
| `404` | `NOT_FOUND` | Unknown tenant |

## Vault

Variables the code reads: `IAM_VAULT_URL`, `IAM_VAULT_KEK_MOUNT` (default `sovereign-iam/pqc-kek`), `IAM_VAULT_TOKEN`, `IAM_VAULT_TIMEOUT_MS` (default 1500, clamp 200..5000). Compose requires `IAM_VAULT_TOKEN`.

`IAM_VAULT_CA_CERT_PATH` and `IAM_LAN_ALLOWLIST_CIDR` are in the template. The current composition root builds `SovereignLanClient` with an empty allowlist. Do not assume the `.env` CIDR already restricts the vault HTTP client.

Ephemeral token renewal: issue a new Vault token, update `.env`, recreate `iam-server` and `iam-worker`. Do not mix that change with a master seed change.

```bash
curl -fsS http://127.0.0.1:8460/ready | jq '{ready, vault_ok, postgres_ok}'
```

## Check sealed keys

```sql
SELECT kid, status, suite_id, key_purpose, created_at
FROM tenants.signing_keys
WHERE tenant_id = '<tenant-uuid>'
ORDER BY created_at;
```

The private material column stores an envelope, not the clear key. Unwrap fails closed without the correct seed.
