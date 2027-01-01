---
title: "Vault envelope, master seed and key rotation"
slug: "envelope-vault-master-seed-e-rotacao-de-chaves"
sidebar_position: 3
category: "criptografia-pos-quantica"
order: 3
version: "1.1.0"
---

# Vault envelope, master seed and key rotation

Tenant private keys are sealed under `ENVELOPE_VERSION_V2` (**CFRG X-Wing** / `X25519 + ML-KEM-768` with **NIST SP 800-227 `MAL-BIND`** → `HKDF-SHA3-256` → `AES-256-GCM`) and canonical AAD `tenant_id || purpose || record_id`. In `v1.1.0`, `IAM_VAULT_MODE` selects between `http_kv_v2` (`HttpKvVaultAdapter` against HashiCorp Vault or OpenBao KV v2) and `local_sealed_file` (standalone `0700`/`0600` `LocalSealedVaultAdapter` requiring zero external Vault).

Day-2 AppRole, token renewal, online master-seed re-wrapping, and post-rotation CBOM: [docs/en/runbook-sre.md](../runbook-sre.md) and [docs/en/ha-pgbouncer-worm-s3-guide.md](../ha-pgbouncer-worm-s3-guide.md).

## Master seed and online rotation (`salus keys rewrap-master`)

`IAM_PQC_MASTER_SEED_HEX` requires at least 64 bytes (128 hex chars) in production. Alternatives read by the binary: `IAM_PQC_MASTER_SEED_FILE`, or derivation from `IAM_VAULT_URL` + `IAM_VAULT_TOKEN`. The process holds the seed inside `Zeroizing`. Without a seed and without Vault, boot outside `IAM_ENV=test` fails closed.

```bash
openssl rand -hex 64
```

`/ready` probes the configured secret store. To rotate the root master seed online without downtime in `v1.3.0`:

1. Set the retiring seed in `IAM_PQC_MASTER_SEED_PREVIOUS_HEX` and the new seed in `IAM_PQC_MASTER_SEED_HEX`, then rolling-restart `iam-server` (new seals encrypt under the new primary KEK while legacy envelopes open seamlessly via `previous_kek`).
2. Verify with `--dry-run` and execute the atomic re-wrap (`BEGIN ... FOR UPDATE ... COMMIT` over `tenants.signing_keys` plus `0600` fsync + pre-rename verification on `LocalSealedVaultAdapter`):
   ```bash
   salus keys rewrap-master --dry-run --database-url "${DATABASE_URL}" --local-vault-dir /var/lib/salus/vault
   salus keys rewrap-master --database-url "${DATABASE_URL}" --local-vault-dir /var/lib/salus/vault
   ```
3. Unset `IAM_PQC_MASTER_SEED_PREVIOUS_HEX` and complete a final rolling restart to retire the old seed.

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

## Vault (`http_kv_v2` and `local_sealed_file`)

Variables read in `bins/iam-server/src/config.rs`: `IAM_VAULT_MODE` (`http_kv_v2` or `local_sealed_file`), `IAM_LOCAL_VAULT_DIR`, `IAM_VAULT_URL`, `IAM_VAULT_KEK_MOUNT` (default `sovereign-iam/pqc-kek`), `IAM_VAULT_TOKEN`, `IAM_VAULT_CA_CERT_PATH`, `IAM_VAULT_TIMEOUT_MS` (default 1500, clamp 200..5000), and `IAM_LAN_ALLOWLIST_CIDR` (wired into `SovereignLanClient`).

Ephemeral token renewal in `http_kv_v2`: issue a new Vault token, update `.env`, and recreate `iam-server` and `iam-worker`. Do not mix that change with a master seed change.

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
