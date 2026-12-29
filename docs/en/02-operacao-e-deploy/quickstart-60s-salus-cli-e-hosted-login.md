---
title: "60-Second Quickstart with salus-cli, Local Sealed Vault and Hosted Login"
slug: "quickstart-60s-salus-cli-e-hosted-login"
sidebar_position: 8
category: "operacao-e-deploy"
order: 8
version: "1.1.0"
---

# 60-Second Quickstart with salus-cli, Local Sealed Vault and Hosted Login

In `v1.1.0`, Salus IAM Auth boots locally in under 60 seconds without requiring an external HashiCorp Vault or OpenBao cluster on Day 0. `docker-compose.quickstart.yml` sets `IAM_VAULT_MODE=local_sealed_file` (`LocalSealedVaultAdapter`, `0700` directory with `0600` key envelopes sealed under `ENVELOPE_VERSION_V2` `MAL-BIND`), while the `salus` CLI (`bins/salus-cli`, also embedded at `/usr/local/bin/salus` inside the `iam-server` runtime image) handles CSPRNG `.env` generation, declarative tenant/app/user bootstrap, post-quantum DPoP proof generation, offline verification, and KAT latency benchmarks.

For high-availability enterprise deployments backed by a dedicated HTTP KV v2 Vault (`IAM_VAULT_MODE=http_kv_v2`) and native TLS 1.3 `X25519MLKEM768`, see [Docker Compose installation and environment variables](instalacao-docker-compose-e-variaveis.md).

---

## 1. Generate a `0600` `.env` and start the self-contained stack

If `salus` is installed in your host `PATH`, run `salus quickstart init` directly. On hosts with Docker only (no local Rust toolchain), invoke `salus` from inside the container after building.

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth

# Generates a 0600 .env with CSPRNG secrets (zero CHANGE_ME_* placeholders) and IAM_VAULT_MODE=local_sealed_file
salus quickstart init

# Starts PostgreSQL 16 (:8469, V1..V9, 7 isolated schemas), iam-server (:8460/:8461/:8462), and iam-worker
docker compose -f docker-compose.quickstart.yml up -d --build
```

Verify liveness and readiness probes (deterministic FIPS 203/204/205, X-Wing, and RFC 10073 KATs):

```bash
curl -fsS http://127.0.0.1:8460/health | jq '{status, pqc_kat_verified, active_suites}'
curl -fsS http://127.0.0.1:8460/ready  | jq .
```

> **Running without `salus` on the host:** prefix any `salus <subcommand>` below with `docker exec -i salus_quickstart_server salus <subcommand>`.

---

## 2. Apply a declarative realm manifest (`salus bootstrap apply`)

`salus bootstrap apply` waits for `/ready`, idempotently bootstraps the root organization, authenticates through `BotDefensePort` Tier 0 (`hmac_nonce_v1`), creates the target tenant, registers the `confidential_web` (OIDC) and `s2s_pqc_service` (`require_dpop: true`) client applications, provisions initial directory users, and writes consumer credential files with `0600` permissions.

### Option A — Community demo realm (`acme`)

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/community-demo-bootstrap.json \
  --out-creds ./out-creds
```

### Option B — Lastro Four-Eyes governance realm (`lastro`)

```bash
salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/lastro-bootstrap.json \
  --out-creds ./out-creds
```

`0600` credential artifacts emitted into `./out-creds/`:
- `acme-oidc.env` or `lastro-oidc.env`: Relying Party OIDC environment variables (`SALUS_OIDC_ISSUER`, `SALUS_OIDC_CLIENT_ID`, `SALUS_OIDC_CLIENT_SECRET`, `SALUS_OIDC_JWKS_URL`, `SALUS_PQC_JWKS_URL`).
- `salus-agent-creds.json`: autonomous S2S PQC agent bundle holding `client_id`, `client_secret`, `dpop_seed_hex`, `dpop_jkt_ed25519`, `dpop_jkt_mldsa65_ed25519_sha512`, and CSPRNG initial user passwords.

---

## 3. Browser Hosted Login, Passkeys, and OIDC Consent

The Hosted Login & Consent UI (`AD-14`) is server-rendered directly by `iam-server` with zero external CDNs, zero remote fonts, and zero third-party scripts (`Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`), meeting **WCAG 2.1 AA** and **WCAG 2.2 SC 3.3.8**.

1. **Direct sign-in and WebAuthn Passkey enrollment:**
   Open `http://127.0.0.1:8460/t/acme/login` (or `/t/lastro/login`) in a browser and sign in with the email and `initial_password` recorded in `./out-creds/salus-agent-creds.json`. Successful authentication sets the `~135 B` `sovereign_iam_sid` Phantom cookie and lets operators enroll or authenticate with FIDO2 Passkeys (supporting COSE `-8` `Ed25519` and COSE `-49` `ML-DSA-65`) or TOTP step-up (`totp_last_used_step` atomic anti-replay).
2. **Authorization Code + PKCE `S256` and Consent (`/t/{slug}/oauth2/authorize`):**
   When an OIDC Relying Party redirects a browser to `GET /t/{slug}/oauth2/authorize?client_id=...&request_uri=...` (or inline PKCE `S256` + `nonce` parameters):
   - Unauthenticated browsers are directed to `/t/{slug}/login` while preserving the OAuth 2.1 authorization request.
   - Trusted first-party applications (`first_party_skip_consent: true` in `tenants.client_apps`) complete the `302` redirect immediately with a single-use `code`.
   - Third-party applications (`first_party_skip_consent: false`) render an accessible scope-approval prompt and persist remembered grants in `authn.oidc_consents` (`Migration V9`).

---

## 4. DPoP Token Exchange, Offline Verification, and KAT Benchmarks

Load the S2S client credentials emitted in step 2 and cache the tenant PQC JWKS document:

```bash
CLIENT_ID="$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)"
CLIENT_SECRET="$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)"
DPOP_SEED="$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json)"
ISSUER="$(jq -r '.issuer' ./out-creds/salus-agent-creds.json)"
AUDIENCE="$(jq -r '.audience' ./out-creds/salus-agent-creds.json)"

curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" > ./out-creds/pqc-jwks.json
```

### 4.1 Mint a sender-constrained post-quantum token (`salus token exchange --dpop`)

`salus token exchange --dpop` signs an RFC 9449 DPoP proof, calls `POST {issuer}/oauth2/token` (automatically retrying with `DPoP-Nonce` when challenged), and asserts that `Authorization: DPoP <token>` + `DPoP: <proof>` stays strictly below the **`8,192`-byte** HTTP header ceiling (`AD-11`):

```bash
EXCHANGE_OUT="$(salus token exchange \
  --issuer "${ISSUER}" \
  --client-id "${CLIENT_ID}" \
  --client-secret "${CLIENT_SECRET}" \
  --audience "${AUDIENCE}" \
  --dpop \
  --dpop-alg Ed25519 \
  --seed-hex "${DPOP_SEED}")"

printf '%s\n' "${EXCHANGE_OUT}" | jq '{token_type: .token.token_type, suite_id: .token.suite_id, dpop_jkt, combined_header_budget_bytes}'
```

### 4.2 Sign a pure `ML-DSA-65` or composite `RFC 10073` DPoP proof and verify offline

```bash
ACCESS_TOKEN="$(printf '%s' "${EXCHANGE_OUT}" | jq -r '.token.access_token')"

# 1. Verify the PQC access token offline (Zero-DB via iam-pqc-sdk)
salus verify token \
  --token "${ACCESS_TOKEN}" \
  --jwks-file ./out-creds/pqc-jwks.json \
  --issuer "${ISSUER}" \
  --audience "${AUDIENCE}" | jq .

# 2. Mint and verify offline an RFC 9964 AKP (ML-DSA-65) post-quantum DPoP proof
PROOF_JSON="$(salus dpop proof \
  --method POST \
  --url "http://127.0.0.1:8250/api/v1/jobs" \
  --alg ML-DSA-65 \
  --access-token "${ACCESS_TOKEN}" \
  --seed-hex "${DPOP_SEED}")"

salus verify dpop \
  --proof "$(printf '%s' "${PROOF_JSON}" | jq -r '.dpop')" \
  --method POST \
  --url "http://127.0.0.1:8250/api/v1/jobs" \
  --access-token "${ACCESS_TOKEN}" \
  --jkt "$(printf '%s' "${PROOF_JSON}" | jq -r '.jkt')" | jq .
```

### 4.3 Run deterministic KATs and PQC microbenchmarks (`salus kat-bench`)

```bash
salus kat-bench --iterations 200 | jq .
```

The JSON output confirms `kat_verified: true` and reports `p50_us` / `p95_us` latencies for `xwing_encapsulate`, `xwing_decapsulate`, `ml_dsa_65_sign`, `ml_dsa_65_verify`, `rfc10073_mldsa65_ed25519_sha512_sign`, and `rfc10073_mldsa65_ed25519_sha512_verify`.

---

## 5. Verified Snapshot Backup and Restore (`db-backup.sh` + `db-restore.sh`)

```bash
DATABASE_URL="postgresql://sovereign_iam:${POSTGRES_PASSWORD}@127.0.0.1:8469/sovereign_iam?sslmode=disable" \
  ./scripts/db-backup.sh --tag quickstart-v110

# Fail-closed SHA-256 manifest and pg_restore TOC verification with zero DB connections
./scripts/db-restore.sh --verify-only --backup-dir ./backups
```

For full transactional disaster-recovery procedures (`--confirm-destructive-restore`, V8 least-privilege role re-application, and 7-schema + 4-trigger WORM assertions), see [Backup, restore, upgrade and rotation](backup-restore-upgrade-e-rotacao.md) and the [roadmap](roadmap-limites-e-features.md).
