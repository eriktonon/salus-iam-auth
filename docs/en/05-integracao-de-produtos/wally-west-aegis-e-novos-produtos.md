---
title: "Wally West, Aegis, Lastro and new products"
slug: "wally-west-aegis-e-novos-produtos"
sidebar_position: 5
category: "integracao-de-produtos"
order: 5
version: "1.2.1"
---

# Wally West, Aegis, Lastro and new products

Wally West, Aegis, and Lastro (`backup-control`) consume Salus IAM Auth strictly as Relying Parties (RP) and Policy Enforcement Points (PEP). The product facade ADR lives in [docs/en/architecture/adr-salus-facade-aegis-rp.md](../architecture/adr-salus-facade-aegis-rp.md) and the short contract in [docs/en/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). New products follow the onboarding contract in [Salus as the central IAM engine for new products](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

Salus embeds zero consumer domain logic. Each platform runs in its own isolated process and database, verifying tokens offline (in Rust via `iam-pqc-sdk`, in Elixir/OTP via `WallyWest.Auth.Salus`, or in pure Go via `cloudflare/circl`).

## Reference applications in the contract

| App | `app_kind` | `require_dpop` | Purpose |
| :--- | :--- | :---: | :--- |
| `wally-west-console` | `confidential_web` | `false` | Wally West web console, Phantom BFF & OIDC PKCE `S256` (`WALLY_SALUS_*`) |
| `wally-west-s2s-pqc` | `s2s_pqc_service` | `false` | Elixir/OTP S2S CI/CD control plane (`wally-west-api` + `sovereign-iam-api`) |
| `aegis-adp-bff` | `confidential_web` | `false` | Web portal via Hosted Login or same-origin BFF |
| `aegis-execution-runner` | `s2s_pqc_service` | `true` | S2S Pull API `runner:execute` (`iam-pqc-sdk`) |
| `Lastro Web Console & BFF` | `confidential_web` | `false` | Human OIDC PKCE `S256` + `nonce` Hosted Login & Four-Eyes governance (`lastro:admin`, `lastro:approver`) |
| `Lastro Autonomous PQC Settlement Agent` | `s2s_pqc_service` | `true` | `backup-agent --salus-creds` S2S telemetry with `ML-DSA-65` (`AKP`) DPoP proofs |

---

## 1. Auth 2027 Reference Recipe: Lastro (Go `cloudflare/circl` API + Rust `ML-DSA-65` DPoP Agent)

**Lastro (`backup-control`)** serves as the polyglot reference consumer for the Auth 2027 standard ([Auth 2027 Standard: X-Wing, RFC 10073, RFC 9964 and Post-Quantum DPoP](../04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md)), pairing Go 1.27 OIDC Hosted Login for human Four-Eyes approvals with post-quantum sender-constrained telemetry from the Rust `backup-agent` binary.

### 1.1 Bootstrap the `lastro` realm via `salus-cli`

```bash
salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/lastro-bootstrap.json \
  --out-creds ./out-creds
```

This command provisions the `lastro` tenant, registers the OIDC web client (`redirect_uris` on `http://127.0.0.1:8250/api/v1/auth/callback` and `:8251`), registers the S2S PQC client (`require_dpop: true`, `default_audience: "lastro-api"`), creates `admin@lastro.example.internal` (`lastro:admin`, `lastro:approver`) and `approver@lastro.example.internal` (`lastro:approver`), and writes `0600` credential bundles to `./out-creds/lastro-oidc.env`, `./out-creds/lastro-s2s.env`, and `./out-creds/salus-agent-creds.json`.

### 1.2 Configure Four-Eyes OIDC Hosted Login + Offline Pure-Go Verifier (`28.4 µs`)

Inside Lastro's Go API (`api/internal/salus`), `TokenVerifier` and `DPoPVerifier` validate all four Salus Auth 2027 token formats offline (`Ed25519`/`EdDSA`, `ML-DSA-65` `AKP`, `MLDSA65-Ed25519-SHA512` RFC 10073, and 4-part `Ed25519+ML-DSA-65`) using pure-Go `github.com/cloudflare/circl/sign/mldsa/mldsa65` and `crypto/ed25519` (zero CGO) in **`28.4 µs`** per verification, backed by an `8,192`-slot bounded `O(1)` JTI replay cache, fail-closed `id_token` rejection on API endpoints, and anti-confusion guards blocking fallback to `bc_session` cookies when a malformed `Authorization: DPoP` header is sent.

Lastro `.env` configuration for OIDC PKCE `S256` + mandatory `nonce` Hosted Login and S2S DPoP enforcement (`docker-compose.salus.yml`):

```dotenv
ALLOW_DEV_TOKENS=0
OIDC_ISSUER=http://127.0.0.1:8460/t/lastro
OIDC_CLIENT_ID=<SALUS_OIDC_CLIENT_ID_from_lastro-oidc.env>
OIDC_CLIENT_SECRET=<SALUS_OIDC_CLIENT_SECRET_from_lastro-oidc.env>
OIDC_REDIRECT_URL=http://127.0.0.1:8251/api/v1/auth/callback
OIDC_GROUPS_CLAIM=roles
OIDC_SCOPES=openid,profile,email,lastro:admin,lastro:approver
OIDC_GROUP_MAP={"lastro:admin":["catalog.read","policy.write","job.run","restore.request","restore.approve","restore.execute","audit.read"],"lastro:approver":["catalog.read","restore.approve"]}

SALUS_S2S_ENABLED=1
SALUS_ISSUER_URL=http://iam-server:8460/t/lastro
SALUS_AUDIENCE=lastro-api
SALUS_REQUIRE_DPOP=1
```

Start Lastro attached to the Salus network overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.salus.yml up -d
```

### 1.3 Run the Rust `backup-agent` in `ML-DSA-65` DPoP mode (`--salus-creds`)

Write a `0600` agent credential file derived from `salus-agent-creds.json` for a monitored host (`wks-01`):

```bash
umask 077
cat <<EOF > /etc/lastro/salus-wks01.json
{
  "issuer_url": "http://127.0.0.1:8460/t/lastro",
  "client_id": "$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)",
  "client_secret": "$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)",
  "audience": "lastro-api",
  "scope": "lastro:agent",
  "dpop_seed_hex": "$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json | cut -c1-64)"
}
EOF

backup-agent post \
  --api http://127.0.0.1:8250 \
  --asset "${ASSET_ID}" \
  --salus-creds /etc/lastro/salus-wks01.json \
  --restic-repo /srv/backups/wks-01
```

`backup-agent` rejects credential files looser than `0600`, derives its FIPS 204 `ML-DSA-65` keypair inside `Zeroizing` buffers, executes `client_credentials` with an `ML-DSA-65` `AKP` `DPoP` proof against `POST /t/lastro/oauth2/token`, and posts the backup report to `POST /api/v1/jobs` using `Authorization: DPoP <at+jwt>` plus a fresh single-use `DPoP` proof binding `ath = Base64URL(SHA-256(access_token))`.

---

## 2. Wally West CI/CD

Elixir/OTP's `WallyWest.Auth.Salus` adapter integrates **Wally West** (`:8390`) with Salus IAM Auth as both an OIDC/Phantom BFF Relying Party and a post-quantum S2S PEP, requiring a confidential client configured with `require_dpop: false`, `allowed_audiences: ["wally-west-api", "sovereign-iam-api"]`, `client_credentials` + `urn:ietf:params:oauth:grant-type:token-exchange` grants, and the operational `iam:*` / `wally:*` scopes.

### 2.1 Option A — One-command declarative bootstrap (`salus-cli`)

Apply the official `examples/wally-west-bootstrap.json` manifest to idempotently provision the `wally` tenant, both confidential clients (`wally-west-console` and `wally-west-s2s-pqc`), and the three initial operators (`admin`, `devops`, and `approver`):

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/wally-west-bootstrap.json \
  --out-creds ./out-creds
```

`salus-cli` writes three `0600` credential artifacts under `./out-creds/`:

- **`./out-creds/wally-s2s.env`**: ready-to-source `SALUS_S2S_*` and `WALLY_SALUS_*` variables (`WALLY_SALUS_ISSUER_URL`, `WALLY_SALUS_AUDIENCE=wally-west-api`, `WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api`, `WALLY_SALUS_CLIENT_ID`, `WALLY_SALUS_CLIENT_SECRET`, `WALLY_SALUS_REQUIRED=true`) for Wally West.
- **`./out-creds/wally-oidc.env`**: OIDC Relying Party variables (`SALUS_OIDC_CLIENT_ID`, `SALUS_OIDC_CLIENT_SECRET`, `SALUS_OIDC_REDIRECT_URIS`) for `wally-west-console`.
- **`./out-creds/salus-agent-creds.json`**: complete JSON bundle containing `issuer_url`, `token_endpoint`, `client_id`, `client_secret`, `audience`, `scope`, `dpop_*` thumbprints, and initial CSPRNG passwords for `provisioned_users`.

### 2.2 Option B — Manual registration via REST API (`curl`)

If the `wally` tenant (`${TENANT_ID}`) already exists and you prefer registering the confidential client directly through the administrative REST API:

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "wally-west-console",
    "app_kind": "confidential_web",
    "redirect_uris": [
      "http://127.0.0.1:8390/auth/callback",
      "https://wally.example.internal/auth/callback"
    ],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_audiences": [
      "wally-west-api",
      "sovereign-iam-api"
    ],
    "allowed_scopes": [
      "openid",
      "profile",
      "email",
      "iam:authz:check",
      "iam:admin",
      "iam:users:read",
      "iam:users:write",
      "wally:admin",
      "wally:api",
      "wally:vault:manage",
      "wally:pipelines:read",
      "wally:pipelines:write",
      "wally:runs:operate",
      "wally:runs:trigger",
      "wally:runs:approve",
      "wally:operator",
      "wally:viewer"
    ],
    "require_dpop": false,
    "first_party_skip_consent": true
  }' | jq .
```

Store the one-time `client_id` and `client_secret_once` returned in `201 Created` (or rotate later via `POST /api/v1/tenants/${TENANT_ID}/apps/${CLIENT_ID}:rotate-secret`).

### 2.3 Coupling Wally West (`.env` or Zero-Restart API) and 6-Probe Verification

**Via `.env` at Wally West startup** (sourcing `./out-creds/wally-s2s.env` and adding `WALLY_SALUS_CACERTFILE` when Salus uses an internal Root CA):

```dotenv
WALLY_SALUS_ISSUER_URL=https://iam.example.internal:8460/t/wally
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<WALLY_SALUS_CLIENT_ID_from_wally-s2s.env>
WALLY_SALUS_CLIENT_SECRET=<WALLY_SALUS_CLIENT_SECRET_from_wally-s2s.env>
WALLY_SALUS_REQUIRED=true
WALLY_SALUS_CACERTFILE=/etc/wally/certs/salus-root-ca.pem
```

*(For local loopback HTTP evaluation, set `WALLY_SALUS_ISSUER_URL=http://127.0.0.1:8460/t/wally` and omit `WALLY_SALUS_CACERTFILE`.)*

**Zero-restart hot-reload via REST (`PUT /api/v1/integrations/iam`)** on a running Wally West instance:

```bash
set -a && . ./out-creds/wally-s2s.env && set +a

curl -fsS -X PUT "http://127.0.0.1:8390/api/v1/integrations/iam" \
  -H "Authorization: Bearer ${WALLY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"provider\": \"salus\",
    \"enabled\": true,
    \"required\": true,
    \"issuer_url\": \"${WALLY_SALUS_ISSUER_URL}\",
    \"audience\": \"${WALLY_SALUS_AUDIENCE}\",
    \"control_plane_audience\": \"${WALLY_SALUS_CONTROL_PLANE_AUDIENCE}\",
    \"client_id\": \"${WALLY_SALUS_CLIENT_ID}\",
    \"client_secret\": \"${WALLY_SALUS_CLIENT_SECRET}\"
  }" | jq .
```

Next, run Wally West's **6 active connectivity probes** against Salus (`liveness` `/health` PQC KATs, `readiness` `/ready` PG16 + Vault, `oidc_discovery`, `jwks_eddsa` `OKP`, `jwks_pqc` `RFC 10073` + `AKP`, and `s2s_handshake` `client_credentials` with `scope: "iam:authz:check"` and `audience: "sovereign-iam-api"`):

```bash
curl -fsS "http://127.0.0.1:8390/api/v1/auth/connectivity" | jq .
```

### 2.4 Post-Quantum S2S Issuance and RFC 8693 (`pqc-hybrid-jwt`, `MLDSA65-Ed25519-SHA512`, `ML-DSA-65`, `EdDSA`)

`bc-authn-oidc` enforces requested target audiences against `allowed_audiences` (`["wally-west-api", "sovereign-iam-api"]`), rejecting unauthorized targets with `400 invalid_target`. To acquire an initial S2S token and perform an RFC 8693 post-quantum Token Exchange:

```bash
set -a && . ./out-creds/wally-s2s.env && set +a

# 1) Direct S2S issuance (client_credentials) scoped to Wally West API or Salus control plane
SUBJECT_TOK="$(curl -fsS -X POST "${SALUS_S2S_ISSUER}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"client_credentials\",
    \"client_id\": \"${SALUS_S2S_CLIENT_ID}\",
    \"client_secret\": \"${SALUS_S2S_CLIENT_SECRET}\",
    \"audience\": \"wally-west-api\",
    \"scope\": \"wally:api wally:pipelines:read wally:runs:trigger\",
    \"requested_token_type\": \"MLDSA65-Ed25519-SHA512\"
  }" | jq -r '.access_token')"

# 2) RFC 8693 Token Exchange for a hybrid PQC token (or MLDSA65-Ed25519-SHA512 / ML-DSA-65 / EdDSA)
curl -fsS -X POST "${SALUS_S2S_ISSUER}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"client_id\": \"${SALUS_S2S_CLIENT_ID}\",
    \"client_secret\": \"${SALUS_S2S_CLIENT_SECRET}\",
    \"subject_token\": \"${SUBJECT_TOK}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt\",
    \"audience\": \"wally-west-api\",
    \"scope\": \"wally:pipelines:read wally:runs:trigger\"
  }" | jq '{token_type, issued_token_type, suite_id, expires_in, scope}'
```

Supported `requested_token_type` profiles accepted by Wally West (`EdDSA` verified 100% offline in ETS `< 0.1 ms`; post-quantum suites verified fail-closed via S2S `/oauth2/introspect`):
- `urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`: 4-segment `SovereignHybridPQC` (`Ed25519+ML-DSA-65`) token;
- `MLDSA65-Ed25519-SHA512`: 3-segment non-separable **RFC 10073** composite JWS (`3,373 B` signature);
- `ML-DSA-65`: 3-segment pure post-quantum **RFC 9964 `AKP`** JWS (FIPS 204);
- `EdDSA` (or `urn:ietf:params:oauth:token-type:access_token` on `confidential_web` or `DPoP`-bound clients): compact classical JWS (`~680 B`).

### 2.5 Production Operational Note: Nginx L4 `X25519MLKEM768` vs. L7 HTTP Reverse Proxy (`require_pqc_tls_signal`)

- **Recommended topology (Nginx L4 TCP Passthrough + Native PQC TLS on Salus):** With `IAM_TLS_ENABLED=true` and L4 TCP forwarding (Nginx/HAProxy `stream`), `iam-server` negotiates TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`) directly and observes `tls_pqc_negotiated = true` on incoming sockets.
- **L7 HTTP Reverse Proxy termination (`IAM_ENV=production` + `IAM_TLS_ENABLED=false`):** In `quickstart`/`development` environments, Salus automatically disables `require_pqc_tls_signal` over plain HTTP. In **`IAM_ENV=production`**, however, `defense.risk_policies.require_pqc_tls_signal` defaults to `true`: when TLS terminates at an upstream L7 proxy and reaches `iam-server` over plain HTTP, the missing PQC TLS signal adds `+35` points to `risk_score` (crossing `tier1_elevation_score`), causing Tier 0 (`hmac_nonce_v1`) Phantom BFF logins from Wally West to fail with a false **`403 BOT_ATTESTATION_REQUIRED`**.
- **Idempotent per-tenant override when operating behind a trusted L7 HTTP reverse proxy:**

```sql
INSERT INTO defense.risk_policies (tenant_id, defense_mode, require_pqc_tls_signal)
SELECT id, bot_defense_mode, FALSE
  FROM tenants.tenants
 WHERE slug = 'wally'
ON CONFLICT (tenant_id)
DO UPDATE SET require_pqc_tls_signal = FALSE;
```

---

## 3. Inspect Discovery and JWKS (`OKP` + `AKP`)

```bash
ISSUER="http://127.0.0.1:8460/t/${TENANT_SLUG}"
curl -fsS "${ISSUER}/.well-known/openid-configuration" | jq '{issuer, jwks_uri, pqc_jwks_uri, token_endpoint}'
curl -fsS "${ISSUER}/.well-known/jwks.json" | jq '.keys[0] | {kty, crv, alg}'
curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" | jq '{composite: .keys[0].alg, akp: [.akp_keys[]?.alg]}'
```

---

## 4. Aegis and New Products

- **Aegis:** verifies `SovereignHybridPQC` and `RFC 10073` / `AKP` tokens via `iam-pqc-sdk`. Browser sign-in can delegate directly to the Hosted Login UI (`/t/{slug}/login` and `/t/{slug}/oauth2/authorize`) or operate through a same-origin BFF. Execution runners use `s2s_pqc_service` with RFC 8693 and DPoP ([S2S with iam-pqc-sdk, RFC 8693, Post-Quantum DPoP, and Zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md)).
- **Checklist for a new product:** (1) bootstrap tenant and apps with explicit `allowed_audiences` using `salus bootstrap apply`; (2) use Hosted Login + PKCE `S256` + `nonce` for humans and PQC / DPoP tokens for S2S/agents; (3) verify tokens fail-closed offline; (4) query Zanzibar with `X-Authz-Zookie` for relationship checks; (5) forbid parallel local passwords, JWTs in `localStorage`, and mutable-email auto-merge.
