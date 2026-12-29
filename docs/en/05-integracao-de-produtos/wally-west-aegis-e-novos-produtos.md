---
title: "Wally West, Aegis, Lastro and new products"
slug: "wally-west-aegis-e-novos-produtos"
sidebar_position: 5
category: "integracao-de-produtos"
order: 5
version: "1.1.0"
---

# Wally West, Aegis, Lastro and new products

Wally West, Aegis, and Lastro (`backup-control`) consume Salus IAM Auth strictly as Relying Parties (RP) and Policy Enforcement Points (PEP). The product facade ADR lives in [docs/en/architecture/adr-salus-facade-aegis-rp.md](../architecture/adr-salus-facade-aegis-rp.md) and the short contract in [docs/en/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). New products follow the onboarding contract in [Salus as the central IAM engine for new products](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

Salus embeds zero consumer domain logic. Each platform runs in its own isolated process and database, verifying tokens offline (in Rust via `iam-pqc-sdk` or in pure Go via `cloudflare/circl`).

## Reference applications in the contract

| App | `app_kind` | `require_dpop` | Purpose |
| :--- | :--- | :---: | :--- |
| `wally-west-ci` | `confidential_web` | `false` | Elixir/OTP CI/CD control plane (`WALLY_SALUS_*`) |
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

This command provisions the `lastro` tenant, registers the OIDC web client (`redirect_uris` on `http://127.0.0.1:8250/api/v1/auth/callback` and `:8251`), registers the S2S PQC client (`require_dpop: true`, `default_audience: "lastro-api"`), creates `admin@lastro.example.internal` (`lastro:admin`, `lastro:approver`) and `approver@lastro.example.internal` (`lastro:approver`), and writes `0600` credential bundles to `./out-creds/lastro-oidc.env` and `./out-creds/salus-agent-creds.json`.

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

Register the Wally West confidential application (or apply a custom manifest via `salus bootstrap apply`):

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "wally-west-ci",
    "app_kind": "confidential_web",
    "redirect_uris": ["https://wally.example.internal/auth/callback"],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["openid", "profile", "email", "wally:pipelines:read"],
    "require_dpop": false,
    "first_party_skip_consent": true
  }' | jq .
```

Wally West environment variables:

```dotenv
WALLY_SALUS_ISSUER_URL=https://iam.example.internal:8460/t/<tenant>
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<client_id_from_salus>
WALLY_SALUS_CLIENT_SECRET=<client_secret_once_from_salus>
WALLY_SALUS_REQUIRED=true
```

On the local HTTP template, use `http://127.0.0.1:8460/t/<slug>` for lab testing only. Production browser RPs and `Secure` cookies require HTTPS.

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

- **Aegis:** verifies `SovereignHybridPQC` and `RFC 10073` / `AKP` tokens via `iam-pqc-sdk`. In `v1.1.0`, browser sign-in can delegate directly to the Hosted Login UI (`/t/{slug}/login` and `/t/{slug}/oauth2/authorize`) or continue operating through a same-origin BFF. Execution runners use `s2s_pqc_service` with RFC 8693 and DPoP ([S2S with iam-pqc-sdk, RFC 8693, Post-Quantum DPoP, and Zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md)).
- **Checklist for a new product:** (1) bootstrap tenant and apps with `salus bootstrap apply`; (2) use Hosted Login + PKCE `S256` + `nonce` for humans and PQC DPoP for S2S/agents; (3) verify tokens fail-closed offline; (4) query Zanzibar with `X-Authz-Zookie` for relationship checks; (5) forbid parallel local passwords, JWTs in `localStorage`, and mutable-email auto-merge.
