---
title: "Practical API Reference: Payloads, Workflows, and Error Troubleshooting"
slug: "referencia-pratica-api-payloads-e-erros"
sidebar_position: 0
category: "referencia-api-e-seguranca"
order: 0
version: "1.1.0"
---

# Practical API Reference: Payloads, Workflows, and Error Troubleshooting

This guide provides copy-paste `curl` commands, concrete JSON request and response payloads, authentication header rules, and a 10-second troubleshooting table for every workflow product developers hit when integrating with Salus IAM Auth (`v1.1.0`).

- **In-Server Interactive API Portal (Zero-CDN HTML):** `http://127.0.0.1:8460/docs`
- **Live OpenAPI 3.1 Specification:** `http://127.0.0.1:8460/openapi.yaml` (alias `/api/v1/openapi.yaml`)
- **Runnable Node.js, Python, Go, and Rust code recipes:** [Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)
- **Full route map, gRPC `:8461`, and Prometheus `:8462` metrics:** [HTTP, gRPC, probes and metrics contract](contrato-http-grpc-probes-e-metricas.md)

---

## 1. Authentication Cheat-Sheet

Each endpoint group accepts a specific authentication scheme:

| Header / Scheme | When to Use | Exact Wire Format & Rules |
| :--- | :--- | :--- |
| `Cookie: sovereign_iam_sid=<43-chars>` | Browser flows (Hosted Login/Consent) and same-origin BFF calls | Opaque 256-bit CSPRNG Phantom token (`~135 B` in `Set-Cookie`, `HttpOnly; [Secure;] SameSite=Lax`). `Secure` is added automatically when `IAM_TLS_ENABLED=true` or `IAM_ISSUER_BASE_URL` starts with `https://`. |
| `Authorization: Basic <base64>` | Confidential clients on `/oauth2/par`, `/token`, `/introspect`, `/revoke` | `base64(urlencode(client_id) + ":" + urlencode(client_secret))` (`client_secret_basic`, RFC 6749 §2.3.1). Do **not** duplicate `client_secret` in the request body when sending `Basic`. |
| `Authorization: Bearer <at+jwt>` | Non-DPoP REST calls and gRPC `:8461` | 3-part JWS (`Ed25519`/`EdDSA`, `RFC 10073` `MLDSA65-Ed25519-SHA512`, or `RFC 9964` `ML-DSA-65` `AKP`) or 4-part legacy `SovereignHybridPQC`. Never pass an OIDC `id_token`. |
| `Authorization: DPoP <at+jwt>` + `DPoP: <dpop+jwt>` | Zero-Trust S2S microservices and agents (`require_dpop = true` or tokens carrying `cnf.jkt`) | Access token bound to `cnf.jkt` paired with a single-use `dpop+jwt` proof (`jti`, `htm`, `htu`, `iat`, `ath`). Combined HTTP header budget `< 8,192 B`. |
| `X-Bootstrap-Token: <token>` | Day-0 root bootstrap on `POST /api/v1/bootstrap` | Verified in constant time against `IAM_BOOTSTRAP_SETUP_TOKEN`. |
| `X-Bot-Attestation: sat_v1...` | Headless public endpoints (`/authn/login`, `/authn/register`, `/federation/{id}/exchange`) | Single-use ticket (`TTL <= 120 s`) minted by `POST /api/v1/defense/verify`. Browser SSR routes (`/t/{slug}/login`) handle CSRF + BotDefense internally. |
| `Authorization: Bearer <scim_token>` | SCIM 2.0 provisioning and offboarding (`/t/{slug}/scim/v2/*`) | Scoped SCIM token (`scim:users:*` / `scim:groups:*`) minted via `POST /api/v1/tenants/{id}/scim/tokens`. |

---

## 2. Bootstrap & Client App Registration

> **Recommended shortcut:** Instead of chaining manual setup calls, run `salus bootstrap apply --file my-app-bootstrap.json --out-creds ./out-creds` ([Step 0 of the 5-Minute Cookbook](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)). Below are the underlying HTTP endpoints.

### 2.1. Day-0 Root Bootstrap (`POST /api/v1/bootstrap`)

```bash
export SALUS_URL="http://127.0.0.1:8460"

curl -fsS -X POST "${SALUS_URL}/api/v1/bootstrap" \
  -H "Content-Type: application/json" \
  -H "X-Bootstrap-Token: ${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  -d '{
    "org_name": "Acme Platform",
    "tenant_slug": "root",
    "admin_email": "root-admin@acme.example.internal",
    "admin_password": "Correct-Horse-Battery-99!",
    "admin_display_name": "Platform Root Admin"
  }' | jq .
```

### 2.2. Create Product Tenant & Register Client App (`POST /api/v1/tenants` & `/apps`)

Once authenticated as a root administrator (`Cookie` or `Bearer` with `iam:admin`):

```bash
# 1. Provision isolated tenant (generates & seals Ed25519 + ML-DSA-65 keys under X-Wing MAL-BIND v2)
TENANT_JSON="$(curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "orders",
    "display_name": "Orders Product Realm",
    "allow_self_registration": false,
    "session_ttl_seconds": 28800,
    "bot_defense_mode": "sovereign_lan_offline"
  }')"
export TENANT_ID="$(printf '%s' "${TENANT_JSON}" | jq -r '.id')"

# 2. Register OIDC or S2S client app (supports safe prefix-wildcard scopes such as "orders:region:*")
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "orders-worker-pqc",
    "app_kind": "s2s_pqc_service",
    "redirect_uris": [],
    "allowed_grant_types": [
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["orders:read", "orders:region:*", "iam:authz:check"],
    "require_dpop": true,
    "first_party_skip_consent": true
  }' | jq .
```

`201 Created` response (persist `client_secret_once` immediately; it is never returned again):

```json
{
  "id": "0193d020-1100-7000-8a00-112233445566",
  "tenant_id": "0193d01f-aa00-7000-8b00-001122334455",
  "client_id": "cli_0193d020110070009c11aabbccddeeff",
  "client_secret_once": "sec_8fK9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK4lM",
  "name": "orders-worker-pqc",
  "app_kind": "s2s_pqc_service",
  "require_dpop": true,
  "first_party_skip_consent": true
}
```

---

## 3. Human Authentication: Hosted Login UI vs Headless API Login

### 3.1. Default Web / SPA Path: Hosted Login & Consent UI (`/t/{slug}/login` & `/consent`)

For browser applications, do **not** call `/authn/login` directly from frontend JavaScript. Redirect the user's browser to:

```text
GET /t/orders/oauth2/authorize?client_id=<CLIENT_ID>&redirect_uri=<URI>&response_type=code&scope=openid+profile+email&state=<STATE>&nonce=<NONCE>&code_challenge=<S256>&code_challenge_method=S256
```

- When a browser sends `Accept: text/html` without an active session, Salus stores a validated 300-second PAR `request_uri` and returns `302 Found -> /t/orders/login?client_id=...&request_uri=...`.
- After authenticating (Argon2id password + atomic TOTP or COSE `-8`/`-49` FIDO2 Passkey), `iam-server` sets `Set-Cookie: sovereign_iam_sid=<43-chars>; Path=/; Max-Age=28800; HttpOnly; SameSite=Lax` (appending `; Secure` over HTTPS).
- When `first_party_skip_consent = false` and the user has not yet approved the requested scopes in `authn.oidc_consents`, Salus renders `/t/orders/consent` before redirecting `302 -> redirect_uri?code=...&state=...&iss=...`.

### 3.2. Headless API / CLI Path (2-Step Tier-0 BotDefense + `POST /t/{slug}/authn/login`)

Direct JSON calls to `POST /t/{slug}/authn/login` require a single-use `X-Bot-Attestation` ticket:

```bash
# Step 1: Request stateless Tier-0 HMAC challenge (< 0.1 ms)
CHAL="$(curl -fsS -X POST "${SALUS_URL}/api/v1/defense/challenge" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_slug": "orders",
    "action": "authn_login",
    "client_capabilities": ["hmac_nonce_v1"]
  }')"

# Step 2: Verify Tier-0 proof to obtain single-use sat_v1... ticket
ATTEST="$(curl -fsS -X POST "${SALUS_URL}/api/v1/defense/verify" \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": $(printf '%s' "${CHAL}" | jq '.challenge_id'),
    \"tenant_slug\": \"orders\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": $(printf '%s' "${CHAL}" | jq '.nonce_b64u'),
      \"hmac_tag_b64u\": $(printf '%s' "${CHAL}" | jq '.hmac_tag_b64u')
    }
  }" | jq -r '.attestation_token')"

# Step 3: Sign in and capture opaque Phantom cookie sovereign_iam_sid (~135 B)
curl -fsS -c /tmp/orders.jar -X POST "${SALUS_URL}/t/orders/authn/login" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d '{
    "email": "dev@orders.example.internal",
    "password": "Correct-Horse-Battery-99!",
    "totp_code": null
  }' | jq .

# Inspect active session and sign out (204 No Content)
curl -fsS -b /tmp/orders.jar "${SALUS_URL}/t/orders/authn/me" | jq .
curl -fsS -b /tmp/orders.jar -X POST "${SALUS_URL}/t/orders/authn/logout" -i
```

---

## 4. Complete OAuth 2.1 Workflows (`PAR`, `Authorize`, All 4 `grant_type`s, `UserInfo`, `Introspect`, `Revoke`)

`/oauth2/par`, `/oauth2/token`, `/oauth2/introspect`, and `/oauth2/revoke` accept both `application/x-www-form-urlencoded` and `application/json`, and authenticate clients via either `Authorization: Basic` (`client_secret_basic`) or body fields (`client_secret_post`).

### 4.1. `POST /t/{slug}/oauth2/par` + `GET /t/{slug}/oauth2/authorize`

```bash
VERIFIER="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')"
CHALLENGE="$(printf '%s' "${VERIFIER}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

PAR_URI="$(curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/par" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "redirect_uri=http://127.0.0.1:3000/auth/callback" \
  --data-urlencode "response_type=code" \
  --data-urlencode "scope=openid profile email orders:read" \
  --data-urlencode "state=st-001" \
  --data-urlencode "nonce=nn-001" \
  --data-urlencode "code_challenge=${CHALLENGE}" \
  --data-urlencode "code_challenge_method=S256" | jq -r '.request_uri')"

CODE="$(curl -fsS -b /tmp/orders.jar -D - -o /dev/null \
  "${SALUS_URL}/t/orders/oauth2/authorize?client_id=${WEB_CLIENT_ID}&request_uri=${PAR_URI}" \
  | awk -F'code=' '/^location:/I {split($2, a, "&"); gsub(/\r/, "", a[1]); print a[1]}')"
```

### 4.2. Grant 1 — `authorization_code` + `GET /t/{slug}/oauth2/userinfo`

```bash
TOKENS="$(curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "redirect_uri=http://127.0.0.1:3000/auth/callback" \
  --data-urlencode "code=${CODE}" \
  --data-urlencode "code_verifier=${VERIFIER}")"

ACCESS_TOKEN="$(printf '%s' "${TOKENS}" | jq -r '.access_token')"
REFRESH_TOKEN="$(printf '%s' "${TOKENS}" | jq -r '.refresh_token')"

# OIDC Core §5.3 UserInfo (accepts Bearer or sender-constrained DPoP)
curl -fsS "${SALUS_URL}/t/orders/oauth2/userinfo" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" | jq .
```

`/oauth2/userinfo` response:

```json
{
  "sub": "0193d021-3300-7000-8a00-5566778899aa",
  "email": "dev@orders.example.internal",
  "email_verified": true,
  "name": "Product Developer",
  "preferred_username": "dev@orders.example.internal",
  "roles": ["admin"],
  "groups": [],
  "amr": ["pwd"]
}
```

### 4.3. Grant 2 — `refresh_token` (Single-Use Rotation with Reuse Family Kill)

```bash
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "refresh_token=${REFRESH_TOKEN}" | jq .
```

### 4.4. Grant 3 — `client_credentials` (Post-Quantum S2S `RFC 10073` or `AKP`)

Use `requested_token_type` to choose the exact wire modality:
- `urn:ietf:params:oauth:token-type:pqc-composite-jws`: **3-part** **RFC 10073** JWS (`MLDSA65-Ed25519-SHA512`)
- `urn:ietf:params:oauth:token-type:mldsa65-jws`: **3-part** **RFC 9964 `AKP`** JWS (`ML-DSA-65`)
- `urn:ietf:params:oauth:token-type:access_token` (when paired with a `DPoP` header): compact `~680 B` `EdDSA` `at+jwt` carrying post-quantum `cnf.jkt` (**Profile 2 `< 8 KB`**)
- `urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`: legacy 4-part hybrid token (`Ed25519+ML-DSA-65`)

```bash
# Example for an S2S client without require_dpop (add -H "DPoP: <proof>" when require_dpop=true)
curl -fsS -u "${S2S_CLIENT_ID}:${S2S_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "audience": "orders-core-api",
    "scope": "orders:read orders:region:br-se1",
    "requested_token_type": "urn:ietf:params:oauth:token-type:pqc-composite-jws",
    "ttl_seconds": 300
  }' | jq .
```

### 4.5. Grant 4 — `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693 Least-Privilege Delegation)

Computes `effective_scopes = subject_scopes ∩ client_allowed_scopes ∩ requested_scopes`:

```bash
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"subject_token\": \"${ACCESS_TOKEN}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:ietf:params:oauth:token-type:pqc-composite-jws\",
    \"audience\": \"orders-core-api\",
    \"scope\": \"orders:read\",
    \"ttl_seconds\": 300
  }" | jq .
```

### 4.6. `POST /t/{slug}/oauth2/introspect` & `POST /t/{slug}/oauth2/revoke`

```bash
# Introspect (authenticated via confidential client Basic auth or Bearer iam:authz:check)
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/introspect" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "token=${ACCESS_TOKEN}" | jq .

# Revoke (returns {"revoked": true})
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/revoke" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "token=${REFRESH_TOKEN}" | jq .
```

---

## 5. Post-Quantum `DPoP` (`ML-DSA-65` `AKP`) & `< 8 KB` Header Budget Rules

Standard reverse proxies (NGINX `large_client_header_buffers`, Envoy, AWS ALB) enforce an **`8,192-byte`** HTTP header ceiling. Stacking a full post-quantum `access_token` (`~5.1 KB`) with an `ML-DSA-65` `DPoP` proof (`~7.3 KB`, embedding a `1,952 B` public key + `3,309 B` signature in Base64URL) exceeds `12.4 KB` and triggers **`HTTP 431`** or **`502`**.

Always use one of the two Auth 2027 profiles calibrated strictly below `8,192 B`:

| Auth 2027 Profile | `Authorization: DPoP <token>` | `DPoP: <proof>` Header | Combined Wire Size | When to Choose |
| :--- | :--- | :--- | :--- | :--- |
| **Profile 1** | 3-part **RFC 10073** JWS (`~4,980 B`) | `Ed25519` `DPoP` (`~680 B`) | **`~5,709 B`** (`< 8 KB`) | Issuer signs post-quantum token; caller binds ephemeral fast `Ed25519` key. |
| **Profile 2** | Compact `EdDSA` `at+jwt` + `cnf.jkt` (`~680 B`) | **`ML-DSA-65` `AKP`** `DPoP` (`~7,265 B`) | **`~7,945 B`** (`< 8 KB`) | Agents and daemons holding a post-quantum `ML-DSA-65` host keypair (e.g. Lastro `backup-agent`). |

Test end-to-end with `salus-cli`:

```bash
# 1. Exchange sender-constrained token and assert < 8,192 B header budget automatically
EXCHANGE="$(salus token exchange \
  --issuer "${SALUS_URL}/t/orders" \
  --client-id "${S2S_CLIENT_ID}" \
  --client-secret "${S2S_CLIENT_SECRET}" \
  --audience "orders-core-api" \
  --dpop \
  --seed-hex "${DPOP_SEED_HEX}")"

AT_JWT="$(printf '%s' "${EXCHANGE}" | jq -r '.token.access_token')"

# 2. Mint single-use DPoP proof bound to HTTP method, target URL, and token SHA-256 hash (ath)
DPOP_PROOF="$(salus dpop proof \
  --htm GET \
  --htu "${SALUS_URL}/t/orders/oauth2/userinfo" \
  --access-token "${AT_JWT}" \
  --alg Ed25519 \
  --seed-hex "${DPOP_SEED_HEX}" | jq -r '.dpop_proof')"

curl -fsS "${SALUS_URL}/t/orders/oauth2/userinfo" \
  -H "Authorization: DPoP ${AT_JWT}" \
  -H "DPoP: ${DPOP_PROOF}" | jq .
```

---

## 6. Google Zanzibar Authorization (`schema`, `tuples:write`, `check`, `batch-check`, `list-objects`)

```bash
# 1. Publish acyclic DSL schema (cycles fail with 422 AUTHZ_SCHEMA_CYCLE)
curl -fsS -b /tmp/root.jar -X PUT "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/schema" \
  -H "Content-Type: application/json" \
  -d '{
    "schema_dsl": "definition user {}\ndefinition group {\n  relation member: user\n}\ndefinition order {\n  relation owner: user\n  relation auditor: group#member\n  permission view = owner + auditor\n  permission approve = owner\n}"
  }' | jq .

# 2. Atomically write tuples and capture monotonic Zookie
ZOOKIE="$(curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/tuples:write" \
  -H "Content-Type: application/json" \
  -d '{
    "writes": [
      {"object": "group:finance", "relation": "member", "subject": "user:alice"},
      {"object": "order:ord-9001", "relation": "auditor", "subject": "group:finance#member"}
    ],
    "deletes": []
  }' | jq -r '.zookie')"

# 3. Single Check with at_least_as_fresh causal consistency (p95 < 2 ms)
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Content-Type: application/json" \
  -H "X-Authz-Zookie: ${ZOOKIE}" \
  -d "{
    \"subject\": \"user:alice\",
    \"relation\": \"view\",
    \"object\": \"order:ord-9001\",
    \"consistency\": {\"mode\": \"at_least_as_fresh\", \"zookie\": \"${ZOOKIE}\"}
  }" | jq .

# 4. Batch-Check (up to 64 checks in one roundtrip)
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/batch-check" \
  -H "Content-Type: application/json" \
  -d "{
    \"consistency\": {\"mode\": \"at_least_as_fresh\", \"zookie\": \"${ZOOKIE}\"},
    \"checks\": [
      {\"request_id\": \"c1\", \"subject\": \"user:alice\", \"relation\": \"view\", \"object\": \"order:ord-9001\"},
      {\"request_id\": \"c2\", \"subject\": \"user:alice\", \"relation\": \"approve\", \"object\": \"order:ord-9001\"}
    ]
  }" | jq .

# 5. List-Objects (enumerate all order objects user:alice can view)
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/list-objects" \
  -H "Content-Type: application/json" \
  -d "{
    \"subject\": \"user:alice\",
    \"relation\": \"view\",
    \"object_type\": \"order\",
    \"consistency\": {\"mode\": \"at_least_as_fresh\", \"zookie\": \"${ZOOKIE}\"}
  }" | jq .
```

---

## 7. Directory Users & SCIM 2.0 Atomic Offboarding

```bash
# 1. Create a directory user with role and scoped permissions
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/users" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "bob@orders.example.internal",
    "display_name": "Bob Operator",
    "password": "Bob-Strong-Password-2027!",
    "role": "operator",
    "permissions": ["orders:read"]
  }' | jq .

# 2. Mint SCIM 2.0 token and run atomic offboarding (active=false revokes sessions, refresh tokens & JTIs)
SCIM_TOK="$(curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/scim/tokens" \
  -H "Content-Type: application/json" \
  -d '{"name": "hr-idp-scim", "scopes": ["scim:users:read", "scim:users:write", "scim:groups:write"]}' \
  | jq -r '.bearer_token_once')"

SCIM_USER="$(curl -fsS -X POST "${SALUS_URL}/t/orders/scim/v2/Users" \
  -H "Authorization: Bearer ${SCIM_TOK}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "carol@orders.example.internal",
    "displayName": "Carol Finance",
    "externalId": "emp-7788",
    "active": true
  }')"
SCIM_UID="$(printf '%s' "${SCIM_USER}" | jq -r '.id')"

# Atomic offboarding: locks principal and revokes all active sessions & tokens in one ACID transaction
curl -fsS -X PATCH "${SALUS_URL}/t/orders/scim/v2/Users/${SCIM_UID}" \
  -H "Authorization: Bearer ${SCIM_TOK}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [{"op": "replace", "path": "active", "value": false}]
  }' | jq '{id, userName, active}'
```

---

## 8. Probes, PQC Posture, CycloneDX 1.6 CBOM & `SLH-DSA` WORM Anchors

```bash
curl -fsS "${SALUS_URL}/health" | jq .
curl -fsS "${SALUS_URL}/ready" | jq .
curl -fsS -b /tmp/root.jar "${SALUS_URL}/api/v1/pqc/posture" | jq .
curl -fsS -b /tmp/root.jar "${SALUS_URL}/api/v1/pqc/cbom" | jq '{bomFormat, specVersion, metadata}'
# WORM anchors require a PQC Bearer token (RFC 10073 / AKP / Hybrid) with iam:admin or iam:audit:read
curl -fsS -H "Authorization: Bearer ${PQC_ADMIN_TOKEN}" "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/audit/anchors?page=1&limit=10" | jq .
```

---

## 9. Troubleshooting: Error -> Probable Cause -> How to Fix in 10 Seconds

| Error / HTTP Status | Probable Cause | How to Fix in 10 Seconds |
| :--- | :--- | :--- |
| **`400 VALIDATION_ERROR`** on `/oauth2/token` or `/par` (`must not send client_secret in both...`) | Your SDK sent `Authorization: Basic` **and** also included `client_secret` in the request body (forbidden by RFC 6749 §2.3). | Send client credentials **exclusively** in `Authorization: Basic` (`client_secret_basic`) and omit `client_secret` from the body. |
| **`401 UNAUTHORIZED`** (`invalid_client` or Basic Auth rejection) | Wrong `client_secret`, `client_id` from a different tenant, or unencoded special characters before Base64 encoding. | Verify `SALUS_OIDC_CLIENT_ID` / `SALUS_OIDC_CLIENT_SECRET` in `./out-creds/<slug>-oidc.env` and apply RFC 6749 §2.3.1 URL-encoding before Base64. |
| **`401 UNAUTHORIZED`** when calling your API or `/oauth2/userinfo` with a fresh JWT | You passed the OIDC **`id_token`** (`token_use: "id"`, `aud: client_id`) as `Bearer` instead of the **`access_token`** (`typ: "at+jwt"`, `token_use: "access"`). | Pass `tokens.access_token` on API requests; keep `tokens.id_token` strictly inside your RP login callback. |
| **`401 UNAUTHORIZED`** on a `DPoP` token (`sender-constrained token rejected over Bearer` or `htm/htu/ath/jti`) | Token carries `cnf.jkt` but was sent via `Authorization: Bearer ...`, or the `DPoP` proof reused `jti` / included query strings in `htu`. | Switch to `Authorization: DPoP <access_token>` + `DPoP: <fresh_proof>`, generate a fresh UUID `jti` per request, and sign `htu` without query/fragment (`scheme://host[:port]/path`). |
| **`403 BOT_ATTESTATION_REQUIRED`** on `POST /t/{slug}/authn/login` | Headless JSON login called without a single-use `X-Bot-Attestation` ticket. | For browser users, redirect to `/t/{slug}/oauth2/authorize` (Hosted Login UI). For headless CLI/API tests, run `/api/v1/defense/challenge` -> `/verify` first. |
| **`403 FORBIDDEN`** on `/oauth2/token` (`no permitted scopes` / `scope intersection is empty`) | Requested scope is missing from the client app's `allowed_scopes` (or, in RFC 8693, the `subject_token` principal lacks that permission). | Add the scope (or prefix-wildcard `domain:resource:*`) to the app's `allowed_scopes` and principal `permissions`. `iam:*` and `scim:*` scopes require `admin`. |
| **`409 CONFLICT`** (`NONCE_REPLAY_DETECTED` or already-consumed refresh token) | Reused single-use `X-Bot-Attestation`, `authorization_code`, or `refresh_token` (reusing a rotated refresh token kills the entire `family_id` and session!). | Guard concurrent `refresh_token` calls in your BFF with a per-session mutex; never reuse BotDefense tickets. |
| **`422 AUTHZ_SCHEMA_CYCLE`** or **`422 AUTO_MERGE_FORBIDDEN`** | Zanzibar DSL contains a circular relation graph, or upstream IdP payload set `"auto_merge_by_email": true`. | Break the cycle in `schema_dsl` before `PUT /authz/schema`; keep `"auto_merge_by_email": false` (`AD-07`). |
| **`HTTP 431`** or **`502 Bad Gateway`** on NGINX / Envoy / ALB | Stacked a full PQC `access_token` (`~5.1 KB`) + `ML-DSA-65` `DPoP` proof (`~7.3 KB`), exceeding `12.4 KB` across `8 KB` proxy header buffers. | Use **Profile 1** (`RFC 10073` `at+jwt` + `Ed25519` `DPoP` `~5.7 KB`) or **Profile 2** (compact `EdDSA` `at+jwt` with `cnf.jkt` + `ML-DSA-65` `DPoP` `~7.9 KB`). |
