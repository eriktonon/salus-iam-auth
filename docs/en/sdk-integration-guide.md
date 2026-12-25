# SDK and OIDC Integration Guide: Salus IAM Auth (Sovereign IAM runtime)

This guide presents four reproducible recipes for attaching web/mobile applications, standard OIDC Relying Parties (GitLab, Grafana, Kubernetes), Rust microservices/AI agents, and external identity providers to the **Salus IAM Auth** API (runtime **Sovereign IAM**, `:8460` REST/OIDC/SCIM and `:8461` HTTP/2 gRPC AuthZ). The local template serves HTTP on `:8460` when `IAM_TLS_ENABLED=false`; HTTPS applies when TLS is enabled. Consumers such as Aegis and Wally West operate as Relying Party + PEP; see [salus-consumer-contract.md](contracts/salus-consumer-contract.md).

> **Reference contracts:** [sovereign-iam-api-contract.md](contracts/sovereign-iam-api-contract.md) · [openapi-v1.yaml](../contracts/openapi-v1.yaml) · [authz-v1.proto](../contracts/authz-v1.proto) · [crates/iam-pqc-sdk](../../crates/iam-pqc-sdk/src/lib.rs)

---

## Integration Choice Matrix

| Consumer Profile | Credential Format | Verification | Recommended Authorization | Recipe |
|---|---|---|---|---|
| **Web SPA / Mobile + BFF** | Opaque Phantom cookie `256-bit` (`sovereign_iam_sid`, `~135 B`) + OAuth 2.1 PAR/PKCE `S256` | Session on the BFF (`/authn/me` or `/oauth2/introspect`) | REST `/authz/check` or BFF -> S2S translation | [Recipe 1](#recipe-1-web-spa-and-bff-with-phantom-cookie-and-oidc-pkce-s256) |
| **Standard OIDC Relying Party** (GitLab, Grafana, K8s, ArgoCD) | RFC 7519 **3-part** JWT `EdDSA` (`~620 B`) | `GET /t/{slug}/.well-known/jwks.json` (`OKP` `Ed25519`) | Standard OIDC `scope` / `direct_roles` claims | [Recipe 2](#recipe-2-standard-oidc-relying-parties-and-corporate-federation) |
| **S2S Microservice / Runner / AI Agent** | **4-part** PQC composite token `Ed25519+ML-DSA-65` (`~5.2 KB`, RFC 8693) | Offline Zero-DB (`< 0.25 ms`) via `iam-pqc-sdk` + `/.well-known/pqc-jwks.json` | gRPC `:8461` `AuthzService/Check` with `Zookie` (`< 2 ms`) | [Recipe 3](#recipe-3-rust-microservice-and-ai-agent-with-rfc-8693-iam-pqc-sdk-and-zanzibar-zookie) |
| **Public Forms** (Login, Signup, Recovery) | Single-use ticket `X-Bot-Attestation` (`TTL <= 120 s`) | Server-side `BotDefensePort` before PG16 (`< 0.3 ms`) | Tiers 0 / 1 (LAN Offline WCAG 2.1 AA) / 2 (optional WAN) | [Recipe 4](#recipe-4-protecting-login-and-registration-with-botdefenseport-tiers-0-1-and-2) |

```mermaid
flowchart LR
    SPA["1. Browser SPA / BFF"] -->|"Cookie sovereign_iam_sid (135B) + PAR PKCE S256"| IAM["iam-server (:8460 HTTPS TLS 1.3 X25519MLKEM768)"]
    RP["2. GitLab / Grafana / K8s"] -->|"OIDC Discovery + 3-part EdDSA JWT"| IAM
    BFF_EX["3. BFF / AI Agent"] -->|"RFC 8693 Token Exchange"| IAM
    IAM -->|"4-part Ed25519+ML-DSA-65"| S2S["Consumer Microservice"]
    S2S -->|"verify_hybrid_pqc_token (< 0.25 ms, Zero-DB)"| SDK["iam-pqc-sdk + pqc-jwks.json"]
    S2S -->|"gRPC :8461 Check + X-Authz-Zookie (< 2 ms)"| GRPC["iam-server (:8461 HTTP/2 gRPC)"]
```

---

## Common Prerequisite: Create a Tenant and Register a Client Application

Before integrating any client, provision an isolated tenant (or reuse an existing one) and register the `client_id` with `Idempotency-Key`:

```bash
export IAM_URL="https://iam.example.internal:8460"
export ADMIN_TOKEN="<TOKEN_ADMIN_TENANTS_WRITE>"

# 1. Create an isolated tenant with Ed25519 + ML-DSA-65 keys sealed by HttpKvVaultAdapter (Vault KV v2)
TENANT_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "acme-prod",
    "display_name": "Acme Production Realm",
    "allow_self_registration": false,
    "session_ttl_seconds": 28800,
    "bot_defense_mode": "sovereign_lan_offline"
  }')"

export TENANT_ID="$(printf '%s' "${TENANT_RESP}" | jq -r '.id')"

# 2. Register a client application (app_kind: public_spa_mobile | confidential_web | s2s_pqc_service)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "acme-portal-bff",
    "app_kind": "confidential_web",
    "redirect_uris": ["https://portal.acme.internal/auth/callback"],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["openid", "profile", "email", "orders:read", "orders:approve"]
  }' | jq .
```

> **Attention (`client_secret_once`):** For `confidential_web` and `s2s_pqc_service`, the `client_secret_once` field is returned only in the `201 Created` response and stored sealed. Record it immediately in your HTTP KV v2 Vault (HashiCorp Vault or OpenBao).

---

## Recipe 1: Web SPA and BFF with Phantom Cookie and OIDC PKCE `S256`

### Why Phantom Cookie + OAuth 2.1 PAR/PKCE `S256`

Browsers discard HTTP cookies above `4,096 Bytes` (RFC 6265), which makes it impossible to store `ML-DSA-65` signatures (`3,309 B`) in the `Set-Cookie` header. To respect that physical limit, Salus IAM Auth issues only the opaque cookie `sovereign_iam_sid` to the browser (`256 bits` CSPRNG, `43` Base64URL characters, `~135 B` total with `HttpOnly; Secure; SameSite=Strict`) and persists only its `SHA-256` hash in `authn.sessions`. OAuth 2.1 forbids `Implicit Flow` and `PKCE plain`: every client (public and confidential) uses `code_challenge_method = "S256"` with **Pushed Authorization Requests (PAR, RFC 9126)**.

### Step 1.1: Generate a PKCE `S256` Pair and Register `PAR` (`POST /oauth2/par`)

```bash
# Generate code_verifier (43..128 Base64URL chars) and code_challenge = BASE64URL(SHA256(verifier))
CODE_VERIFIER="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')"
CODE_CHALLENGE="$(printf '%s' "${CODE_VERIFIER}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

PAR_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/t/acme-prod/oauth2/par" \
  -H "Content-Type: application/json" \
  -d "{
    \"client_id\": \"acme-portal-bff\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://portal.acme.internal/auth/callback\",
    \"response_type\": \"code\",
    \"scope\": \"openid profile email orders:read\",
    \"state\": \"$(uuidgen)\",
    \"nonce\": \"$(uuidgen)\",
    \"code_challenge\": \"${CODE_CHALLENGE}\",
    \"code_challenge_method\": \"S256\"
  }")"

REQUEST_URI="$(printf '%s' "${PAR_RESP}" | jq -r '.request_uri')"
# Example: urn:ietf:params:oauth:request_uri:0193cf91-8800-7000-8a00-112233445566 (TTL 60 s)
```

### Step 1.2: Authenticate the User (Argon2id or FIDO2 Passkey) and Receive the Phantom Cookie

First obtain an `X-Bot-Attestation` ticket (detailed in [Recipe 4](#recipe-4-protecting-login-and-registration-with-botdefenseport-tiers-0-1-and-2)) and then run login:

```bash
# Option A: Argon2id login (+ optional TOTP) writing Set-Cookie: sovereign_iam_sid=...
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -c /tmp/phantom-cookie.jar \
  -X POST "${IAM_URL}/t/acme-prod/authn/login" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${BOT_ATTESTATION_TOKEN}" \
  -d '{
    "email": "alice@acme.internal",
    "password": "<SENHA_USUARIO>",
    "totp_code": "123456"
  }' | jq .
```

For passwordless login with **FIDO2 / WebAuthn Passkeys** (`amr: ["passkey", "hwk"]`):
1. `POST /t/acme-prod/authn/passkeys/authenticate/begin` -> returns `{ "ceremony_id", "options", "expires_at" }`.
2. The browser runs `navigator.credentials.get({ publicKey: options })`.
3. `POST /t/acme-prod/authn/passkeys/authenticate/finish` sending `{ "ceremony_id", "credential" }` -> validates `rp_id`, `origin` and the anti-clone increment of `sign_count`, then issues the `sovereign_iam_sid` cookie.

### Step 1.3: Issue `authorization_code` and Exchange It for Tokens on the BFF

```bash
# 1. Authorize by presenting the Phantom Cookie (returns 302 redirect with ?code=...&state=...)
AUTH_CODE="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -b /tmp/phantom-cookie.jar -D - -o /dev/null \
  "${IAM_URL}/t/acme-prod/oauth2/authorize?client_id=acme-portal-bff&request_uri=${REQUEST_URI}" \
  | awk -F'code=' '/^location:/I {split($2, a, "&"); gsub(/\r/, "", a[1]); print a[1]}')"

# 2. Exchange code + code_verifier S256 on the BFF
TOKEN_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/t/acme-prod/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"authorization_code\",
    \"client_id\": \"acme-portal-bff\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://portal.acme.internal/auth/callback\",
    \"code\": \"${AUTH_CODE}\",
    \"code_verifier\": \"${CODE_VERIFIER}\"
  }")"
```

### Step 1.4: Single-Use Refresh Token Rotation and Logout (`AD-06`)

Every `refresh_token` is **single-use** and belongs to a `family_id`. If the BFF or an attacker presents a `refresh_token` that has already been rotated (`consumed_at IS NOT NULL`), Salus IAM Auth fires `REFRESH_TOKEN_REUSE_DETECTED` and atomically revokes the entire `family_id` together with the bound Phantom session `sovereign_iam_sid` (`AD-06`). Ensure on the BFF that concurrent refresh calls use a per-session mutex. To end the session explicitly, call `POST /t/acme-prod/authn/logout` sending the `sovereign_iam_sid` cookie (`204 No Content`).

---

## Recipe 2: Standard OIDC Relying Parties and Corporate Federation

External systems that implement only RFC 7519 (3-part JWTs) consume the tenant's standard OIDC endpoints without patches or custom plugins:

| Public OIDC Endpoint | Per-Tenant URL |
|---|---|
| OpenID Discovery 1.0 | `https://iam.example.internal:8460/t/{tenant_slug}/.well-known/openid-configuration` |
| Classic JWKS (`OKP Ed25519` / `EdDSA`) | `https://iam.example.internal:8460/t/{tenant_slug}/.well-known/jwks.json` |

### 2.1. GitLab Self-Managed (`/etc/gitlab/gitlab.rb`)

```ruby
gitlab_rails['omniauth_allow_single_sign_on'] = ['openid_connect']
gitlab_rails['omniauth_block_auto_created_users'] = false
# Never enable auto_link_user by mutable email without an immutable OIDC binding
gitlab_rails['omniauth_providers'] = [
  {
    name: 'openid_connect',
    label: 'Salus IAM Auth',
    args: {
      name: 'openid_connect',
      scope: ['openid', 'profile', 'email'],
      response_type: 'code',
      issuer: 'https://iam.example.internal:8460/t/acme-prod',
      discovery: true,
      client_auth_method: 'basic',
      uid_field: 'sub',
      pkce: true,
      client_options: {
        identifier: 'gitlab-oidc-rp',
        secret: '<VAULT_INJECTED_CLIENT_SECRET>',
        redirect_uri: 'https://gitlab.example.internal/users/auth/openid_connect/callback'
      }
    }
  }
]
```

### 2.2. Grafana (`/etc/grafana/grafana.ini`)

```ini
[auth.generic_oauth]
enabled = true
name = Salus IAM Auth
allow_sign_up = true
client_id = grafana-observability-rp
client_secret = $__file{/etc/secrets/sovereign_iam_client_secret}
scopes = openid profile email
auth_url = https://iam.example.internal:8460/t/acme-prod/oauth2/authorize
token_url = https://iam.example.internal:8460/t/acme-prod/oauth2/token
api_url = https://iam.example.internal:8460/t/acme-prod/authn/me
use_pkce = true
tls_client_ca = /etc/sovereign-iam/certs/internal-root-ca.crt
role_attribute_path = contains(direct_roles[*], 'role_admin') && 'Admin' || 'Viewer'
```

### 2.3. Kubernetes `kube-apiserver` (`AuthenticationConfiguration` OIDC)

```yaml
apiVersion: apiserver.config.k8s.io/v1beta1
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://iam.example.internal:8460/t/acme-prod
      audiences:
        - k8s-cluster-apiserver
      certificateAuthority: |
        -----BEGIN CERTIFICATE-----
        <CONTEUDO_INTERNAL_ROOT_CA_CRT>
        -----END CERTIFICATE-----
    claimMappings:
      username:
        claim: sub
        prefix: "salus:"
      groups:
        claim: direct_roles
        prefix: "iam:"
```

### 2.4. Federating Upstream External IdPs (`bc-federation-scim` Anti-Auto-Merge)

When Salus IAM Auth acts as a **Federation Broker** in front of external corporate directories (`entra_oidc_scim`, `ad_ldaps`, `github_oidc`, `google_oidc`, `generic_oidc`), the binding occurs exclusively through the immutable key `(tenant_id, idp_id, issuer, immutable_sub)`.

> **Invariant `AD-07`:** Sending `"auto_merge_by_email": true` is rejected with `422 AUTO_MERGE_FORBIDDEN` (and blocked by a `CHECK` in PostgreSQL 16) to eliminate *Account Takeover* from email collision across providers.

| Provider (`provider_kind`) | Immutable Claim (`immutable_subject_claim`) | Additional Mandatory Requirements |
|---|---|---|
| `entra_oidc_scim` | `oid` | OIDC PKCE `S256` + optional `scim_bearer_vault_ref` for SCIM 2.0 offboarding |
| `ad_ldaps` | `objectGUID` | LDAPS `:636` TLS transport + `base_dn` (automatic RFC 4514/4515 escaping) |
| `github_oidc` | `id` (numeric) | `allowed_github_orgs` list restricted to authorized organizations |
| `google_oidc` | `sub` | Mandatory `hosted_domain` (`hd`) + `email_verified = true` validation |
| `generic_oidc` | `sub` | HTTPS `issuer_or_ldaps_url` validated under `PublicWanClient` / `SovereignLanClient` |

```bash
# Example: Register Microsoft Entra ID + SCIM 2.0 on the tenant
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/idps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "provider_kind": "entra_oidc_scim",
    "name": "corp-entra-id",
    "enabled": true,
    "issuer_or_ldaps_url": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
    "client_id_or_bind_dn": "99999999-aaaa-bbbb-cccc-dddddddddddd",
    "immutable_subject_claim": "oid",
    "auto_merge_by_email": false,
    "secret_vault_ref": "sovereign-iam/tenants/acme-prod/entra-client-secret",
    "scim_bearer_vault_ref": "sovereign-iam/tenants/acme-prod/entra-scim-token"
  }' | jq .
```

---

## Recipe 3: Rust Microservice and AI Agent with RFC 8693, `iam-pqc-sdk` and Zanzibar `Zookie`

For service-to-service (S2S) calls, CI/CD runners and human-agent delegation, exchange the edge session for a short-lived **4-part Post-Quantum Composite Token (`Ed25519 + ML-DSA-65`)** (`60..900 s`) and validate it offline without touching the database.

```mermaid
sequenceDiagram
    participant Ag as BFF or AI Agent
    participant IAM as iam-server (:8460 / :8461)
    participant Svc as Destination Microservice (iam-pqc-sdk)

    Ag->>IAM: POST /t/acme-prod/oauth2/token (RFC 8693 Token Exchange)
    IAM-->>Ag: 4-part SovereignHybridPQC (Ed25519 + ML-DSA-65, TTL 300s)
    Ag->>Svc: API call + Authorization Bearer <4-part-token> + X-Authz-Zookie: 1048577
    Svc->>Svc: verify_hybrid_pqc_token offline (< 0.25 ms, dual-sig strict)
    Svc->>IAM: gRPC :8461 AuthzService/Check (subject, relation, object, zookie=1048577)
    IAM-->>Svc: CheckResponse (allowed=true, evaluated_zookie=1048577, 410 us)
    Svc-->>Ag: 200 OK
```

### Step 3.1: Issue a 4-Part Composite Token via RFC 8693 Token Exchange

The engine computes the strict intersection `effective_scopes = subject_permissions ∩ client_allowed_scopes ∩ requested_scopes`. If the intersection is empty, it rejects with `403 FORBIDDEN`. For agents or pipelines, optionally bind `delegation_id` and the `artifact_sha256` digest of the authorized artifact:

```bash
HYBRID_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/t/acme-prod/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"client_id\": \"orders-agent-s2s\",
    \"client_secret\": \"${S2S_CLIENT_SECRET}\",
    \"subject_token\": \"${SUBJECT_ACCESS_OR_PHANTOM_TOKEN}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt\",
    \"audience\": \"orders-core-api\",
    \"scope\": \"orders:read orders:approve\",
    \"ttl_seconds\": 300,
    \"delegation_id\": \"0193cf95-0001-7000-8000-112233445566\",
    \"artifact_sha256\": \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"
  }")"

HYBRID_PQC_TOKEN="$(printf '%s' "${HYBRID_RESP}" | jq -r '.access_token')"
# Structure: <b64u_header>.<b64u_claims>.<b64u_ed25519_64B>.<b64u_mldsa65_3309B>
```

### Step 3.2: Offline Zero-DB Verification in Rust with `iam-pqc-sdk`

Add `iam-pqc-sdk` to the consumer microservice `Cargo.toml` (the crate does not pull `sqlx` or database drivers). Cache the public document `GET /t/{slug}/.well-known/pqc-jwks.json` in memory (refreshing every `5 min` or when a new `kid` appears) and validate each request in `< 0.25 ms`:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    AUTHZ_ZOOKIE_HEADER, SdkVerifyError, TokenVerificationOptions, ZookieConsistencyHelper,
    verify_eddsa_oidc_jwt, verify_hybrid_pqc_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument, StandardJwksDocument};
use kernel_types::Zookie;

/// Validates a 4-part Ed25519 + ML-DSA-65 composite token in fail-closed mode.
/// If 1 bit of Ed25519 OR 1 bit of ML-DSA-65 is tampered, returns Err(SdkVerifyError).
pub fn authenticate_s2s_request(
    bearer_token: &str,
    cached_pqc_jwks: &PqcJwksDocument,
    raw_zookie_header: Option<&str>,
) -> Result<(JwtClaims, Option<Zookie>), SdkVerifyError> {
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        Utc::now(),
    );

    let claims = verify_hybrid_pqc_token(bearer_token, cached_pqc_jwks, &opts)?;

    let required_zookie = ZookieConsistencyHelper::parse_header_value(raw_zookie_header)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("{AUTHZ_ZOOKIE_HEADER}: {e}")))?;

    Ok((claims, required_zookie))
}

/// If the endpoint also accepts standard 3-part OIDC JWTs (EdDSA):
pub fn authenticate_oidc_eddsa_fallback(
    bearer_token: &str,
    cached_std_jwks: &StandardJwksDocument,
) -> Result<JwtClaims, SdkVerifyError> {
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        Utc::now(),
    );
    verify_eddsa_oidc_jwt(bearer_token, cached_std_jwks, &opts)
}
```

### Step 3.3: Publish the Zanzibar Schema and Write Tuples with `Zookie`

```bash
# 1. Publish an acyclic schema (rejects relational cycles with 422 AUTHZ_SCHEMA_CYCLE)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X PUT "${IAM_URL}/api/v1/tenants/${TENANT_ID}/authz/schema" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "schema_dsl": "definition user {}\ndefinition group { relation member: user }\ndefinition order {\n  relation approver: user | group#member with lan_or_passkey\n  permission approve = approver\n}\ncaveat lan_or_passkey(allowed_cidrs list<cidr>, required_amr string) {\n  client_ip in allowed_cidrs || required_amr in amr\n}"
  }' | jq .

# 2. Write a relational tuple and capture the new monotonic Zookie
WRITE_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/authz/tuples:write" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "writes": [
      {
        "object": "order:ord-2026-991",
        "relation": "approver",
        "subject": "group:treasury#member",
        "caveat": {
          "name": "lan_or_passkey",
          "params": {
            "allowed_cidrs": ["10.20.30.0/24"],
            "required_amr": "passkey"
          }
        }
      }
    ],
    "deletes": []
  }')"

LAST_ZOOKIE="$(printf '%s' "${WRITE_RESP}" | jq -r '.zookie')"
# Propagate on the HTTP header X-Authz-Zookie to the client/BFF
```

### Step 3.4: Query Authorization `< 2 ms` via REST (`:8460`) or gRPC (`:8461`)

**Via REST (`:8460`):**
```bash
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${HYBRID_PQC_TOKEN}" \
  -H "X-Authz-Zookie: ${LAST_ZOOKIE}" \
  -H "Content-Type: application/json" \
  -d "{
    \"subject\": \"user:${PRINCIPAL_ID}\",
    \"relation\": \"approve\",
    \"object\": \"order:ord-2026-991\",
    \"consistency\": {
      \"mode\": \"at_least_as_fresh\",
      \"zookie\": \"${LAST_ZOOKIE}\"
    },
    \"context\": {
      \"client_ip\": \"10.20.30.94\",
      \"amr\": [\"passkey\"]
    }
  }" | jq .
```

**Via gRPC HTTP/2 Fast-Path (`:8461`, contract [authz-v1.proto](../contracts/authz-v1.proto)):**
- Use `sovereign.iam.authz.v1.AuthzService/Check` (single check) or `AuthzService/BatchCheck` (up to `64` items sharing memoized BFS traversal state in the same call) over TLS 1.3 `X25519MLKEM768` (`kernel_pqc::build_pqc_tls_client_config`).
- Set `Consistency { mode: CONSISTENCY_MODE_AT_LEAST_AS_FRESH, at_least_as_fresh_zookie: zookie.as_u64() }` whenever evaluating permissions immediately after a member/group mutation or access revocation.

---

## Recipe 4: Protecting Login and Registration with `BotDefensePort` (Tiers 0, 1 and 2)

All sensitive public routes (`/t/{slug}/authn/login`, `/t/{slug}/authn/register`, `/t/{slug}/federation/{idp_id}/exchange`) are protected by `BotDefensePort` before touching PostgreSQL 16 or the Argon2id semaphore.

### Per-Tenant Operating Modes (`bot_defense_mode`)

| Mode Configured on the Tenant | Behavior on the Local Network (`10.20.30.0/24`) | Behavior under Total WAN Outage | WCAG 2.1 AA Compliance |
|---|---|---|---|
| `sovereign_lan_offline` | Tiers 0 and 1 only (zero external calls) | `100%` functional (`0` WAN dependency) | Yes (zero visual puzzle, zero PoW) |
| `adaptive_wan_tier2_fallback` | Tiers 0 and 1; Tier 2 only if `risk_score >= 75` | Circuit Breaker automatically falls back to Tier 1 after 3 failures (`<= 1.5 s`) | Yes |
| `strict_wan_fail_closed` | Public signup exposed on the WAN | Blocks (`503 DEPENDENCY_UNAVAILABLE`) if Tier 2 is unreachable under high risk | Yes (via Privacy Pass / Passkey) |

### Step 4.1: Request a Challenge (`POST /api/v1/defense/challenge`)

```bash
CHALLENGE_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/defense/challenge" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_slug": "acme-prod",
    "action": "authn_login",
    "client_capabilities": [
      "hmac_nonce_v1",
      "pqc_device_attest_v1",
      "webauthn_passkey_v1",
      "privacy_pass_v1"
    ]
  }')"

CHALLENGE_ID="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.challenge_id')"
REQUIRED_TIER="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.required_tier')"
NONCE_B64U="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.nonce_b64u')"
HMAC_TAG_B64U="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.hmac_tag_b64u')"
```

### Step 4.2: Solve the Proof According to `required_tier` (`POST /api/v1/defense/verify`)

#### Case A: `required_tier == "tier0_nonce"` (Normal traffic `< 0.1 ms`)
```bash
VERIFY_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/defense/verify" \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": \"${CHALLENGE_ID}\",
    \"tenant_slug\": \"acme-prod\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": \"${NONCE_B64U}\",
      \"hmac_tag_b64u\": \"${HMAC_TAG_B64U}\"
    }
  }")"
```

#### Case B: `required_tier == "tier1_offline_attest"` (`30 <= risk_score < 75` or LAN elevation `< 0.25 ms`)
The client signs `nonce_b64u` with its device key `Ed25519 + ML-DSA-65` under the context `sovereign-iam-bot-attest-v1` (or presents `webauthn_passkey_v1` / `privacy_pass_v1` RFC 9578):
```json
{
  "challenge_id": "0193cf91-1100-7000-9a00-001122334455",
  "tenant_slug": "acme-prod",
  "action": "authn_login",
  "proof": {
    "kind": "pqc_device_attest_v1",
    "nonce_b64u": "8fK9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK4lM",
    "device_ed25519_pub_b64u": "<32B_ED25519_PUB_B64U>",
    "device_mldsa65_pub_b64u": "<1952B_MLDSA65_PUB_B64U>",
    "ed25519_sig_b64u": "<64B_ED25519_SIG_B64U>",
    "mldsa65_sig_b64u": "<3309B_MLDSA65_SIG_B64U>"
  }
}
```

#### Case C: `required_tier == "tier2_external_opt"` (`risk_score >= 75` on optional WAN flow)
Send `"kind": "external_tier2_v1"` with `"external_verifier_token": "<TOKEN>"`. The server validates via `PublicWanClient` with a hard timeout `<= 1,500 ms` and zero borrowed `PgPool` connection.

### Step 4.3: Attach `X-Bot-Attestation` and Handle Error Codes

Extract `attestation_token` (`sat_v1...`, single-use, `TTL <= 120 s`) from the `/verify` response and send it in the `X-Bot-Attestation` header of the protected request.

| HTTP | `error` Code | Cause | Expected Action on the Client / BFF |
|---|---|---|---|
| `403` | `BOT_ATTESTATION_REQUIRED` | Ticket missing, expired, or risk rose requiring Tier 1/Tier 2 | Call `/api/v1/defense/challenge`, fulfill the returned `required_tier` and retry with a new `X-Bot-Attestation`. |
| `409` | `NONCE_REPLAY_DETECTED` | The same `attestation_token` or `nonce_b64u` was sent more than once | Never reuse `X-Bot-Attestation` on HTTP retries; request a new challenge per attempt. |
| `429` | `RATE_LIMITED` | Exceeded Tier 0 RPS budget or queue `> 250 ms` on the Argon2id semaphore | Honor the `Retry-After` header (seconds) with jitter before a new attempt. |
