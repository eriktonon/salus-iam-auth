**Language:** English | [Português (Brasil)](README.pt-BR.md)

# Salus IAM Auth (`v1.0.0`)

**Salus IAM Auth** is a Post-Quantum Multi-Tenant Identity & Access Management (IAM) control plane, OAuth 2.1 / OIDC / FIDO2 Passkeys Primary Identity Provider (IdP), SCIM 2.0 Federation Broker, and Google Zanzibar Hybrid Authorization Engine (`RBAC O(1) + ReBAC Bounded-BFS + ABAC Caveats + Zookie`) written in **Rust 2024** and **PostgreSQL 16** under the **Apache-2.0** license.

The product and public API surface are named **Salus IAM Auth**, while internal workspace crates (`sovereign-iam`, `iam-server`, `iam-worker`, `iam-pqc-sdk`), dedicated ports (`:8460..8469`), and the browser session cookie (`sovereign_iam_sid`) preserve stable runtime identifiers for existing consumers.

Salus IAM Auth is the central IAM engine for new products: Identity Provider (IdP) and Policy Decision Point (PDP). Consumer applications join as Relying Party (RP) and Policy Enforcement Point (PEP). They verify tokens, enforce local resource invariants, and leave password hashing, session mint and Zanzibar decisions to Salus. The short consumer contract is [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md). The minimum onboarding path is [docs/en/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md](docs/en/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

| Attribute | Value |
|---|---|
| Version | `1.0.0` |
| License | [Apache-2.0](LICENSE) |
| Toolchain | Rust `1.88+` (`edition = "2024"`), `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` |
| Database | PostgreSQL `16` (`:8469`, 7 isolated schemas, 26 tables, zero cross-schema foreign keys or `JOIN`s) |
| Post-Quantum Cryptography | NIST FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA-SHAKE-128f`), TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`) |
| Classical Cryptography | `ed25519-dalek 3.0.0`, `x25519-dalek 3.0.0`, `AES-256-GCM`, `Argon2id` (`64 MiB`, `t=3`, `p=1`), `Zeroizing<T>` |
| Runtime Footprint | Headless API-first modular monolith (`:8460` HTTPS REST/OIDC/SCIM, `:8461` HTTP/2 gRPC AuthZ, `127.0.0.1:8462` Prometheus `/metrics`) |

### Implementation Status

| Capability | Status | Reference |
|---|---|---|
| OpenAPI 3.1 Contract, gRPC AuthZ v1 Protobuf, and Architecture Spine (`AD-01..AD-10`) | Implemented (`v1.0.0`) | [docs/contracts/sovereign-iam-api-contract.md](docs/contracts/sovereign-iam-api-contract.md) |
| PostgreSQL 16 Multi-Schema Data Model (`26` tables, `V1..V8` + rollbacks + WORM triggers) | Implemented (`v1.0.0`) | [docs/database-model.md](docs/database-model.md) |
| Post-Quantum Core (`kernel-pqc`: FIPS 203/204/205, fail-closed KATs, CycloneDX 1.6 CBOM) | Implemented (`v1.0.0`) | [crates/kernel-pqc/src/lib.rs](crates/kernel-pqc/src/lib.rs) |
| Anti-SSRF Dual HTTP Guard (`kernel-http-guard`) and Vault KV v2 Envelope Adapter (`kernel-vault`) | Implemented (`v1.0.0`) | [crates/kernel-vault/src/lib.rs](crates/kernel-vault/src/lib.rs) |
| Bounded Contexts (`bc-*`), `iam-server`, `iam-worker`, and Zero-DB `iam-pqc-sdk` | Implemented (`v1.0.0`) | [SPEC.md](SPEC.md) |
| Hardened Container Stack (rootless UID `10001`, read-only rootfs, preflight guard, Prometheus alerts) | Implemented (`v1.0.0`) | [docker-compose.yml](docker-compose.yml) |
| Browser-Redirect Upstream OIDC/OAuth Login Adapters (`idp_hint`, GitHub/Google/Keycloak callbacks) | Planned (Phase 2) | [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](docs/plans/2026-12-20-federated-login-oidc-and-http3.md) |
| Hosted Login UI, Multi-Tenant Admin Web Console, and PKCS#11 HSM Adapter | Planned (Roadmap) | [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) |

---

## Why Salus IAM Auth

### 1. Solving the 3,309-Byte `ML-DSA-65` vs. 4,096-Byte Cookie Limit (`AD-04`)

A raw NIST FIPS 204 `ML-DSA-65` signature occupies `3,309 B` (`~4,412` Base64URL characters). Placing a post-quantum signature inside an HTTP cookie overflows the `4,096 B` RFC 6265 browser ceiling, so browsers silently drop the `Set-Cookie` header. Sending 4-part hybrid tokens directly to standard OIDC Relying Parties also breaks RFC 7519 JWT parsers that expect a 3-part JWS.

Salus IAM Auth resolves both constraints with a **Tri-Modal Split-Token Architecture (`AD-04`)**:

| Credential Modality | Target Consumer | Wire Format & Size | Verification Path |
|---|---|---|---|
| **1. Phantom Session Cookie** | Web SPAs and Mobile BFFs | Opaque 256-bit CSPRNG token (`43` Base64URL chars, `~135 B` total in `Set-Cookie: sovereign_iam_sid`, `HttpOnly; Secure; SameSite=Strict`) | `SHA-256` hash lookup in `authn.sessions` (`Index Only Scan`, `< 0.1 ms`) |
| **2. Classical OIDC JWT** | Standard RFC 7519 Relying Parties (GitLab, Grafana, Kubernetes, ArgoCD) | 3-part JWS `b64u(hdr).b64u(claims).b64u(ed25519)` (`alg: "EdDSA"`, `~620 B`) | `GET /t/{tenant_slug}/.well-known/jwks.json` (`OKP` `Ed25519`) |
| **3. Hybrid PQC Token** | Service-to-Service (S2S) callers, CI runners, and AI agents (via RFC 8693 Token Exchange) | 4-part token `b64u(hdr).b64u(claims).b64u(ed25519).b64u(mldsa65)` (`alg: "Ed25519+ML-DSA-65"`, `typ: "SovereignHybridPQC"`, `~5.2 KB`, TTL `60..900 s`) | Offline Zero-DB verification (`< 0.25 ms`) via `iam-pqc-sdk` + `/t/{tenant_slug}/.well-known/pqc-jwks.json` |

### 2. WCAG 2.1 AA 3-Tier Server-Side BotDefense (`AD-05`)

Visual CAPTCHA puzzles fail WCAG 2.1 AA accessibility requirements, fall to multimodal vision models, and introduce an internet Single Point of Failure (SPOF) when self-hosted networks lose WAN connectivity. Client-side Proof-of-Work loops drain mobile batteries and penalize assistive devices.

`bc-bot-defense` runs at the HTTP edge **before** acquiring a PostgreSQL connection or an Argon2id hashing slot. Tier 0 (`< 0.1 ms`, transparent) evaluates an in-memory sliding-window rate limiter (per IPv4 `/32`, IPv6 `/64`, `sha256(identifier)`, and `tenant_id`), checks the TLS 1.3 `X25519MLKEM768` posture signal, and issues a stateless `HMAC-SHA-256` challenge with `O(1)` single-use replay prevention.

When elevated risk is detected (`30 <= risk_score < 75`) or an offline LAN policy is configured, Tier 1 (`< 0.25 ms`, WCAG 2.1 AA) verifies in `O(1)` a composite `Ed25519 + ML-DSA-65` client attestation, a WebAuthn Passkey assertion, or an RFC 9578 Privacy Pass token without visual puzzles or brute-force PoW. For public WAN deployments (`risk_score >= 75`), Tier 2 (`<= 1,500 ms`) invokes an optional external challenge adapter isolated behind a DNS-pinned anti-SSRF HTTP client and a 3-failure circuit breaker while holding zero database connections.

### 3. Seven Isolated PostgreSQL 16 Schemas & Resource Bulkheads (`AD-03`)

Persistence is partitioned into **7 isolated PostgreSQL 16 schemas** (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`) totaling **26 tables** (`migrations/V1..V8`, each paired with a deterministic rollback in `migrations/rollback/`). Bounded Contexts reference external identifiers as validated UUID v7 values at the application boundary without cross-schema foreign keys or `JOIN`s, eliminating cross-domain lock contention while intra-schema child tables enforce composite `(tenant_id, parent_id)` foreign keys against cross-tenant data association.

PostgreSQL runs with `max_connections = 60` (`iam-server <= 20`, `iam-worker <= 8`, plus administrative headroom), and no SQL connection or transaction is ever held across external Vault, OIDC, LDAPS, or webhook calls. Concurrent Argon2id password hashing is capped by an 8-slot `tokio::sync::Semaphore` (`8 * 64 MiB = 512 MiB` peak RAM); queue wait times above `250 ms` fail fast with `429 RATE_LIMITED` (`Retry-After: 2`).

### 4. Fail-Closed NIST KATs, CycloneDX 1.6 CBOM & SLH-DSA WORM Audit (`AD-02`, `AD-10`)

Both `iam-server` and `iam-worker` execute `kernel_pqc::verify_nist_kats()` at startup before opening TCP listeners. Any mismatch in NIST FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65`), or FIPS 205 (`SLH-DSA-SHAKE-128f`) Known Answer Tests aborts startup in `< 150 ms`. Private keys and master seeds reside in `Zeroizing<T>` buffers and are wrapped via Hybrid Envelope Encryption (`X25519 + ML-KEM-768/1024 -> HKDF-SHA3-256 -> AES-256-GCM`) bound to canonical per-tenant AAD (`tenant_id || purpose || record_id`) and anchored in an HTTP KV v2 secret store (HashiCorp Vault or OpenBao).

Active cryptographic suites, key lifetimes, and KAT status are exported on demand as a **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)** at `GET /api/v1/pqc/cbom`. Security events are appended to a `SHA3-256` hash-chained ledger (`audit.events`, protected by PostgreSQL triggers blocking `UPDATE`, `DELETE`, and `TRUNCATE`) and asynchronously batch-anchored by `iam-worker` using `Ed25519 + ML-DSA-65` plus stateless hash-based **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (`17,088 B`) signatures.

### 5. Zero-DB Offline Verification (`iam-pqc-sdk`) & `< 2 ms` Zanzibar AuthZ (`AD-08`)

Downstream Rust services verify tokens locally in `< 0.25 ms` using `iam-pqc-sdk` without linking `sqlx` or querying Salus on every call. Hybrid 4-part verification checks both `Ed25519::verify_strict` and `ML-DSA-65`, failing closed if either signature is invalid.

For fine-grained permissions, `bc-authz-zanzibar` compiles tenant schemas via static DAG topological sort (rejecting cycles with `422 AUTHZ_SCHEMA_CYCLE`), evaluates direct tenant RBAC roles in `O(1)` (`< 0.25 ms`), traverses hierarchical ReBAC graphs via memoized `Bounded-BFS` (`max_depth = 10`, `max_fanout_visited = 2,048`, `p95 < 2.0 ms`), evaluates typed ABAC caveats (`ip_cidr`, `time_window`, `amr_level`), and enforces monotonic `Zookie (u64)` causal consistency against stale cache reads (*New Enemy Problem*).

---

## System Architecture

The control plane is structured as a Clean / Hexagonal modular monolith in a 15-member Cargo workspace. CI enforces three compile-time boundary rules: zero `bc-X -> bc-Y` imports, zero `kernel-* -> bc-*` imports, and zero `sqlx` or `bc-*` dependencies inside `iam-pqc-sdk`.

```mermaid
flowchart TB
    subgraph Consumers["Clients, Relying Parties & Upstream Providers"]
        WEB["Web SPA / Mobile BFF (135B Phantom Cookie + Passkeys)"]
        OIDCRP["OIDC Relying Parties: GitLab, Grafana, K8s (3-part EdDSA JWT)"]
        S2S["S2S Microservices, CI/CD & AI Agents (4-part Ed25519 + ML-DSA-65)"]
        IDPS["Upstream IdPs: Entra ID, AD LDAPS :636, GitHub, Google, Generic OIDC"]
    end

    subgraph Runtime["Composition Roots (:8460..8462)"]
        SRV["iam-server (:8460 HTTPS REST/OIDC/SCIM + :8461 gRPC AuthZ + :8462 /metrics)"]
        WRK["iam-worker (Background Daemon: Outbox SKIP LOCKED + SLH-DSA WORM)"]
    end

    subgraph Contexts["Bounded Contexts (crates/bc-* | Zero Cross-Import)"]
        BCT["bc-tenants (schema: tenants)"]
        BCD["bc-bot-defense (schema: defense)"]
        BCA["bc-authn-oidc (schema: authn)"]
        BCF["bc-federation-scim (schema: federation)"]
        BCZ["bc-authz-zanzibar (schema: authz)"]
        BCW["bc-audit-worm (schema: audit)"]
    end

    subgraph SharedKernel["Shared Kernel & Offline SDK (crates/kernel-* + iam-pqc-sdk)"]
        KP["kernel-pqc (FIPS 203/204/205 + dalek 3.0.0 + KATs + CBOM 1.6)"]
        KHG["kernel-http-guard (PublicWanClient Anti-SSRF + SovereignLanClient)"]
        KV["kernel-vault (Envelope AAD + HttpKvVaultAdapter Vault/OpenBao KV v2)"]
        KO["kernel-outbox (schema: kernel | CloudEvents v1.0 + DLQ)"]
        KOB["kernel-observability + kernel-types"]
        SDK["iam-pqc-sdk (Zero-DB Offline Verifier < 0.25 ms)"]
    end

    subgraph Backing["Persistence, Secret Store & Audit Sinks"]
        PG["PostgreSQL 16 (:8469 | 7 Isolated Schemas / 26 Tables)"]
        VAULT["HTTP KV v2 Vault (HashiCorp Vault / OpenBao)"]
        WORM["S3 WORM Object Storage + SIEM Syslog"]
    end

    WEB --> SRV
    OIDCRP --> SRV
    S2S --> SRV
    S2S -.-> SDK
    SDK --> KP

    SRV --> BCD
    SRV --> BCT
    SRV --> BCA
    SRV --> BCF
    SRV --> BCZ
    SRV --> BCW

    WRK --> KO
    WRK --> BCW
    WRK --> BCF
    WRK --> BCT
    WRK --> BCD

    BCT --> SharedKernel
    BCD --> SharedKernel
    BCA --> SharedKernel
    BCF --> SharedKernel
    BCZ --> SharedKernel
    BCW --> SharedKernel

    BCF --> IDPS
    Contexts --> PG
    KO --> PG
    KV --> VAULT
    WRK --> WORM
```

### Dedicated Port Allocation (`:8460..8469`) & Resource Limits

| Bind / Port | Container / Binary | Protocol & Transport | PG16 Pool / Memory Ceiling | Operational Role |
|---|---|---|---|---|
| `0.0.0.0:8460` | `iam-server` (`sovereign_iam_server`) | HTTPS over TLS 1.3 `X25519MLKEM768` (or HTTP in local dev when `IAM_TLS_ENABLED=false`) | `max = 20` / `768 MiB` | Admin REST API, OIDC Discovery, OAuth 2.1 (`PAR` / `PKCE S256` / RFC 8693), WebAuthn Passkeys, `BotDefensePort`, SCIM 2.0, and AuthZ REST |
| `0.0.0.0:8461` | `iam-server` (`sovereign_iam_server`) | HTTP/2 gRPC over TLS 1.3 `X25519MLKEM768` | *(shared with `:8460`)* | `sovereign.iam.authz.v1.AuthzService` (`Check`, `BatchCheck`, `Expand`, `ListObjects`, `LookupSubjects`, `WriteTuples`, `IntrospectToken`) |
| `127.0.0.1:8462` | `iam-server` / internal `iam-worker` probe | Loopback HTTP | N/A | Host-local Prometheus `/metrics`, `/health`, and `/ready` |
| *(zero host ports)* | `iam-worker` (`sovereign_iam_worker`) | Internal bridge background daemon | `max = 8` / `256 MiB` | `kernel.outbox_events` (`FOR UPDATE SKIP LOCKED`) dispatch, `SLH-DSA` WORM batch anchoring, SCIM retries, and expired nonce/JTI cleanup |
| `127.0.0.1:8469` | `sovereign-iam-db` (`sovereign_iam_db`) | PostgreSQL 16 (`scram-sha-256`) | `max = 60` / `1024 MiB` | Dedicated PostgreSQL 16 instance hosting all 7 isolated schemas |

---

## Quickstart (Docker Compose)

### Prerequisites

- Linux host with at least `2,560 MiB` available RAM (`1024 MiB` PostgreSQL 16 + `768 MiB` `iam-server` + `256 MiB` `iam-worker` + OS reserve). On zero-swap hosts, `deploy/preflight-check.sh` requires `>= 16,000 MiB` total RAM by default (overrideable via `MIN_ZEROSWAP_TOTAL_RAM_MIB`).
- Docker Engine `27+` and Docker Compose v2.
- `openssl`, `curl`, and `jq` (`postgresql-client-16` with `pg_dump` and `pg_restore` is required on the host when running `./scripts/db-backup.sh`).
- Ports `:8460..8469` free on the host.

### 1. Clone the Repository

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth
```

### 2. Populate `.env` and Optional Local TLS Certificates

`docker-compose.yml` enforces fail-closed `${VAR:?}` interpolation on critical secrets, and `deploy/preflight-check.sh` blocks startup if any `CHANGE_ME_*` placeholder remains in `.env`.

```bash
cp .env.example .env

# Generate high-entropy CSPRNG secrets and replace all CHANGE_ME_* placeholders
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

Local quickstart testing without an external Vault server starts with `IAM_TLS_ENABLED=false` in `.env.example` and derives deterministic key-encryption material from `IAM_PQC_MASTER_SEED_HEX`. To enable native TLS 1.3 `X25519MLKEM768` on `:8460` and `:8461` in production, generate or mount X.509 certificates (valid for at least 7 days), mount them into the container, and set `IAM_TLS_ENABLED=true`:

```bash
mkdir -p ./certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout ./certs/iam-server.key \
  -out ./certs/iam-server.crt
chmod 0400 ./certs/iam-server.key
```

### 3. Run Preflight Checks and Start the Stack

```bash
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d --build
```

### 4. Verify Health, Bootstrap Root Tenant, Discovery, and CycloneDX 1.6 CBOM

```bash
# Load generated bootstrap token from .env
set -a && . ./.env && set +a

# 1. Verify fail-closed NIST FIPS 203/204/205 KAT self-test (pqc_kat_verified: true)
curl -fsS http://127.0.0.1:8460/health | jq .

# 2. Verify PostgreSQL 16 connectivity, secret store posture, and Outbox lag
curl -fsS http://127.0.0.1:8460/ready | jq .

# 3. Bootstrap the root tenant and initial Ed25519 + ML-DSA-65 signing keypair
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

# 4. Inspect tenant OIDC Discovery metadata
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/openid-configuration | jq .

# 5. Complete Tier 0 BotDefense attestation, sign in, and export the CycloneDX 1.6 CBOM
CHALLENGE="$(curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/challenge \
  -H "Content-Type: application/json" \
  -d '{"tenant_slug":"acme-root","action":"authn_login","client_capabilities":["hmac_nonce_v1"]}')"

ATTEST="$(curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/verify \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": $(printf '%s' "$CHALLENGE" | jq '.challenge_id'),
    \"tenant_slug\": \"acme-root\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": $(printf '%s' "$CHALLENGE" | jq '.nonce_b64u'),
      \"hmac_tag_b64u\": $(printf '%s' "$CHALLENGE" | jq '.hmac_tag_b64u')
    }
  }" | jq -r '.attestation_token')"

curl -fsS -c /tmp/salus-cookie.jar -X POST http://127.0.0.1:8460/t/acme-root/authn/login \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d "{\"email\":\"admin@example.internal\",\"password\":\"${ADMIN_PASS}\"}" | jq .

curl -fsS -b /tmp/salus-cookie.jar http://127.0.0.1:8460/api/v1/pqc/cbom | jq .
rm -f /tmp/salus-cookie.jar
```

### 5. Create a Verified PostgreSQL 16 Snapshot Backup

```bash
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag initial-bootstrap
```

---

## Integrating Consumers & Wally West CI/CD

Full recipes with curl payloads and configuration snippets are maintained in [docs/sdk-integration-guide.md](docs/sdk-integration-guide.md) and [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md).

### 1. Standard OIDC Relying Parties (GitLab, Grafana, Kubernetes, Web BFFs)

Standard OAuth 2.1 / OIDC Relying Parties point directly to the tenant issuer URL `https://<salus-host>:8460/t/<tenant>`, discovering metadata at `GET /t/<tenant>/.well-known/openid-configuration` and classical 3-part `EdDSA` keys at `GET /t/<tenant>/.well-known/jwks.json`.

Clients push authorization parameters to `POST /t/<tenant>/oauth2/par` with `code_challenge_method = "S256"` (mandatory for all public and confidential clients), redirect to `GET /t/<tenant>/oauth2/authorize`, and exchange the single-use code at `POST /t/<tenant>/oauth2/token`. Browser frontends never store JWTs in `localStorage`; they rely on a same-origin BFF session backed by the `~135 B` `sovereign_iam_sid` Phantom cookie.

### 2. Rust Microservices & AI Agents (`iam-pqc-sdk` + gRPC `:8461`)

Service-to-service callers exchange an edge token or client credentials at `POST /t/<tenant>/oauth2/token` using `grant_type = "urn:ietf:params:oauth:grant-type:token-exchange"` (`requested_token_type = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt"`) to obtain a short-lived (`60..900 s`) 4-part `Ed25519 + ML-DSA-65` token. Downstream Rust services verify the token offline in `< 0.25 ms` without database dependencies:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    AUTHZ_ZOOKIE_HEADER, SdkVerifyError, TokenVerificationOptions, ZookieConsistencyHelper,
    verify_hybrid_pqc_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument};
use kernel_types::Zookie;

pub fn verify_s2s_request(
    bearer_token: &str,
    cached_pqc_jwks: &PqcJwksDocument,
    raw_zookie_header: Option<&str>,
) -> Result<(JwtClaims, Option<Zookie>), SdkVerifyError> {
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        Utc::now(),
    );

    // Fails closed if either Ed25519 (strict) or ML-DSA-65 (FIPS 204) fails verification
    let claims = verify_hybrid_pqc_token(bearer_token, cached_pqc_jwks, &opts)?;
    let zookie = ZookieConsistencyHelper::parse_header_value(raw_zookie_header)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("{AUTHZ_ZOOKIE_HEADER}: {e}")))?;

    Ok((claims, zookie))
}
```

Relationship-based permission checks pass `zookie` to `POST /api/v1/tenants/{tenant_id}/authz/check` or the low-latency HTTP/2 gRPC service `sovereign.iam.authz.v1.AuthzService/Check` on `:8461` ([docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto)).

### 3. Connecting Wally West CI/CD

Register a confidential application (`app_kind: "confidential_web"` or `"s2s_pqc_service"`) in your target tenant via `POST /api/v1/tenants/{tenant_id}/apps`, then configure the **Wally West** CI/CD control plane environment variables:

```dotenv
WALLY_SALUS_ISSUER_URL=https://<salus-host>:8460/t/<tenant>
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<client_id_from_salus>
WALLY_SALUS_CLIENT_SECRET=<client_secret_once_from_salus>
WALLY_SALUS_REQUIRED=true
```

Wally West uses the tenant issuer URL to discover OIDC/PQC endpoints, gates operator logins through `BotDefensePort` and Phantom/BFF sessions, and validates S2S pipeline runner tokens and introspection calls against `WALLY_SALUS_AUDIENCE`.

---

## Workspace Layout & Bounded Contexts

```text
salus-iam-auth/
├── ARCHITECTURE-SPINE.md                 # Frozen architectural decisions (AD-01..AD-10) & crate boundaries
├── SPEC.md                               # Functional capabilities (CAP-01..CAP-08) & acceptance criteria
├── Cargo.toml                            # 15-member Rust 2024 workspace (dalek 3.0, fips203/204, slh-dsa, rustls)
├── Dockerfile                            # Multi-stage rootless build (UID 10001, Full RELRO, BIND_NOW, zero OpenSSL)
├── docker-compose.yml                    # Production Compose stack (:8460..8469, read-only rootfs, fail-closed env)
├── .env.example                          # Hardened environment template
├── bins/                                 # Executable composition roots (iam-server, iam-worker)
├── crates/                               # 6 kernel-* crates, iam-pqc-sdk, and 6 bc-* Bounded Contexts
├── migrations/                           # PostgreSQL 16 migrations V1..V8 + migrations/rollback/V1..V8
├── deploy/                               # preflight-check.sh & prometheus-alerts.yml (11 SLO/security alert rules)
├── scripts/                              # db-backup.sh (umask 077 custom dump + plain DDL + SHA-256 manifest)
├── CHANGELOG.md                          # Keep a Changelog history (v1.0.0 includes the bilingual docs tree)
└── docs/                                 # Long contracts plus 28 operational guides in docs/ (PT) and docs/en/ (EN)
```

### All 15 Cargo Workspace Crates & Binaries

| Crate / Binary | Layer | PostgreSQL Schema | Single Responsibility |
|---|---|---|---|
| `kernel-types` | Shared Kernel | None | Strongly typed IDs (`TenantId`, `PrincipalId`, `SessionId`, `Zookie`, `VaultRef`), pagination, and `KernelError` |
| `kernel-pqc` | Shared Kernel | None | NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA`), `dalek 3.0.0`, TLS 1.3 `X25519MLKEM768`, fail-closed KATs, CycloneDX 1.6 CBOM |
| `kernel-http-guard` | Shared Kernel | None | `PublicWanClient` (DNS-pinned anti-SSRF blocking RFC1918/IMDS/NAT64, zero redirects) and `SovereignLanClient` (CIDR allowlist + internal Root CA) |
| `kernel-vault` | Shared Kernel | None | `SecretStorePort`, `PqcEnvelopeVault` (per-tenant AAD), and `HttpKvVaultAdapter` (HashiCorp Vault / OpenBao KV v2) |
| `kernel-outbox` | Shared Kernel | `kernel` | Transactional Outbox (`CloudEvents v1.0`), `FOR UPDATE SKIP LOCKED` worker queue, Dead-Letter Queue (`dlq_events`), and `InboxDeduplicator` |
| `kernel-observability` | Shared Kernel | None | Structured JSON tracing, W3C `traceparent` / `X-Correlation-Id` middleware, OWASP HTTP headers, Prometheus metrics, `/health` and `/ready` |
| `iam-pqc-sdk` | Consumer SDK | None | Zero-DB offline verifier for 3-part `EdDSA` JWTs, 4-part `Ed25519 + ML-DSA-65` hybrid tokens, `SLH-DSA` WORM proofs, and `X-Authz-Zookie` |
| `bc-tenants` | Bounded Context | `tenants` | Root bootstrap, multi-tenant lifecycle, OAuth 2.1 / S2S client apps, and zero-downtime key rotation (`active` / `next` / `retiring`) |
| `bc-bot-defense` | Bounded Context | `defense` | 3-Tier server-side `BotDefensePort` (sliding-window rate limits, single-use HMAC nonces, offline PQC/Passkey/Privacy Pass attestations, Tier 2 circuit breaker) |
| `bc-authn-oidc` | Bounded Context | `authn` | Argon2id semaphore bulkhead, FIDO2/WebAuthn Passkeys, OAuth 2.1 (`PAR`, mandatory `PKCE S256`, refresh family reuse kill), Split-Token & RFC 8693 |
| `bc-federation-scim` | Bounded Context | `federation` | Upstream IdP connectors (Entra ID, AD LDAPS `:636`, GitHub, Google, Generic OIDC), anti-auto-merge invariant, and atomic SCIM 2.0 provisioning/offboarding |
| `bc-authz-zanzibar` | Bounded Context | `authz` | Static DAG schema compiler, `O(1)` RBAC fast-path, memoized `Bounded-BFS` ReBAC (`max_depth = 10`), typed ABAC caveats, and monotonic `Zookie` |
| `bc-audit-worm` | Bounded Context | `audit` | Append-only `SHA3-256` hash-chained security event ledger, Merkle batch builder, and `SLH-DSA-SHAKE-128f` WORM anchor records |
| `iam-server` | Composition Root | *(via `bc-*`)* | Binary serving `:8460` HTTPS REST/OIDC/SCIM, `:8461` HTTP/2 gRPC `AuthzService`, and `127.0.0.1:8462` Prometheus `/metrics` |
| `iam-worker` | Composition Root | *(via `kernel`/`bc-*`)* | Background daemon (zero exposed host ports) draining `kernel.outbox_events` and sealing `SLH-DSA` WORM audit batches |

---

## API & gRPC Surface Summary

Full payload schemas and error codes are specified in [docs/contracts/sovereign-iam-api-contract.md](docs/contracts/sovereign-iam-api-contract.md), [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml), and [docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto).

| Domain | Method & Path / Service | Auth | Purpose |
|---|---|---|---|
| **Probes** | `GET /health` · `GET /ready` | Public | Liveness (`pqc_kat_verified`), PostgreSQL 16 health, Vault KV v2 health, and Outbox lag |
| **PQC & CBOM** | `GET /api/v1/pqc/posture` · `GET /api/v1/pqc/cbom` | Session / Bearer | Active NIST FIPS 203/204/205 suites, `dalek 3.0.0` metadata, and **CycloneDX 1.6 CBOM** (`iam:admin` / `iam:audit:read`) |
| **Tenants & Keys** | `POST /api/v1/bootstrap` · `GET\|POST /api/v1/tenants` · `GET\|POST /api/v1/tenants/{id}/apps` · `POST /api/v1/tenants/{id}/keys:rotate` | Setup Token / Bearer | Root tenant bootstrap, tenant provisioning, client app registration, and zero-downtime key rotation |
| **Directory Admin** | `GET\|POST /api/v1/tenants/{id}/users` · `PATCH\|DELETE /api/v1/tenants/{id}/users/{principal_id}` | Session / Bearer (`iam:admin`) | Tenant user directory administration and role management |
| **Bot Defense** | `POST /api/v1/defense/challenge` · `POST /api/v1/defense/verify` | Public | WCAG 2.1 AA non-visual challenge and single-use `X-Bot-Attestation` issuance |
| **Discovery** | `GET /t/{slug}/.well-known/{openid-configuration,jwks.json,pqc-jwks.json}` | Public | Tenant OIDC Discovery metadata, 3-part `OKP Ed25519` JWKS, and 4-part `PQC-COMPOSITE` JWKS |
| **AuthN & Passkeys** | `POST /t/{slug}/authn/{register,login,logout}` · `GET /t/{slug}/authn/me` · `POST /t/{slug}/authn/passkeys/{register,authenticate}/{begin,finish}` | Public + `BotDefensePort` / Session | Argon2id login, WebAuthn FIDO2 Passkey ceremonies, profile inspection, and `135 B` Phantom cookie issuance |
| **OAuth 2.1 & PQC** | `POST /t/{slug}/oauth2/{par,token,introspect,revoke}` · `GET /t/{slug}/oauth2/authorize` | Client Auth / Session / S2S | RFC 9126 `PAR`, mandatory `PKCE S256`, refresh token family rotation, RFC 7662/7009, and **RFC 8693 Hybrid PQC Token Exchange** |
| **Federation & SCIM** | `GET\|POST /api/v1/tenants/{id}/idps` · `POST /api/v1/tenants/{id}/scim/tokens` · `POST /t/{slug}/federation/{idp_id}/exchange` · `/t/{slug}/scim/v2/{Users,Groups}` | Bearer / `BotDefensePort` / SCIM | Upstream IdP management (anti-auto-merge enforced), SCIM token issuance, and atomic SCIM 2.0 provisioning/offboarding |
| **Zanzibar AuthZ** | `PUT /api/v1/tenants/{id}/authz/schema` · `POST /api/v1/tenants/{id}/authz/{tuples:write,check,batch-check,expand,list-objects}` | Bearer / S2S | Acyclic schema publishing, tuple mutations returning monotonic `Zookie`, and `< 2 ms` hybrid evaluation |
| **gRPC AuthZ** | `:8461` `sovereign.iam.authz.v1.AuthzService/{Check,BatchCheck,Expand,ListObjects,LookupSubjects,WriteTuples,IntrospectToken}` | Bearer (EdDSA / Hybrid PQC) | Low-latency HTTP/2 binary authorization and token introspection channel |
| **WORM Audit** | `GET /api/v1/tenants/{id}/audit/anchors` | Bearer (`iam:audit:read`) | Read-only Merkle batch anchor receipts signed with `Ed25519 + ML-DSA-65` and `SLH-DSA-SHAKE-128f` |

---

## Configuration Reference

See [.env.example](.env.example) for the complete template.

| Variable | Required in Compose | Default | Description |
|---|---|---|---|
| `POSTGRES_PASSWORD` | Yes (`${:?}` fail-closed) | *(none)* | 256-bit `scram-sha-256` password for PostgreSQL 16 |
| `IAM_VAULT_TOKEN` | Yes (`${:?}` fail-closed) | *(none)* | Access token for the HTTP KV v2 Vault mount (`IAM_VAULT_KEK_MOUNT`) |
| `IAM_PQC_MASTER_SEED_HEX` | Yes (`${:?}` fail-closed) | *(none)* | Hex-encoded master seed (`>= 64 B` / `128` hex chars) for deterministic KEK & WORM key derivation |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | Yes (`${:?}` fail-closed) | *(none)* | Constant-time verified token authorizing `POST /api/v1/bootstrap` (`X-Bootstrap-Token`) |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | Yes (`${:?}` fail-closed) | *(none)* | Secret key (`>= 32 B`) signing stateless Tier 0 `BotDefensePort` challenges |
| `IAM_ISSUER_BASE_URL` | No | `https://localhost:8460` | Base URL emitted in JWT `iss` claims and OIDC Discovery documents |
| `IAM_CONTROL_PLANE_AUDIENCE` | No | `sovereign-iam-api` | Canonical audience accepted on control-plane REST and gRPC endpoints |
| `IAM_HTTPS_PORT` / `IAM_GRPC_PORT` | No | `8460` / `8461` | Host ports mapped to REST/OIDC/SCIM and HTTP/2 gRPC AuthZ |
| `IAM_METRICS_PORT` / `IAM_DB_HOST_PORT` | No | `8462` / `8469` | Loopback-only (`127.0.0.1`) ports for Prometheus `/metrics` and PostgreSQL 16 |
| `IAM_SERVER_DB_MAX_CONNS` / `IAM_WORKER_DB_MAX_CONNS` | No | `20` / `8` | Hard `sqlx` connection pool caps (`IAM_PG_MAX_CONNECTIONS=60`) |
| `IAM_ARGON2_MAX_CONCURRENT` | No | `8` | Concurrent Argon2id slots (`8 * 64 MiB = 512 MiB` RAM ceiling; `> 250 ms` wait returns `429`) |
| `IAM_VAULT_URL` / `IAM_VAULT_KEK_MOUNT` | No | `https://10.20.30.10:8200` / `sovereign-iam/pqc-kek` | HTTP KV v2 secret store endpoint (HashiCorp Vault / OpenBao) and KEK mount path |
| `IAM_PQC_STRICT_KAT` | No | `true` | Present in the template. Runtime always runs `verify_nist_kats()` before bind. No `.rs` file reads this variable. |
| `IAM_TLS_ENABLED` / `IAM_TLS_HYBRID_GROUP` | No | `false` / `X25519MLKEM768` | `IAM_TLS_ENABLED` plus cert paths turn on TLS 1.3. `IAM_TLS_HYBRID_GROUP` is listed and is not read by Rust. |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | No | `false` / `127.0.0.1/32,::1/128` | Only parses `X-Forwarded-For` / `X-Real-Ip` when `true` and TCP peer matches `IAM_TRUSTED_PROXIES` |
| `IAM_LAN_ALLOWLIST_CIDR` | No | `10.20.30.0/24` | Internal network CIDR permitted by `SovereignLanClient` |
| `IAM_OUTBOX_POLL_INTERVAL_MS` / `IAM_WORM_ANCHOR_INTERVAL_SECS` | No | `500` / `60` | `iam-worker` polling interval for `kernel.outbox_events` and cadence for `SLH-DSA` WORM batch anchors |

---

## Documentation

Salus IAM Auth is headless and API-first. There is no `#/docs` web portal and no Hosted Login UI in `v1.0.0`. Portuguese guides live in `docs/` and [docs/manifest.json](docs/manifest.json). English guides live in `docs/en/` and [docs/en/manifest.json](docs/en/manifest.json). Slugs match across both trees. Each guide has frontmatter (`title`, `slug`, `category`, `order`, `version: "1.0.0"`).

These guides document procedures that the code, tests or scripts already run. Limits and unfinished work are listed only in [docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md](docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md). Deep contracts stay in the long files below. The guides link to those files and do not duplicate OpenAPI.

The catalog has 28 guides, each capability with its own page.

| Track | Guides in `docs/en/` |
| :--- | :--- |
| **1. Overview & Architecture** | [Introduction & Architecture](docs/en/01-visao-geral/introducao-e-arquitetura.md) · [Salus as the central IAM engine](docs/en/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md) |
| **2. Operations & Deployment** | [Docker Compose & Variables](docs/en/02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) · [PQC TLS, preflight and probes](docs/en/02-operacao-e-deploy/tls-pqc-preflight-e-probes.md) · [Backup, restore, upgrade and rotation](docs/en/02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md) · [Hardening, preflight and Dockerfile](docs/en/02-operacao-e-deploy/hardening-container-preflight-e-dockerfile.md) · [Prometheus alerts and playbooks](docs/en/02-operacao-e-deploy/alertas-prometheus-e-playbooks.md) · [PostgreSQL 7 schemas](docs/en/02-operacao-e-deploy/modelo-postgresql-7-schemas.md) · [Roadmap, limits and features](docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md) |
| **3. Authentication, OAuth and Directory** | [OAuth 2.1 PAR/PKCE](docs/en/03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md) · [Passkeys](docs/en/03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md) · [Phantom login and Argon2id](docs/en/03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) · [Admin directory](docs/en/03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md) · [SCIM and offboarding](docs/en/03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md) · [Federation and anti-auto-merge](docs/en/03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md) |
| **4. Post-Quantum Cryptography** | [KATs, CBOM, suites and health](docs/en/04-criptografia-pos-quantica/kats-cbom-suites-e-health.md) · [Split-Token](docs/en/04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md) · [Vault envelope and key rotation](docs/en/04-criptografia-pos-quantica/envelope-vault-master-seed-e-rotacao-de-chaves.md) · [WORM and SLH-DSA](docs/en/04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md) · [WORM forensic verification](docs/en/04-criptografia-pos-quantica/verificacao-forense-ancoras-worm.md) |
| **5. Product Integration** | [RP and PEP contract](docs/en/05-integracao-de-produtos/contrato-consumidor-rp-e-pep.md) · [OIDC RPs](docs/en/05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md) · [S2S and iam-pqc-sdk](docs/en/05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) · [Zanzibar and Zookie](docs/en/05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md) · [Wally West, Aegis and new products](docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) · [SDK recipes](docs/en/05-integracao-de-produtos/receitas-sdk-bff-oidc-s2s-botdefense.md) |
| **6. API Reference & Security** | [HTTP, gRPC, probes and metrics](docs/en/06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md) · [BotDefense](docs/en/06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

Portuguese index: the same slugs under `docs/01-visao-geral/` … `docs/06-referencia-api-e-seguranca/`.

### Long-form references (kept)

| Document | Scope |
|---|---|
| [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) | Architectural invariants (`AD-01..AD-10`), crate ownership map, dialectical trade-offs, and SLOs |
| [SPEC.md](SPEC.md) | Functional capabilities (`CAP-01..CAP-08`), constraints, non-goals, and measurable acceptance signals |
| [docs/contracts/sovereign-iam-api-contract.md](docs/contracts/sovereign-iam-api-contract.md) · [EN](docs/en/contracts/sovereign-iam-api-contract.md) | REST & gRPC endpoint contract, JSON error envelopes, critical payloads, and hexagonal Rust port traits |
| [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md) · [EN](docs/en/contracts/salus-consumer-contract.md) | Concise Relying Party & Policy Enforcement Point (PEP) integration contract |
| [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) | Complete OpenAPI 3.1 specification |
| [docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto) | Protobuf v3 contract for `:8461` `sovereign.iam.authz.v1.AuthzService` |
| [docs/database-model.md](docs/database-model.md) · [EN](docs/en/database-model.md) | Mermaid ER diagram (7 schemas / 26 tables), parameterized `EXPLAIN (ANALYZE, BUFFERS)` plans, and PostgreSQL 16 tuning |
| [docs/sdk-integration-guide.md](docs/sdk-integration-guide.md) · [EN](docs/en/sdk-integration-guide.md) | Step-by-step integration recipes for Web BFFs, OIDC RPs (GitLab/Grafana/K8s), S2S `iam-pqc-sdk`, and `BotDefensePort` |
| [docs/runbook-sre.md](docs/runbook-sre.md) · [EN](docs/en/runbook-sre.md) | Day-2 operations: preflight gates, rolling upgrades, `db-backup.sh` snapshots, key rotation, SCIM offboarding, and Prometheus playbooks |
| [docs/security-audit-report.md](docs/security-audit-report.md) · [EN](docs/en/security-audit-report.md) | White-box security audit report covering cryptography, SQL parameterization, anti-SSRF, multi-tenant RBAC/ReBAC, and WORM triggers |
| [docs/architecture/adr-salus-facade-aegis-rp.md](docs/architecture/adr-salus-facade-aegis-rp.md) · [EN](docs/en/architecture/adr-salus-facade-aegis-rp.md) | ADR on Salus IAM Auth product facade and Relying Party / PEP separation |
| [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](docs/plans/2026-12-20-federated-login-oidc-and-http3.md) · [EN](docs/en/plans/2026-12-20-federated-login-oidc-and-http3.md) | Engineering design plan for browser-redirect federated OIDC/OAuth login (`idp_hint`) and HTTP/3 transport evaluation |
| [CHANGELOG.md](CHANGELOG.md) | Keep a Changelog history for `v1.0.0` |

---

## Contributing & Security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a Pull Request. Every change must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and the hexagonal crate boundary audit.

Do not report security vulnerabilities in public issues. Follow the private disclosure instructions and review cryptographic invariants in [SECURITY.md](SECURITY.md).

---

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) for the full license text.
