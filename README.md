**Language:** English | [Português (Brasil)](README.pt-BR.md)

# Salus IAM Auth (`v1.2.1` — Auth 2027 Post-Quantum Reference)

**Salus IAM Auth** is a Post-Quantum Multi-Tenant Identity & Access Management (IAM) control plane, OAuth 2.1 / OIDC / FIDO2 Passkeys Primary Identity Provider (IdP) with a Zero-CDN WCAG 2.1 AA Hosted Login & Consent UI, SCIM 2.0 Federation Broker, and Google Zanzibar Hybrid Authorization Engine (`RBAC O(1) + ReBAC Bounded-BFS + ABAC Caveats + Zookie`) written in **Rust 2024** and **PostgreSQL 16** under the **Apache-2.0** license.

The product and public API surface are named **Salus IAM Auth**, while internal workspace crates (`sovereign-iam`, `iam-server`, `iam-worker`, `iam-pqc-sdk`), operational CLI (`salus` in `bins/salus-cli`), dedicated ports (`:8460..8469`), and the browser session cookie (`sovereign_iam_sid`) preserve stable runtime identifiers across existing consumers.

Salus IAM Auth operates as the central Identity Provider (IdP) and Policy Decision Point (PDP) for distributed products. Consumer applications join as Relying Parties (RP) and Policy Enforcement Points (PEP): they verify tokens offline, enforce local domain invariants, and delegate credential hashing, session issuance, key rotation, and Zanzibar relationship checks to Salus. See [docs/en/contracts/salus-consumer-contract.md](docs/en/contracts/salus-consumer-contract.md) and [docs/en/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md](docs/en/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md).

| Attribute | Value |
|---|---|
| Version | `1.2.1` (Auth 2027 Post-Quantum Reference) |
| License | [Apache-2.0](LICENSE) |
| Toolchain | Rust `1.88+` (`edition = "2024"`), 16-member workspace, `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` |
| Database | PostgreSQL `16` (`:8469`, 7 isolated schemas, 27 tables, `V1..V10` + rollbacks, zero cross-schema foreign keys or `JOIN`s) |
| Post-Quantum Cryptography | NIST FIPS 203 (`ML-KEM-768/1024`) + **CFRG X-Wing** + **NIST SP 800-227 `MAL-BIND` v2**, FIPS 204 (`ML-DSA-65`, `fips204 0.5.2`) + **RFC 10073** (`id-MLDSA65-Ed25519-SHA512`) + **RFC 9964 `AKP`**, FIPS 205 (`SLH-DSA-SHAKE-128f`), TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`) |
| Classical & Sender-Constrained | `ed25519-dalek 3.0.0` (**RFC 9864 `Ed25519`**), `x25519-dalek 3.0.0`, **RFC 9449 DPoP** (`< 8,192 B` header budget), COSE `-49` Passkey verification, `AES-256-GCM`, `Argon2id` (`64 MiB`, `t=3`, `p=1`), `Zeroizing<T>` |
| Runtime Footprint | Modular monolith (`:8460` HTTPS REST/OIDC/SCIM + Hosted Login UI + `/docs` Interactive Portal, `:8461` HTTP/2 gRPC AuthZ, `127.0.0.1:8462` `/metrics`) + `salus-cli` |

### Implementation Status

| Capability | Status | Reference |
|---|---|---|
| ✅ Declarative Wally West CI/CD Bootstrap (`examples/wally-west-bootstrap.json`, `0600` `<slug>-s2s.env`), PG16 B-Tree PQC Index Fix (`V10` + ordered `01_V1..10_V10` initdb) & Automated GHCR Release Pipeline | Implemented (`v1.2.1`) | [examples/wally-west-bootstrap.json](examples/wally-west-bootstrap.json) |
| ✅ Client App Lifecycle (`PATCH`/`DELETE /apps/{client_id}`, `:rotate-secret`) & `allowed_audiences` S2S/Token-Exchange Enforcement (`400 invalid_target`) | Implemented (`v1.2.0`) | [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) |
| ✅ Built-In Zero-CDN Interactive API Portal (`GET /docs`), Live OpenAPI 3.1 (`GET /openapi.yaml`, `50` paths), gRPC AuthZ v1 Protobuf & Spine (`AD-01..AD-14`) | Implemented (`v1.1.1`) | [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) |
| ✅ Auth 2027 PQC Core: CFRG X-Wing, NIST SP 800-227 `MAL-BIND` v2, RFC 10073, RFC 9964 `AKP`, RFC 9864 `Ed25519`, pinned `SHA3-256` KATs | Implemented (`v1.1.0`) | [docs/en/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md](docs/en/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md) |
| ✅ Post-Quantum Sender-Constrained OAuth 2.1: RFC 9449 DPoP (`PAR -> Code -> Refresh -> cnf.jkt`) & `< 8,192 B` HTTP Header Budget | Implemented (`v1.1.0`) | [crates/iam-pqc-sdk/src/application/dpop_verifier.rs](crates/iam-pqc-sdk/src/application/dpop_verifier.rs) |
| ✅ Zero-CDN WCAG 2.1 AA Hosted Login & OIDC Consent UI (`/t/{slug}/login`, `/t/{slug}/oauth2/authorize`, `authn.oidc_consents`, COSE `-49` Passkeys, atomic TOTP) | Implemented (`v1.1.0`) | [docs/en/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md](docs/en/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md) |
| ✅ `< 60 s` Standalone Quickstart (`LocalSealedVaultAdapter`, `docker-compose.quickstart.yml`, `bins/salus-cli`) & Fail-Closed Restore (`scripts/db-restore.sh`) | Implemented (`v1.1.0`) | [docker-compose.quickstart.yml](docker-compose.quickstart.yml) |
| ✅ Reference Polyglot Consumers: Lastro (`cloudflare/circl` Go `28.4 µs` + Rust `ML-DSA-65` DPoP Agent) & Wally West CI/CD | Implemented (`v1.1.0`) | [docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md](docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) |
| 🚧 Browser-Redirect Upstream OIDC/OAuth Login (`idp_hint` callbacks), Multi-Tenant Admin SPA, S3 WORM Exporter, HTTP/3 & PKCS#11 HSM | Planned (Roadmap) | [docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md](docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md) |

---

## Why Salus IAM Auth

### 1. Solving the `4,096 B` Cookie Ceiling and the `< 8,192 B` Proxy DPoP Budget (`AD-04`, `AD-11`, `AD-12`)

A NIST FIPS 204 `ML-DSA-65` signature measures `3,309 B` (`4,412` Base64URL chars), and an **RFC 10073** non-separable composite signature (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`) measures `3,373 B` (`4,498` Base64URL chars). Writing post-quantum signatures into HTTP cookies breaks the `4,096 B` browser limit (`draft-ietf-httpbis-rfc6265bis-22`). Conversely, naively stacking a full PQC access token (`~5.1 KB`) with an `ML-DSA-65` **RFC 9449 DPoP** proof (`~7.3–8.2 KB`) exceeds `13 KB` of HTTP headers, triggering `HTTP 431 Request Header Fields Too Large` or `502 Bad Gateway` across NGINX, Envoy, and AWS ALB proxies.

Salus coordinates credential wire formats across four channel-matched modalities:

| Credential Modality | Target Consumer | Wire Format & Size | Verification Path |
|---|---|---|---|
| **1. Phantom Session Cookie** | Hosted Login UI, Web SPAs, and Mobile BFFs | Opaque 256-bit CSPRNG token (`43` Base64URL chars, `~135 B` in `Set-Cookie: sovereign_iam_sid`, `HttpOnly; [Secure;] SameSite=Lax`) | `SHA-256` lookup in `authn.sessions` (`Index Only Scan`, `< 0.1 ms`) |
| **2. Classical / Compact `at+jwt`** | Standard OIDC RPs (GitLab, Grafana, K8s, Lastro Web) & PQC DPoP bearers | 3-part JWS (`alg: "Ed25519"` RFC 9864 or `"EdDSA"`, `~620..680 B`, optionally carrying post-quantum `cnf.jkt`) | `GET /t/{slug}/.well-known/jwks.json` (`OKP` `Ed25519`) |
| **3. Auth 2027 PQC JWS (3-part)** | S2S microservices, CI runners, and AI agents (RFC 9068 `at+jwt`) | 3-part non-separable **RFC 10073** `MLDSA65-Ed25519-SHA512` (`3,373 B` sig over `SHA-512` `M'` with isolated `Ed25519` subkey) or **RFC 9964 `AKP`** `ML-DSA-65` (`~4.9..5.1 KB`, TTL `60..900 s`) | Offline Zero-DB (`< 0.25 ms` Rust `iam-pqc-sdk` / `28.4 µs` pure Go `circl`) via `/.well-known/pqc-jwks.json` (`akp_keys`) |
| **4. Sender-Constrained DPoP** | Zero-Trust S2S & autonomous agents (`require_dpop = true`) | RFC 10073 `at+jwt` + `Ed25519` `DPoP` (`~5.6 KB` `< 8,192 B`), or Compact `~680 B` `at+jwt` (`cnf.jkt`) + `ML-DSA-65` `AKP` `DPoP` (`~7,265 B` 1x crypto material) | `iam_pqc_sdk::verify_dpop_proof` / Go `salus.DPoPVerifier` (`jkt == cnf.jkt`, `ath`, single-use `jti`) |

*(Legacy `v1.0.0` 4-part `SovereignHybridPQC` tokens remain supported on both issuance and verification paths.)*

### 2. CFRG X-Wing, NIST SP 800-227 `MAL-BIND` v2 & Deterministic KATs (`AD-02`, `AD-13`)

Ephemeral hybrid encapsulation implements **CFRG X-Wing** (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`, `1,216 B` public key, `1,120 B` ciphertext, combiner `SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`). For multi-tenant long-term key wrapping in `kernel-vault` (`HttpKvVaultAdapter` for HashiCorp Vault / OpenBao KV v2, or `LocalSealedVaultAdapter` for standalone `0700`/`0600` operation), `ENVELOPE_VERSION_V2` enforces **NIST SP 800-227 `MAL-BIND-K-CT` and `MAL-BIND-K-PK`** by binding `SHA3-256(ek_mlkem) || SHA3-256(ct_mlkem)` into `HKDF-SHA3-256` and authenticating canonical per-tenant AAD in `AES-256-GCM`.

At startup before opening TCP listeners, `iam-server` and `iam-worker` execute `kernel_pqc::verify_nist_kats()` with **zero OS-random calls**, comparing `ML-KEM-768` (including `FO` implicit rejection), `ML-KEM-1024`, `ML-DSA-65` (`fips204 0.5.2`), `SLH-DSA-SHAKE-128f`, `X-Wing`, and `RFC 10073` outputs against pinned `SHA3-256` Known-Answer Digests in `< 150 ms`.

### 3. Zero-CDN WCAG 2.1 AA Hosted Login, COSE `-49` Passkeys & 3-Tier BotDefense (`AD-05`, `AD-14`)

`iam-server` embeds a server-rendered Hosted Login, WebAuthn Passkey (`alg: -8` `Ed25519` and `alg: -49` `ML-DSA-65` `AKP`), atomic TOTP (`totp_last_used_step` RFC 6238 §5.2 anti-replay), and OIDC Scope Consent UI (`authn.oidc_consents`, `first_party_skip_consent`) at `/t/{slug}/login` and `/t/{slug}/oauth2/authorize` with strict `self`-only CSP and zero external CDNs.

Public authentication routes are guarded before PostgreSQL pool acquisition by `bc-bot-defense` (**WCAG 2.2 SC 3.3.8 AA**, zero visual CAPTCHAs, zero brute-force PoW): Tier 0 (`< 0.1 ms`) enforces sliding-window rate limits and tier-bound stateless `HMAC-SHA-256` nonces; Tier 1 (`< 0.25 ms`, LAN-offline safe) verifies `Ed25519 + ML-DSA-65` device attestations, Passkeys, or **RFC 9578 Privacy Pass** tokens; Tier 2 (`<= 1,500 ms`) isolates optional WAN verifiers behind an anti-SSRF DNS-pinned client and circuit breaker.

### 4. Seven Isolated PostgreSQL 16 Schemas, `< 2 ms` Zanzibar & `SLH-DSA` WORM Audit (`AD-03`, `AD-08`, `AD-10`)

Persistence is partitioned across **7 isolated PostgreSQL 16 schemas** (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`) totaling **27 tables** (`migrations/V1..V10`, including the `V10` B-Tree `INCLUDE` tuple-size fix for `1,952 B` `ML-DSA-65` device keys), with connection caps (`iam-server <= 20`, `iam-worker <= 8`), an 8-slot `512 MiB` Argon2id semaphore bulkhead, `< 2 ms` `Bounded-BFS` Zanzibar graph evaluation with monotonic `Zookie (u64)` consistency, and append-only `SHA3-256` audit chains batch-anchored asynchronously by `iam-worker` with **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (`17,088 B`) signatures.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Consumers["Clients, Relying Parties, Operators & Upstream IdPs"]
        WEB["Browser Hosted Login UI WCAG 2.1 AA (135B Phantom Cookie + COSE -8/-49 Passkeys)"]
        OIDCRP["OIDC RPs: Lastro Web, GitLab, Grafana, K8s (3-part Ed25519 / EdDSA JWT)"]
        S2S["S2S Microservices & Agents: Lastro Agent, Wally West (RFC 10073 / AKP + DPoP < 8KB)"]
        CLI["Operators & Quickstart (salus-cli + db-backup.sh / db-restore.sh)"]
        IDPS["Upstream IdPs: Entra ID, AD LDAPS :636, GitHub, Google"]
    end

    subgraph Runtime["Composition Roots (:8460..8462 + CLI)"]
        SRV["iam-server (:8460 HTTPS REST/OIDC/SCIM/Hosted UI + :8461 gRPC AuthZ + :8462 /metrics)"]
        WRK["iam-worker (Background Daemon: Outbox SKIP LOCKED + SLH-DSA WORM)"]
        SCLI["salus-cli (Quickstart Init, Declarative Bootstrap, DPoP, Offline Verify & KAT Bench)"]
    end

    subgraph Contexts["Bounded Contexts (crates/bc-* | Zero Cross-Import)"]
        BCT["bc-tenants (schema: tenants)"]
        BCD["bc-bot-defense (schema: defense)"]
        BCA["bc-authn-oidc (schema: authn | DPoP, Consent UI, TOTP Step)"]
        BCF["bc-federation-scim (schema: federation)"]
        BCZ["bc-authz-zanzibar (schema: authz)"]
        BCW["bc-audit-worm (schema: audit)"]
    end

    subgraph SharedKernel["Shared Kernel & Offline SDK (crates/kernel-* + iam-pqc-sdk)"]
        KP["kernel-pqc (FIPS 203/204/205 + X-Wing + RFC 10073/9964/9864 + Pinned KATs)"]
        KHG["kernel-http-guard (PublicWanClient Anti-SSRF + SovereignLanClient)"]
        KV["kernel-vault (MAL-BIND Envelope v2 + HttpKvVaultAdapter + LocalSealedVaultAdapter)"]
        KO["kernel-outbox (schema: kernel | CloudEvents v1.0 + DLQ)"]
        KOB["kernel-observability + kernel-types"]
        SDK["iam-pqc-sdk (Zero-DB Offline JWS, Hybrid & DPoP Verifier < 0.25 ms)"]
    end

    subgraph Backing["Persistence & Secret Stores"]
        PG["PostgreSQL 16 (:8469 | 7 Isolated Schemas / 27 Tables / V1..V10)"]
        VAULT["LocalSealedVault (0600 Standalone) OR HTTP KV v2 (Vault / OpenBao)"]
    end

    WEB --> SRV
    OIDCRP --> SRV
    S2S --> SRV
    S2S -.-> SDK
    CLI --> SCLI
    SCLI --> SRV
    SCLI --> SDK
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

    Contexts --> SharedKernel
    BCF --> IDPS
    Contexts --> PG
    KO --> PG
    KV --> VAULT
```

---

## `< 60-Second` Community Quickstart (`salus-cli` + `LocalSealedVaultAdapter`)

Evaluate Salus IAM Auth locally without deploying an external HashiCorp Vault / OpenBao server. Full guide: [docs/en/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md](docs/en/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md).

### 1. Initialize CSPRNG `.env` (`0600`) and Boot the Self-Contained Stack

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth

# Generates 0600 .env with IAM_VAULT_MODE=local_sealed_file and fresh CSPRNG secrets
salus quickstart init

# Starts PostgreSQL 16 (:8469), iam-server (:8460/:8461/:8462), and iam-worker
docker compose -f docker-compose.quickstart.yml up -d --build

curl -fsS http://127.0.0.1:8460/health | jq '{status, pqc_kat_verified, active_suites}'
```

*(If `salus` is not installed on your host, run `docker exec -i salus_quickstart_server salus ...` after `docker compose -f docker-compose.quickstart.yml up -d --build`.)*

### 2. Apply Declarative Bootstrap (`community-demo` or `lastro`)

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

# Community demo realm ('acme') — or pass examples/lastro-bootstrap.json / examples/wally-west-bootstrap.json
salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/community-demo-bootstrap.json \
  --out-creds ./out-creds
```

### 3. Sign In via Hosted Login, Passkeys & OIDC Consent

Open `http://127.0.0.1:8460/t/acme/login` (or direct an OAuth 2.1 PKCE `S256` client to `http://127.0.0.1:8460/t/acme/oauth2/authorize`) using the initial credentials written to `./out-creds/salus-agent-creds.json`.

### 4. Exchange a DPoP-Bound PQC Token, Verify Offline & Benchmark KATs

```bash
CLIENT_ID="$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)"
CLIENT_SECRET="$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)"
DPOP_SEED="$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json)"
ISSUER="$(jq -r '.issuer' ./out-creds/salus-agent-creds.json)"
AUD="$(jq -r '.audience' ./out-creds/salus-agent-creds.json)"

curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" > ./out-creds/pqc-jwks.json

# Acquire sender-constrained PQC token and assert < 8,192 B combined HTTP header budget
EXCHANGE="$(salus token exchange \
  --issuer "${ISSUER}" \
  --client-id "${CLIENT_ID}" \
  --client-secret "${CLIENT_SECRET}" \
  --audience "${AUD}" \
  --dpop \
  --seed-hex "${DPOP_SEED}")"

TOKEN="$(printf '%s' "${EXCHANGE}" | jq -r '.token.access_token')"
salus verify token --token "${TOKEN}" --jwks-file ./out-creds/pqc-jwks.json --issuer "${ISSUER}" --audience "${AUD}" | jq .

# Run deterministic NIST KATs and benchmark X-Wing, ML-DSA-65, and RFC 10073 in microseconds
salus kat-bench --iterations 200 | jq .
```

---

## Plug Into Your Product in 5 Minutes & Live Interactive API Docs (`http://127.0.0.1:8460/docs`)

Once `iam-server` is running, explore every endpoint, auth header, and copy-paste `curl` payload directly in your browser — with zero external CDNs:

| Resource | URL / Guide | What You Get |
|---|---|---|
| **Interactive API Portal (Zero-CDN HTML5)** | `http://127.0.0.1:8460/docs` (`?lang=en` / `?lang=pt`) | Searchable WCAG 2.1 AA in-server API explorer, polyglot snippets, and `curl` builder (`CSP: default-src 'none'` + per-request 128-bit nonce). |
| **Live OpenAPI 3.1 Specification** | `http://127.0.0.1:8460/openapi.yaml` (alias `/api/v1/openapi.yaml`) | Machine-readable OpenAPI 3.1 YAML (`48` paths, `66` schemas) ready to import into Bruno, Insomnia, Postman, or codegen. |
| **5-Minute Plug-and-Play Developer Cookbook** | **[Plug Salus in 5 Minutes (Node.js, Python, Go, Rust)](docs/en/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)** | 1-command `salus bootstrap apply` + runnable recipes for **Node.js/Next.js (`jose`)**, **Python/FastAPI (`authlib` + `PyJWT`)**, **Go (`go-oidc` + `cloudflare/circl` `28.4 µs` `ML-DSA-65` `DPoP`)**, and **Rust/Axum (`iam-pqc-sdk`)**. |
| **Practical API Reference & Error Troubleshooting** | **[Practical API Payloads & 10-Second Troubleshooting](docs/en/06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)** | Auth header cheat-sheet, Request/Response JSON for all 4 OAuth 2.1 grants, `< 8 KB` DPoP profiles, Zanzibar, SCIM 2.0, and *"Error -> Cause -> Fix in 10s"*. |

---

## Production Deployment (`HttpKvVaultAdapter` + TLS 1.3 `X25519MLKEM768` + Verified DR)

For production deployments using `docker-compose.yml` (`IAM_VAULT_MODE=http_kv_v2` against HashiCorp Vault or OpenBao KV v2, `deploy/preflight-check.sh`, and native TLS 1.3 `X25519MLKEM768`):

```bash
cp .env.example .env
# Populate high-entropy secrets in .env (chmod 0600), mount X.509 certs if IAM_TLS_ENABLED=true, then:
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d --build

# Create a SHA-256 verified custom dump and rehearse non-destructive archive verification:
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag prod-snapshot
./scripts/db-restore.sh --verify-only --backup-dir ./backups
```

---

## Integrating Consumers: Lastro, Rust Microservices & Wally West

Full recipes live in [docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md](docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) and [docs/en/sdk-integration-guide.md](docs/en/sdk-integration-guide.md).

### 1. Lastro (`backup-control`) — Pure-Go `cloudflare/circl` (`28.4 µs`) + Rust `ML-DSA-65` DPoP Agent

Bootstrap the `lastro` realm (`salus bootstrap apply --file examples/lastro-bootstrap.json --out-creds ./out-creds`), start Lastro with `docker compose -f docker-compose.yml -f docker-compose.salus.yml up -d` mapping `lastro:admin` and `lastro:approver` for Four-Eyes OIDC PKCE `S256` + `nonce` Hosted Login, and report backups via `backup-agent post --salus-creds /etc/lastro/salus-wks01.json` using `ML-DSA-65` (`AKP`) DPoP proofs verified offline in Go in `28.4 µs`.

### 2. Rust Microservices & AI Agents (`iam-pqc-sdk` + gRPC `:8461`)

Downstream Rust services verify 3-part RFC 10073 / RFC 9964 `AKP` tokens, 4-part `SovereignHybridPQC` tokens, and RFC 9449 DPoP proofs offline in `< 0.25 ms` with zero database dependencies:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    SdkVerifyError, TokenVerificationOptions, verify_dpop_proof, verify_pqc_access_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument};

pub fn verify_sender_constrained_pqc_call(
    access_token: &str,
    dpop_proof: &str,
    http_method: &str,
    http_url: &str,
    cached_pqc_jwks: &PqcJwksDocument,
) -> Result<JwtClaims, SdkVerifyError> {
    let now = Utc::now();
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        now,
    );
    let claims = verify_pqc_access_token(access_token, cached_pqc_jwks, &opts)?;
    let expected_jkt = claims.cnf.as_ref().map(|c| c.jkt.as_str());
    verify_dpop_proof(
        dpop_proof,
        http_method,
        http_url,
        Some(access_token),
        expected_jkt,
        now,
        60,
    )?;
    Ok(claims)
}
```

### 3. Wally West CI/CD

Bootstrap the `wally` realm in one command (`salus bootstrap apply --file examples/wally-west-bootstrap.json --out-creds ./out-creds`), generating `0600` `./out-creds/wally-s2s.env` with `WALLY_SALUS_ISSUER_URL=https://<salus-host>:8460/t/wally`, `WALLY_SALUS_AUDIENCE=wally-west-api`, `WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api`, `WALLY_SALUS_CLIENT_ID`, `WALLY_SALUS_CLIENT_SECRET`, and `WALLY_SALUS_REQUIRED=true` (`allowed_audiences: ["wally-west-api", "sovereign-iam-api"]`).

---

## Workspace Layout & All 16 Crates / Binaries

```text
salus-iam-auth/
├── ARCHITECTURE-SPINE.md                 # Frozen architectural invariants (AD-01..AD-14) & crate boundaries
├── SPEC.md                               # Functional capabilities (CAP-01..CAP-12) & acceptance signals
├── Cargo.toml                            # 16-member Rust 2024 workspace (dalek 3.0, fips203, fips204 0.5.2, slh-dsa)
├── Dockerfile                            # Hardened multi-stage rootless build (iam-server, iam-worker, salus-cli)
├── docker-compose.yml                    # Enterprise Compose stack (:8460..8469, HttpKvVaultAdapter, fail-closed env)
├── docker-compose.quickstart.yml         # < 60s standalone stack (LocalSealedVaultAdapter, zero external Vault)
├── examples/                             # Declarative bootstrap manifests (community-demo, lastro & wally-west)
├── bins/                                 # Executable composition roots (iam-server, iam-worker, salus-cli)
├── crates/                               # 6 kernel-* crates, iam-pqc-sdk, and 6 bc-* Bounded Contexts
├── migrations/                           # PostgreSQL 16 migrations V1..V10 + migrations/rollback/V1..V10
├── deploy/                               # preflight-check.sh & prometheus-alerts.yml (11 SLO/security rules)
├── scripts/                              # db-backup.sh & fail-closed db-restore.sh (7 schemas + 4 WORM triggers)
├── CHANGELOG.md                          # Keep a Changelog release history (v1.0.0 .. v1.2.1)
└── docs/                                 # OpenAPI 3.1 / Protobuf contracts + 32 guides in docs/ (PT) & docs/en/ (EN)
```

| Crate / Binary | Layer | PostgreSQL Schema | Single Responsibility |
|---|---|---|---|
| `kernel-types` | Shared Kernel | None | Strongly typed IDs (`TenantId`, `PrincipalId`, `SessionId`, `Zookie`, `VaultRef`), pagination, and `KernelError` |
| `kernel-pqc` | Shared Kernel | None | FIPS 203/204/205, CFRG X-Wing, NIST SP 800-227 `MAL-BIND` v2, RFC 10073/9964/9864, `dalek 3.0.0`, TLS `X25519MLKEM768`, pinned KATs, CycloneDX 1.6 CBOM |
| `kernel-http-guard` | Shared Kernel | None | `PublicWanClient` (DNS-pinned anti-SSRF) and `SovereignLanClient` (CIDR allowlist + internal Root CA) |
| `kernel-vault` | Shared Kernel | None | `SecretStorePort`, `PqcEnvelopeVault` (`ENVELOPE_VERSION_V2`), `HttpKvVaultAdapter`, and `LocalSealedVaultAdapter` (`0600`) |
| `kernel-outbox` | Shared Kernel | `kernel` | Transactional Outbox (`CloudEvents v1.0`), `FOR UPDATE SKIP LOCKED` queue, DLQ, and `InboxDeduplicator` |
| `kernel-observability` | Shared Kernel | None | Structured JSON tracing, W3C `traceparent` / `X-Correlation-Id`, OWASP headers, Prometheus metrics, `/health` and `/ready` |
| `iam-pqc-sdk` | Consumer SDK | None | Zero-DB offline verifier for `Ed25519`/`EdDSA`, RFC 10073 & RFC 9964 `AKP` JWS, 4-part hybrid tokens, RFC 9449 DPoP, and `SLH-DSA` WORM proofs |
| `bc-tenants` | Bounded Context | `tenants` | Root bootstrap, multi-tenant lifecycle, OAuth 2.1 / S2S client apps (`require_dpop`, `first_party_skip_consent`), and key rotation |
| `bc-bot-defense` | Bounded Context | `defense` | 3-Tier `BotDefensePort` (sliding-window rate limits, tier-bound HMAC nonces, offline PQC/Passkey/Privacy Pass attestations, Tier 2 circuit breaker) |
| `bc-authn-oidc` | Bounded Context | `authn` | Argon2id bulkhead, Passkeys (COSE `-8`/`-49`), atomic TOTP (`totp_last_used_step`), Hosted Login & Consent UI (`oidc_consents`), OAuth 2.1 + DPoP, RFC 8693 |
| `bc-federation-scim` | Bounded Context | `federation` | Upstream IdP connectors (anti-auto-merge enforced) and atomic SCIM 2.0 provisioning/offboarding |
| `bc-authz-zanzibar` | Bounded Context | `authz` | Static DAG schema compiler, `O(1)` RBAC fast-path, memoized `Bounded-BFS` ReBAC (`max_depth = 10`), ABAC caveats, and monotonic `Zookie` |
| `bc-audit-worm` | Bounded Context | `audit` | Append-only `SHA3-256` hash-chained ledger, Merkle batch builder, and `SLH-DSA-SHAKE-128f` WORM anchors |
| `iam-server` | Composition Root | *(via `bc-*`)* | Binary serving `:8460` HTTPS REST/OIDC/SCIM/Hosted UI/`/docs`, `:8461` gRPC `AuthzService`, and `127.0.0.1:8462` `/metrics` |
| `iam-worker` | Composition Root | *(via `kernel`/`bc-*`)* | Background daemon draining `kernel.outbox_events` and sealing `SLH-DSA` WORM audit batches |
| `salus-cli` (`salus`) | Operational CLI | *(HTTP / SDK)* | `< 60 s` `quickstart init`, declarative `bootstrap apply`, `dpop proof`, `token exchange --dpop`, `verify`, and `kat-bench` |

---

## Configuration Reference

See [.env.example](.env.example) for the full template.

| Variable | Required in Compose | Default | Description |
|---|---|---|---|
| `POSTGRES_PASSWORD` | Yes (`${:?}` fail-closed) | *(none)* | 256-bit `scram-sha-256` password for PostgreSQL 16 |
| `IAM_PQC_MASTER_SEED_HEX` | Yes (`${:?}` fail-closed) | *(none)* | Hex-encoded master seed (`>= 64 B` / `128` hex chars) for deterministic KEK & WORM key derivation |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | Yes (`${:?}` fail-closed) | *(none)* | Constant-time verified token authorizing `POST /api/v1/bootstrap` (`X-Bootstrap-Token`) |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | Yes (`${:?}` fail-closed) | *(none)* | Secret key (`>= 32 B`) signing tier-bound Tier 0 `BotDefensePort` challenges |
| `IAM_VAULT_MODE` / `IAM_LOCAL_VAULT_DIR` | No | `http_kv_v2` / `/tmp/salus-sealed-vault` | `http_kv_v2` (HashiCorp Vault / OpenBao) or `local_sealed_file` (`0700`/`0600` standalone `ENVELOPE_VERSION_V2`) |
| `IAM_VAULT_URL` / `IAM_VAULT_TOKEN` | Conditional | `https://10.20.30.10:8200` / *(req in `http_kv_v2`)* | HTTP KV v2 Vault endpoint and access token (empty when `IAM_VAULT_MODE=local_sealed_file`) |
| `IAM_ISSUER_BASE_URL` | No | `https://localhost:8460` | Base URL emitted in JWT `iss` claims and OIDC Discovery documents |
| `IAM_HTTPS_PORT` / `IAM_GRPC_PORT` | No | `8460` / `8461` | Host ports mapped to REST/OIDC/SCIM/Hosted UI and HTTP/2 gRPC AuthZ |
| `IAM_METRICS_PORT` / `IAM_DB_HOST_PORT` | No | `8462` / `8469` | Loopback-only (`127.0.0.1`) ports for Prometheus `/metrics` and PostgreSQL 16 |
| `IAM_TLS_ENABLED` | No | `false` | Enables native TLS 1.3 `X25519MLKEM768` on `:8460` and `:8461` when certificates are mounted |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | No | `false` / `127.0.0.1/32,::1/128` | Parses `X-Forwarded-For` / `X-Real-Ip` only when `true` and peer IP matches `IAM_TRUSTED_PROXIES` |

---

## Documentation (`32` Bilingual Operational & Scientific Guides)

Portuguese guides live in `docs/` ([docs/manifest.json](docs/manifest.json)) and English guides live in `docs/en/` ([docs/en/manifest.json](docs/en/manifest.json)) with 1:1 matching slugs (`version: "1.2.1"`). Open limits and roadmap items are consolidated exclusively in [docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md](docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md).

| Track | Guides in `docs/en/` |
| :--- | :--- |
| **1. Overview & Architecture** | [Introduction & Architecture](docs/en/01-visao-geral/introducao-e-arquitetura.md) · [Salus as the central IAM engine](docs/en/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md) |
| **2. Operations & Deployment** | **[60-Second Quickstart (`salus-cli` & Hosted Login)](docs/en/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md)** · [Docker Compose & Variables](docs/en/02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) · [PQC TLS, preflight and probes](docs/en/02-operacao-e-deploy/tls-pqc-preflight-e-probes.md) · [Backup, restore, upgrade and rotation](docs/en/02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md) · [Hardening, preflight and Dockerfile](docs/en/02-operacao-e-deploy/hardening-container-preflight-e-dockerfile.md) · [Prometheus alerts and playbooks](docs/en/02-operacao-e-deploy/alertas-prometheus-e-playbooks.md) · [PostgreSQL 7 schemas (27 tables)](docs/en/02-operacao-e-deploy/modelo-postgresql-7-schemas.md) · [Roadmap, limits and features](docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md) |
| **3. Authentication, OAuth and Directory** | [OAuth 2.1 PAR/PKCE](docs/en/03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md) · [Passkeys](docs/en/03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md) · [Phantom login and Argon2id](docs/en/03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) · [Admin directory](docs/en/03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md) · [SCIM and offboarding](docs/en/03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md) · [Federation and anti-auto-merge](docs/en/03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md) |
| **4. Post-Quantum Cryptography** | **[Auth 2027 Standard: X-Wing, RFC 10073, RFC 9964 & DPoP](docs/en/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md)** · [KATs, CBOM, suites and health](docs/en/04-criptografia-pos-quantica/kats-cbom-suites-e-health.md) · [Split-Token](docs/en/04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md) · [Vault envelope and key rotation](docs/en/04-criptografia-pos-quantica/envelope-vault-master-seed-e-rotacao-de-chaves.md) · [WORM and SLH-DSA](docs/en/04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md) · [WORM forensic verification](docs/en/04-criptografia-pos-quantica/verificacao-forense-ancoras-worm.md) |
| **5. Product Integration** | **[Plug Salus in 5 Minutes (Node.js, Python, Go, Rust)](docs/en/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)** · [RP and PEP contract](docs/en/05-integracao-de-produtos/contrato-consumidor-rp-e-pep.md) · [OIDC RPs (GitLab, Grafana, K8s)](docs/en/05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md) · [S2S, DPoP and iam-pqc-sdk](docs/en/05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) · [Zanzibar and Zookie](docs/en/05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md) · **[Wally West, Aegis, Lastro and new products](docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md)** · [SDK recipes](docs/en/05-integracao-de-produtos/receitas-sdk-bff-oidc-s2s-botdefense.md) |
| **6. API Reference & Security** | **[Practical API Payloads & Error Troubleshooting](docs/en/06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)** · [HTTP, gRPC, probes and metrics](docs/en/06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md) · [BotDefense](docs/en/06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

### Canonical Specifications & Contracts

- [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) · [SPEC.md](SPEC.md) · [CHANGELOG.md](CHANGELOG.md)
- [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) · [docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto)
- [docs/en/contracts/salus-consumer-contract.md](docs/en/contracts/salus-consumer-contract.md) · [PT-BR](docs/contracts/salus-consumer-contract.md)
- [docs/en/contracts/sovereign-iam-api-contract.md](docs/en/contracts/sovereign-iam-api-contract.md) · [PT-BR](docs/contracts/sovereign-iam-api-contract.md)
- [docs/en/database-model.md](docs/en/database-model.md) · [docs/en/sdk-integration-guide.md](docs/en/sdk-integration-guide.md) · [docs/en/runbook-sre.md](docs/en/runbook-sre.md) · [docs/en/security-audit-report.md](docs/en/security-audit-report.md)

---

## Contributing, Security & License

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a Pull Request, and follow private vulnerability disclosure procedures in [SECURITY.md](SECURITY.md). Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
