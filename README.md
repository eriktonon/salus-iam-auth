**Language:** English | [Português (Brasil)](README.pt-BR.md)

# Salus IAM Auth: Post-Quantum Rust OAuth 2.1 / OIDC Identity Provider & Zanzibar Engine (`v1.3.0`)

[![CI](https://github.com/eriktonon/salus-iam-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/eriktonon/salus-iam-auth/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/eriktonon/salus-iam-auth)](https://github.com/eriktonon/salus-iam-auth/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Distroless Runtime](https://img.shields.io/badge/runtime-56_MiB_Zero--OpenSSL_Distroless-005D5D)](Dockerfile)

Salus IAM Auth is a self-hosted multi-tenant OAuth 2.1 / OpenID Connect (OIDC) identity provider, FIDO2 Passkeys & SCIM 2.0 server, and Google Zanzibar ReBAC/RBAC/ABAC authorization engine written in Rust 2024 on PostgreSQL 16 (Apache-2.0). It implements NIST post-quantum cryptography (`ML-KEM-768` / `X-Wing` / `ML-DSA-65` / `SLH-DSA-SHAKE-128f`) without breaking browser `4 KB` cookie limits or reverse-proxy `8 KB` HTTP header budgets.

Internal workspace crates keep the `sovereign-iam` runtime prefix (`iam-server` on `:8460`/`:8461`/`:8462` in a `56 MiB` Zero-OpenSSL Distroless image, plus `iam-worker` and the `salus` CLI). Downstream applications such as [Wally West CI/CD](https://github.com/eriktonon/wally-west) integrate as standard OIDC Relying Parties or verify post-quantum tokens offline through `iam-pqc-sdk`.

| Identity / AuthZ Stack | Runtime & Base Footprint | Built-in Zanzibar ReBAC | NIST FIPS 203/204/205 PQC | Where Another Stack Fits Better |
| :--- | :--- | :--- | :--- | :--- |
| **Salus IAM Auth (`v1.3.0`)** | Rust 2024 (`56 MiB` Zero-OpenSSL Distroless) | Native (`:8461` gRPC + REST + Zookie) | Native (`X-Wing`, `ML-DSA-65`, `RFC 10073`, `SLH-DSA` WORM, TLS `X25519MLKEM768`) | Legacy SAML 2.0 XML or LDAP bind servers (not implemented) |
| **Keycloak** | Java / Quarkus (`512 MiB+` JVM heap) | No (RBAC / UMA policies) | Classical RSA / ECDSA / Ed25519 | Legacy SAML 2.0, Kerberos/LDAP sync, and custom Java SPI themes |
| **Ory Hydra + Keto** | Go (separate OAuth2 & Zanzibar daemons) | Separate Keto deployment | Classical JOSE / JWK | Teams already running the split Ory Hydra + Kratos + Keto mesh |

| Property | Details |
|---|---|
| Version / License | `1.3.0` / [Apache-2.0](LICENSE) |
| Rust Workspace | Rust `1.88+` (`edition = "2024"`), 16 crates/binaries, `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` |
| Database | PostgreSQL `16` (`:8469`, 7 isolated schemas, 29 tables across `migrations/V1..V11`, PgBouncer transaction-mode compatible, zero cross-schema foreign keys) |
| Post-Quantum Primitives | FIPS 203 `ML-KEM-768/1024` + CFRG `X-Wing` (`MAL-BIND` v2 envelope), FIPS 204 `ML-DSA-65` (`fips204 0.5.2`) + RFC 10073 (`MLDSA65-Ed25519-SHA512`) + RFC 9964 `AKP`, FIPS 205 `SLH-DSA-SHAKE-128f`, TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`, zero OpenSSL) |
| Classical & AuthN | `ed25519-dalek 3.0` (RFC 9864 `Ed25519`), `x25519-dalek 3.0`, RFC 9449 DPoP (`< 8,192 B` header guard), WebAuthn Passkeys (`COSE -8` and `COSE -49`), `Argon2id` (`64 MiB` / 8-slot bulkhead) |

## Quickstart (Under 60 Seconds, No External Vault)

`docker-compose.quickstart.yml` uses `LocalSealedVaultAdapter` (`0700`/`0600` encrypted local files) so you can test locally without running HashiCorp Vault or OpenBao first. Full walkthrough: [60-Second Quickstart](docs/en/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md).

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth

# Generate a 0600 .env and start PostgreSQL 16 + pre-built multi-arch GHCR containers (pass --build to compile locally)
salus quickstart init
docker compose -f docker-compose.quickstart.yml up -d

curl -fsS http://127.0.0.1:8460/health | jq '{status, version, pqc_kat_verified}'
```

*(If `salus` is not installed on your host yet, start Compose with `--env-file .env.example` or run `docker exec -i salus_quickstart_server salus ...`.)*

Provision a sample realm (`examples/community-demo-bootstrap.json` for `acme`, `examples/wally-west-bootstrap.json` for Wally West CI/CD, or `examples/lastro-bootstrap.json` for Lastro):

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/community-demo-bootstrap.json \
  --out-creds ./out-creds
```

Once bootstrapped, open `http://127.0.0.1:8460/t/acme/login` in a browser using the credentials written to `./out-creds/salus-agent-creds.json`, or explore the interactive API portal at `http://127.0.0.1:8460/docs` (`?lang=en` or `?lang=pt`) and `http://127.0.0.1:8460/openapi.yaml`. To exchange a DPoP-bound post-quantum token, verify it offline, and run the microsecond KAT benchmark:

```bash
CLIENT_ID="$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)"
CLIENT_SECRET="$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)"
DPOP_SEED="$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json)"
ISSUER="$(jq -r '.issuer' ./out-creds/salus-agent-creds.json)"
AUD="$(jq -r '.audience' ./out-creds/salus-agent-creds.json)"

curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" > ./out-creds/pqc-jwks.json

EXCHANGE="$(salus token exchange \
  --issuer "${ISSUER}" \
  --client-id "${CLIENT_ID}" \
  --client-secret "${CLIENT_SECRET}" \
  --audience "${AUD}" \
  --dpop \
  --seed-hex "${DPOP_SEED}")"

TOKEN="$(printf '%s' "${EXCHANGE}" | jq -r '.token.access_token')"
salus verify token --token "${TOKEN}" --jwks-file ./out-creds/pqc-jwks.json --issuer "${ISSUER}" --audience "${AUD}" | jq .
salus kat-bench --iterations 200 | jq .
```

## Why Four Token Wire Formats Exist

An `ML-DSA-65` signature is `3,309 B` raw (`4,412` Base64URL characters), and an RFC 10073 composite signature (`MLDSA65-Ed25519-SHA512`) is `3,373 B` (`4,498` Base64URL characters). Putting post-quantum signatures inside browser cookies exceeds the `4,096 B` RFC 6265bis limit. Stacking a `~5.1 KB` PQC JWT together with an `~8 KB` `ML-DSA-65` DPoP header also exceeds `13 KB` per request, triggering `HTTP 431` or `502` on NGINX, Envoy, and AWS ALB.

To stay inside real wire limits, credentials split by channel:

| Channel | Wire Format | Typical Size | Verification |
|---|---|---|---|
| **Browser sessions** | Opaque 256-bit Phantom cookie (`sovereign_iam_sid`, `HttpOnly; SameSite=Lax`) | `~135 B` | `SHA-256` lookup in `authn.sessions` (`< 0.1 ms`) |
| **Standard OIDC RPs** (GitLab / Grafana / K8s) | 3-part `Ed25519` (RFC 9864) or `EdDSA` JWT | `~650 B` | `GET /t/{slug}/.well-known/jwks.json` |
| **S2S & CI runners** | 3-part RFC 10073 `MLDSA65-Ed25519-SHA512` or RFC 9964 `ML-DSA-65` `AKP` JWS (4-part legacy hybrid kept compatible) | `~5.0 KB` | Offline `< 0.25 ms` (`iam-pqc-sdk` or pure Go `circl`) via `/.well-known/pqc-jwks.json` |
| **DPoP sender-constrained S2S** | RFC 10073 JWT + `Ed25519` DPoP, or compact `~680 B` JWT (`cnf.jkt`) + `ML-DSA-65` DPoP | `5.6-7.3 KB` (`< 8,192 B` cap) | `iam_pqc_sdk::verify_dpop_proof` (`jkt == cnf.jkt` + `ath` + single-use `jti`) |

### Current scope and roadmap limits

Before binding TCP ports, `iam-server` and `iam-worker` run deterministic Known-Answer Tests (`verify_nist_kats()`) against pinned `SHA3-256` digests and abort startup on mismatch. Client apps enforce explicit `allowed_audiences` on `client_credentials` and RFC 8693 `token-exchange` (`400 invalid_target` on mismatch), with secret rotation (`:rotate-secret`) and logical revocation (`DELETE /apps/{client_id}`).

Upstream OIDC/LDAPS federation remains bounded by the upstream provider's classical `RS256`/`ES256` keys. Multi-replica Kubernetes HA (`k8s/`, `PodSecurity: restricted`, PgBouncer transaction pooling, distributed PostgreSQL rate limiting), automated `SLH-DSA-SHAKE-128f` S3 Object Lock WORM & TLS 1.3 RFC 5424 Syslog replication, and zero-downtime root master-seed rotation (`salus keys rewrap-master`) ship in `v1.3.0` ([HA, PgBouncer & WORM S3 Guide](docs/en/ha-pgbouncer-worm-s3-guide.md)). Browser-redirect upstream login (`idp_hint`), a multi-tenant web admin SPA, HTTP/3, and PKCS#11 HSM adapters remain on the roadmap; see [Roadmap & Limits](docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md).

## Architecture & Workspace Crates

```mermaid
flowchart TB
    WEB["Browser Hosted Login UI (135B Phantom Cookie + Passkeys)"] --> SRV
    RP["OIDC RPs & S2S Services (Ed25519 / RFC 10073 / AKP + DPoP)"] --> SRV
    CLI["salus-cli (Quickstart / Bootstrap / Offline Verify / KAT Bench)"] --> SRV

    subgraph Runtime["Binaries (:8460 REST/OIDC · :8461 gRPC AuthZ · 127.0.0.1:8462 Metrics)"]
        SRV["iam-server"]
        WRK["iam-worker (Outbox SKIP LOCKED + SLH-DSA WORM Anchors)"]
    end

    subgraph BoundedContexts["Bounded Contexts (crates/bc-* · Zero Cross-Imports)"]
        BC["bc-tenants · bc-bot-defense · bc-authn-oidc · bc-federation-scim · bc-authz-zanzibar · bc-audit-worm"]
    end

    subgraph Kernel["Shared Kernel & Consumer SDK"]
        KRN["kernel-types · kernel-pqc · kernel-http-guard · kernel-vault · kernel-outbox · kernel-observability · iam-pqc-sdk"]
    end

    SRV --> BoundedContexts
    WRK --> BoundedContexts
    BoundedContexts --> Kernel
    BoundedContexts --> PG["PostgreSQL 16 (:8469 · 7 Isolated Schemas / 29 Tables / V1..V11)"]
    Kernel --> VLT["LocalSealedVault (0600) or Vault / OpenBao HTTP KV v2"]
```

| Crate / Binary | Role |
|---|---|
| `kernel-pqc` / `iam-pqc-sdk` | FIPS 203/204/205, X-Wing, `MAL-BIND` v2 envelopes, RFC 10073/9964/9864, pinned KATs, CycloneDX 1.6 CBOM, and zero-DB offline token/DPoP verifier. |
| `kernel-vault` / `kernel-http-guard` | `HttpKvVaultAdapter` + `LocalSealedVaultAdapter`, DNS-pinned anti-SSRF WAN client, and CIDR-restricted LAN client. |
| `kernel-outbox` / `kernel-observability` / `kernel-types` | `FOR UPDATE SKIP LOCKED` CloudEvents outbox, JSON tracing, Prometheus metrics, `/health` & `/ready` probes, and typed IDs (`Zookie`, `TenantId`). |
| `bc-tenants` / `bc-bot-defense` | Root bootstrap, tenant/app lifecycle (`allowed_audiences`), key rotation, and pre-DB 3-tier anti-bot nonces/attestations (zero visual CAPTCHAs). |
| `bc-authn-oidc` / `bc-federation-scim` | Argon2id bulkhead, Hosted Login & Consent UI, Passkeys, atomic TOTP, OAuth 2.1 PAR/PKCE/DPoP, RFC 8693, anti-auto-merge IdP links, and atomic SCIM 2.0 offboarding. |
| `bc-authz-zanzibar` / `bc-audit-worm` | Static DAG compiler + `< 2 ms` `Bounded-BFS` ReBAC/RBAC/ABAC with `Zookie` consistency, plus `SHA3-256` hash-chained ledger anchored with `SLH-DSA-SHAKE-128f`. |
| `iam-server` / `iam-worker` / `salus-cli` | HTTP/gRPC server, async outbox/WORM worker, and `salus` operator CLI. |

## Coupling Consumers (Wally West & Polyglot Services)

For **Wally West CI/CD**, run `salus bootstrap apply --file examples/wally-west-bootstrap.json --out-creds ./out-creds`. That command creates the `wally` realm (`wally-west-console` + `wally-west-s2s-pqc` with `allowed_audiences: ["wally-west-api", "sovereign-iam-api"]`) and writes `0600` `./out-creds/wally-s2s.env` populated with `WALLY_SALUS_*`; see [Wally West / Aegis / Lastro Integration](docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md). Copy-paste verifiers for Node.js / Python / Go / Rust live in [Plug Salus in 5 Minutes](docs/en/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

Downstream Rust services can verify post-quantum JWS and RFC 9449 DPoP proofs offline through `iam-pqc-sdk`:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    SdkVerifyError, TokenVerificationOptions, verify_dpop_proof, verify_pqc_access_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument};

pub fn verify_pqc_call(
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
    verify_dpop_proof(dpop_proof, http_method, http_url, Some(access_token), expected_jkt, now, 60)?;
    Ok(claims)
}
```

## Production Deployment & Essential Configuration

Production deployments use `docker-compose.yml` (`IAM_VAULT_MODE=http_kv_v2` against Vault/OpenBao, fail-closed `${VAR:?}` checks, and `deploy/preflight-check.sh`). Full variable reference: [`.env.example`](.env.example).

```bash
cp .env.example .env
# Populate 256-bit / 512-bit secrets in .env (chmod 0600), then validate and start:
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d

# Verified PostgreSQL 16 backup and non-destructive restore check:
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag prod-snapshot
./scripts/db-restore.sh --verify-only --backup-dir ./backups
```

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `POSTGRES_PASSWORD` | Yes | None | PostgreSQL 16 `scram-sha-256` password. |
| `IAM_PQC_MASTER_SEED_HEX` | Yes | None | Master seed (`>= 128` hex chars / `64 B`) deriving root KEK and WORM keys. |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | Yes | None | Constant-time token checked on `POST /api/v1/bootstrap` (`X-Bootstrap-Token`). |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | Yes | None | Secret (`>= 32 B`) signing stateless Tier 0 anti-bot challenges. |
| `IAM_VAULT_MODE` | No | `http_kv_v2` | `http_kv_v2` (Vault / OpenBao via `IAM_VAULT_URL` + `IAM_VAULT_TOKEN`) or `local_sealed_file`. |
| `IAM_ISSUER_BASE_URL` | No | `https://localhost:8460` | External base URL emitted in JWT `iss` claims and OIDC Discovery. |
| `IAM_TLS_ENABLED` | No | `false` | Enables native TLS 1.3 `X25519MLKEM768` on `:8460` and `:8461` with mounted certs. |

## Documentation (`32` Bilingual Guides) & Verification

Portuguese guides live in `docs/` ([docs/manifest.json](docs/manifest.json)) and English guides in `docs/en/` ([docs/en/manifest.json](docs/en/manifest.json)):

| Track | Guides (`docs/en/`) |
| :--- | :--- |
| **1. Architecture** | [Introduction & Architecture](docs/en/01-visao-geral/introducao-e-arquitetura.md) · [Central IAM Engine Contract](docs/en/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md) · [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) |
| **2. Operations** | [60s Quickstart](docs/en/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md) · [Docker Compose & Variables](docs/en/02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) · [PQC TLS & Probes](docs/en/02-operacao-e-deploy/tls-pqc-preflight-e-probes.md) · [Backup & Upgrade](docs/en/02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md) · [Container Hardening](docs/en/02-operacao-e-deploy/hardening-container-preflight-e-dockerfile.md) · [PostgreSQL 7 Schemas](docs/en/02-operacao-e-deploy/modelo-postgresql-7-schemas.md) · [Roadmap & Limits](docs/en/02-operacao-e-deploy/roadmap-limites-e-features.md) |
| **3. OAuth 2.1 & Directory** | [OAuth 2.1 PAR/PKCE](docs/en/03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md) · [Passkeys](docs/en/03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md) · [Phantom Sessions](docs/en/03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) · [Admin Directory](docs/en/03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md) · [SCIM 2.0 Offboarding](docs/en/03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md) · [IdP Federation](docs/en/03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md) |
| **4. Post-Quantum Crypto** | [X-Wing / RFC 10073 / DPoP](docs/en/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md) · [KATs & CBOM](docs/en/04-criptografia-pos-quantica/kats-cbom-suites-e-health.md) · [Split-Token](docs/en/04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md) · [Vault Envelope](docs/en/04-criptografia-pos-quantica/envelope-vault-master-seed-e-rotacao-de-chaves.md) · [SLH-DSA WORM Ledger](docs/en/04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md) |
| **5. Product Integration** | [5-Minute Polyglot Cookbook](docs/en/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md) · [OIDC RPs (GitLab / Grafana / K8s)](docs/en/05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md) · [S2S & `iam-pqc-sdk`](docs/en/05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) · [Zanzibar & Zookie](docs/en/05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md) · [Wally West / Aegis / Lastro](docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) |
| **6. API & Security** | [API Payloads & Error Troubleshooting](docs/en/06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md) · [HTTP / gRPC / Metrics](docs/en/06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md) · [BotDefense Tiers](docs/en/06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) · [openapi-v1.yaml](docs/contracts/openapi-v1.yaml) · [CHANGELOG.md](CHANGELOG.md) |

Local workspace check:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Contributing & License

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a Pull Request and report security issues privately via [SECURITY.md](SECURITY.md). Licensed under [Apache-2.0](LICENSE).
