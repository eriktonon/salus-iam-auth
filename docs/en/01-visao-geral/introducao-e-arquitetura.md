---
title: "Introduction and Architecture of Salus IAM Auth"
slug: "introducao-e-arquitetura"
sidebar_position: 1
category: "visao-geral"
order: 1
version: "1.1.0"
---

# Introduction and Architecture of Salus IAM Auth

Salus IAM Auth (`v1.1.0` — Auth 2027 Post-Quantum Reference) is the multi-tenant IAM control plane in this repository. It issues identity (IdP) and decides authorization (PDP). Consumer products join as Relying Party (RP) and Policy Enforcement Point (PEP). Internal runtime names remain `sovereign-iam`: binaries `iam-server`, `iam-worker`, and `salus` (`salus-cli`), cookie `sovereign_iam_sid`, and ports `:8460..8469`.

In `v1.1.0`, `iam-server` embeds a **Zero-CDN WCAG 2.1 AA Hosted Login & Consent UI** (`/t/{slug}/login` and `/t/{slug}/consent`) and an **Interactive API Portal** (`GET /docs` and `GET /openapi.yaml`). Tenant, app, SCIM, and Zanzibar schema administration operates via REST/gRPC and `salus-cli` (an admin web SPA remains on the roadmap). Invariants `AD-01..AD-14` are in [ARCHITECTURE-SPINE.md](../../../ARCHITECTURE-SPINE.md). Capabilities `CAP-01..CAP-12` are in [SPEC.md](../../../SPEC.md).

## Workspace and crates

The Cargo workspace has 16 members. CI enforces zero `bc-X -> bc-Y` imports, zero `kernel-* -> bc-*` imports, and zero `sqlx` inside `iam-pqc-sdk`.

| Crate / binary | PostgreSQL schema | Role |
| :--- | :--- | :--- |
| `kernel-types` | none | Typed IDs, `Zookie`, `KernelError` |
| `kernel-pqc` | none | FIPS 203/204/205, X-Wing, RFC 10073/9964/9864, pinned KATs, CBOM, TLS `X25519MLKEM768` |
| `kernel-http-guard` | none | Anti-SSRF `PublicWanClient` and `SovereignLanClient` |
| `kernel-vault` | none | `MAL-BIND` v2 envelope, `HttpKvVaultAdapter`, and `LocalSealedVaultAdapter` (`0600`) |
| `kernel-outbox` | `kernel` | CloudEvents outbox, DLQ, inbox |
| `kernel-observability` | none | Tracing, probes, Prometheus metrics |
| `iam-pqc-sdk` | none | Zero-DB offline verification (`Ed25519`, RFC 10073, `AKP`, hybrid, and `DPoP`) |
| `bc-tenants` | `tenants` | Bootstrap, tenants, apps (`require_dpop`, `first_party_skip_consent`), key rotation |
| `bc-bot-defense` | `defense` | Tier-bound HMAC challenge, attestation, rate limit |
| `bc-authn-oidc` | `authn` | Argon2id, COSE `-8`/`-49` Passkeys, atomic TOTP, Hosted UI, OAuth 2.1 + `DPoP` |
| `bc-federation-scim` | `federation` | Upstream IdPs, SCIM 2.0, anti-auto-merge |
| `bc-authz-zanzibar` | `authz` | Schema DSL, tuples, Check, Zookie |
| `bc-audit-worm` | `audit` | SHA3-256 chain and SLH-DSA anchors |
| `iam-server` | via `bc-*` | Listeners `:8460` (REST/OIDC/Hosted UI/`/docs`), `:8461`, `:8462` |
| `iam-worker` | via `kernel` / `bc-*` | Outbox and WORM anchors, no host port |
| `salus-cli` (`salus`) | via HTTP / SDK | `< 60 s` quickstart, `bootstrap apply`, `dpop proof`, `token exchange`, `verify`, `kat-bench` |

## Listeners and ports

`iam-server` starts three listeners in one process:

| Bind | Role |
| :--- | :--- |
| `:8460` | REST, OIDC Discovery, OAuth 2.1, Hosted Login & Consent UI, `/docs` Portal, `/openapi.yaml`, Passkeys, SCIM 2.0, AuthZ REST, `/health`, `/ready` |
| `:8461` | HTTP/2 gRPC `sovereign.iam.authz.v1.AuthzService` |
| `127.0.0.1:8462` | Loopback `/metrics`, `/health`, `/ready` |

`iam-worker` publishes no host port. Compose maps only the worker internal health. The process drains `kernel.outbox_events` with `FOR UPDATE SKIP LOCKED` and seals WORM batches. PostgreSQL 16 listens on `127.0.0.1:8469`. The model is in [PostgreSQL model: 7 schemas and 27 tables](../02-operacao-e-deploy/modelo-postgresql-7-schemas.md) and the long ER file [docs/database-model.md](../database-model.md).

```mermaid
flowchart TB
    RP["Consumer RP/PEP"] --> REST[":8460 REST/OIDC/SCIM"]
    RP --> GRPC[":8461 gRPC AuthZ"]
    REST --> PG["PostgreSQL 16 :8469"]
    WRK["iam-worker"] --> PG
    REST --> MET["127.0.0.1:8462 /metrics"]
    WRK --> WORM["audit.worm_anchors"]
```

Code pools: `iam-server` opens at most 20 connections; `iam-worker` opens at most 8. Compose PostgreSQL uses `max_connections=60`.

## Persistence and boundaries

Schemas `kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, and `audit` hold 27 tables (`V1..V9`). There is no cross-schema FK or `JOIN`. Cross-context references use application-validated UUIDs. Intra-schema child tables use composite FK `(tenant_id, parent_id)`.

Deterministic KATs (pinned `SHA3-256` digests, zero OS-random calls) run at `iam-server` and `iam-worker` boot through `kernel_pqc::verify_nist_kats()`. Failure aborts the process before sockets open. `/health` returns `pqc_kat_verified`. Detail: [KATs, CBOM, suites and health](../04-criptografia-pos-quantica/kats-cbom-suites-e-health.md).

## TLS on the local template

Code in `crates/kernel-pqc` builds TLS 1.3 with group `X25519MLKEM768` (`rustls` + `aws-lc-rs`). Template `.env.example` sets `IAM_TLS_ENABLED=false`. With that flag, `:8460` and `:8461` speak HTTP. A TLS client against that port gets a version error (`wrong version number`). `:8462` stays HTTP even when TLS is on for the other listeners.

Production TLS needs `IAM_TLS_ENABLED=true` and readable certificates. Current Compose declares no certificate volume. Procedure: [PQC TLS, preflight and probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md). Remaining limits: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Discovery and tenant

There is no fixed public slug. The operator chooses `tenant_slug` on `POST /api/v1/bootstrap`. The slug must match `^[a-z0-9][a-z0-9-]{1,62}$` (`validate_tenant_slug`). Discovery lives at `/t/{slug}/.well-known/openid-configuration`. The quickstart uses `acme-root` as the bootstrap example.

```bash
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/openid-configuration | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/jwks.json | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/pqc-jwks.json | jq .
```

Discovery for an unknown slug returns `404`. Classic JWKS: `kty=OKP`, `crv=Ed25519`, `alg=Ed25519`/`EdDSA`. PQC JWKS: `akp_keys` (RFC 9964 `kty=AKP` for `ML-DSA-65` and RFC 10073 `MLDSA65-Ed25519-SHA512`) and `keys` (`kty=PQC-COMPOSITE`).

## Split-Token and `< 8 KB` `DPoP` in one line per channel

An `ML-DSA-65` signature is 3,309 bytes. HTTP cookies have a 4,096-byte ceiling and L7 proxies enforce an 8,192-byte HTTP header budget. Salus therefore issues a Phantom cookie (`SameSite=Lax`) for browser/Hosted UI, a 3-part `Ed25519`/`EdDSA` JWS for classic RPs, and 3-part post-quantum JWS tokens (**RFC 10073** / **`AKP`**) + `< 8 KB` **RFC 9449 `DPoP`** proofs for S2S. See [Split-Token: Phantom, EdDSA, RFC 10073 / AKP, and PQC DPoP](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).

## Where to read next

| Topic | Guide or file |
| :--- | :--- |
| Plug Salus in 5 minutes (Node.js, Python, Go, Rust) | [Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md) |
| Practical API payloads & error troubleshooting | [Practical API Reference: Payloads, Workflows, and Error Troubleshooting](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md) |
| Minimum contract for a new product | [Salus as the central IAM engine for new products](salus-engine-iam-central-para-produtos-novos.md) |
| Compose bring-up | [Docker Compose installation and environment variables](../02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) |
| Login, OAuth, Passkeys, SCIM | **Authentication, OAuth and Directory** (`03-*`) |
| Release limits | [Roadmap, limits and unsupported features](../02-operacao-e-deploy/roadmap-limites-e-features.md) |
| OpenAPI and Protobuf | [docs/contracts/openapi-v1.yaml](../../contracts/openapi-v1.yaml), [docs/contracts/authz-v1.proto](../../contracts/authz-v1.proto) |
| Day-2 runbook | [docs/runbook-sre.md](../runbook-sre.md) |
