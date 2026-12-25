---
title: "Introduction and Architecture of Salus IAM Auth"
slug: "introducao-e-arquitetura"
sidebar_position: 1
category: "visao-geral"
order: 1
version: "1.0.0"
---

# Introduction and Architecture of Salus IAM Auth

Salus IAM Auth (`v1.0.0`) is the headless IAM control plane in this repository. It issues identity (IdP) and decides authorization (PDP). Consumer products join as Relying Party (RP) and Policy Enforcement Point (PEP). Internal runtime names stay `sovereign-iam`: crates `iam-server` and `iam-worker`, cookie `sovereign_iam_sid`, and ports `:8460..8469`.

`v1.0.0` does not serve a web console, Hosted Login UI, or `#/docs` portal. Operators and products talk to the API. Browser login, when a product needs a screen, goes through the consumer BFF. Invariants `AD-01..AD-10` are in [ARCHITECTURE-SPINE.md](../../../ARCHITECTURE-SPINE.md). Capabilities `CAP-01..CAP-08` are in [SPEC.md](../../../SPEC.md).

## Workspace and crates

The Cargo workspace has 15 members. CI requires zero `bc-X -> bc-Y` imports, zero `kernel-* -> bc-*` imports, and zero `sqlx` inside `iam-pqc-sdk`.

| Crate / binary | PostgreSQL schema | Role |
| :--- | :--- | :--- |
| `kernel-types` | none | Typed IDs, `Zookie`, `KernelError` |
| `kernel-pqc` | none | FIPS 203/204/205, KATs, CBOM, TLS `X25519MLKEM768` |
| `kernel-http-guard` | none | Anti-SSRF `PublicWanClient` and `SovereignLanClient` |
| `kernel-vault` | none | PQC envelope and `HttpKvVaultAdapter` (Vault / OpenBao KV v2) |
| `kernel-outbox` | `kernel` | CloudEvents outbox, DLQ, inbox |
| `kernel-observability` | none | Tracing, probes, Prometheus metrics |
| `iam-pqc-sdk` | none | Zero-DB offline verification |
| `bc-tenants` | `tenants` | Bootstrap, tenants, apps, key rotation |
| `bc-bot-defense` | `defense` | HMAC challenge, attestation, rate limit |
| `bc-authn-oidc` | `authn` | Argon2id, Passkeys, OAuth 2.1, Split-Token |
| `bc-federation-scim` | `federation` | Upstream IdPs, SCIM 2.0, anti-auto-merge |
| `bc-authz-zanzibar` | `authz` | Schema DSL, tuples, Check, Zookie |
| `bc-audit-worm` | `audit` | SHA3-256 chain and SLH-DSA anchors |
| `iam-server` | via `bc-*` | Listeners `:8460`, `:8461`, `:8462` |
| `iam-worker` | via `kernel` / `bc-*` | Outbox and WORM anchors, no host port |

## Listeners and ports

`iam-server` starts three listeners in one process:

| Bind | Role |
| :--- | :--- |
| `:8460` | REST, OIDC Discovery, OAuth 2.1, Passkeys, SCIM 2.0, AuthZ REST, `/health`, `/ready` |
| `:8461` | HTTP/2 gRPC `sovereign.iam.authz.v1.AuthzService` |
| `127.0.0.1:8462` | Loopback `/metrics`, `/health`, `/ready` |

`iam-worker` publishes no host port. Compose maps only the worker internal health. The process drains `kernel.outbox_events` with `FOR UPDATE SKIP LOCKED` and seals WORM batches. PostgreSQL 16 listens on `127.0.0.1:8469`. The model is in [modelo-postgresql-7-schemas](../02-operacao-e-deploy/modelo-postgresql-7-schemas.md) and the long ER file [docs/database-model.md](../database-model.md).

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

Schemas `kernel`, `tenants`, `defense`, `authn`, `federation`, `authz` and `audit` hold 26 tables (`V1..V8`). There is no cross-schema FK or `JOIN`. Cross-context references use application-validated UUIDs. Intra-schema child tables use composite FK `(tenant_id, parent_id)`.

KATs run at `iam-server` and `iam-worker` boot through `kernel_pqc::verify_nist_kats()`. Failure aborts the process before sockets open. `/health` returns `pqc_kat_verified`. The self-test is an internal roundtrip, not an ACVP vector. Detail: [kats-cbom-suites-e-health](../04-criptografia-pos-quantica/kats-cbom-suites-e-health.md).

## TLS on the local template

Code in `crates/kernel-pqc` builds TLS 1.3 with group `X25519MLKEM768` (`rustls` + `aws-lc-rs`). Template `.env.example` sets `IAM_TLS_ENABLED=false`. With that flag, `:8460` and `:8461` speak HTTP. A TLS client against that port gets a version error (`wrong version number`). `:8462` stays HTTP even when TLS is on for the other listeners.

Production TLS needs `IAM_TLS_ENABLED=true` and readable certificates. Current Compose declares no certificate volume. Procedure: [tls-pqc-preflight-e-probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md). Remaining limits: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Discovery and tenant

There is no fixed public slug. The operator chooses `tenant_slug` on `POST /api/v1/bootstrap`. The slug must match `^[a-z0-9][a-z0-9-]{1,62}$` (`validate_tenant_slug`). Discovery lives at `/t/{slug}/.well-known/openid-configuration`. The quickstart uses `acme-root` as the bootstrap example.

```bash
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/openid-configuration | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/jwks.json | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/pqc-jwks.json | jq .
```

Discovery for an unknown slug returns `404`. Classic JWKS: `kty=OKP`, `crv=Ed25519`, `alg=EdDSA`. PQC JWKS: `kty=PQC-COMPOSITE`, `alg=Ed25519+ML-DSA-65`.

## Split-Token in one line per channel

An `ML-DSA-65` signature is 3309 bytes. An HTTP cookie ceiling is 4096 bytes. RFC 7519 JWT has 3 parts. Salus therefore issues a Phantom cookie for browser/BFF, an `EdDSA` JWT for classic RP, and a 4-part token for S2S. See [split-token-phantom-eddsa-hibrido](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).

## Where to read next

| Topic | Guide or file |
| :--- | :--- |
| Minimum contract for a new product | [salus-engine-iam-central-para-produtos-novos](salus-engine-iam-central-para-produtos-novos.md) |
| Compose bring-up | [instalacao-docker-compose-e-variaveis](../02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) |
| Login, OAuth, Passkeys, SCIM | category `autenticacao-oauth-e-diretorio` |
| Release limits | [roadmap-limites-e-features](../02-operacao-e-deploy/roadmap-limites-e-features.md) |
| OpenAPI and Protobuf | [docs/contracts/openapi-v1.yaml](../../contracts/openapi-v1.yaml), [docs/contracts/authz-v1.proto](../../contracts/authz-v1.proto) |
| Day-2 runbook | [docs/runbook-sre.md](../runbook-sre.md) |
