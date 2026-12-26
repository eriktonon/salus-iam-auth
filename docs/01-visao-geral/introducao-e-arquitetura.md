---
title: "Introdução e Arquitetura do Salus IAM Auth"
slug: "introducao-e-arquitetura"
sidebar_position: 1
category: "visao-geral"
order: 1
version: "1.1.0"
---

# Introdução e Arquitetura do Salus IAM Auth

O Salus IAM Auth (`v1.1.0` — Referência Pós-Quântica Auth 2027) é o plano de controle IAM multi-tenant deste repositório. Ele emite identidade (IdP) e decide autorização (PDP). Produtos consumidores entram como Relying Party (RP) e Policy Enforcement Point (PEP). O runtime interno preserva os identificadores `sovereign-iam`: binários `iam-server`, `iam-worker` e `salus` (`salus-cli`), cookie `sovereign_iam_sid` e portas `:8460..8469`.

Na `v1.1.0`, o `iam-server` embute **Hosted Login e Consent UI Zero-CDN WCAG 2.1 AA** (`/t/{slug}/login` e `/t/{slug}/consent`) e o **Portal Interativo da API** (`GET /docs` e `GET /openapi.yaml`). A administração de tenants, aplicações, SCIM e schemas Zanzibar permanece via REST/gRPC e `salus-cli` (console web admin SPA segue no roadmap). Invariantes `AD-01..AD-14` estão em [ARCHITECTURE-SPINE.md](../../ARCHITECTURE-SPINE.md). Capacidades `CAP-01..CAP-12` estão em [SPEC.md](../../SPEC.md).

## Workspace e crates

O Cargo workspace tem 16 membros. CI exige zero import `bc-X -> bc-Y`, zero `kernel-* -> bc-*` e zero `sqlx` dentro de `iam-pqc-sdk`.

| Crate / binário | Schema PostgreSQL | Função |
| :--- | :--- | :--- |
| `kernel-types` | nenhum | IDs tipados, `Zookie`, `KernelError` |
| `kernel-pqc` | nenhum | FIPS 203/204/205, X-Wing, RFC 10073/9964/9864, KATs cravados, CBOM, TLS `X25519MLKEM768` |
| `kernel-http-guard` | nenhum | `PublicWanClient` anti-SSRF e `SovereignLanClient` |
| `kernel-vault` | nenhum | Envelope `MAL-BIND` v2, `HttpKvVaultAdapter` e `LocalSealedVaultAdapter` (`0600`) |
| `kernel-outbox` | `kernel` | Outbox CloudEvents, DLQ, inbox |
| `kernel-observability` | nenhum | Tracing, probes, métricas Prometheus |
| `iam-pqc-sdk` | nenhum | Verificação offline Zero-DB (`Ed25519`, RFC 10073, `AKP`, híbrido e `DPoP`) |
| `bc-tenants` | `tenants` | Bootstrap, tenants, apps (`require_dpop`, `first_party_skip_consent`), rotação de chaves |
| `bc-bot-defense` | `defense` | Challenge HMAC vinculado ao tier, atestação, rate-limit |
| `bc-authn-oidc` | `authn` | Argon2id, Passkeys COSE `-8`/`-49`, TOTP atômico, Hosted UI, OAuth 2.1 + `DPoP` |
| `bc-federation-scim` | `federation` | IdPs upstream, SCIM 2.0, anti-auto-merge |
| `bc-authz-zanzibar` | `authz` | Schema DSL, tuplas, Check, Zookie |
| `bc-audit-worm` | `audit` | Cadeia SHA3-256 e âncoras SLH-DSA |
| `iam-server` | via `bc-*` | Listeners `:8460` (REST/OIDC/Hosted UI/`/docs`), `:8461`, `:8462` |
| `iam-worker` | via `kernel` / `bc-*` | Outbox e âncoras WORM, sem porta no host |
| `salus-cli` (`salus`) | via HTTP / SDK | Quickstart `< 60 s`, `bootstrap apply`, `dpop proof`, `token exchange`, `verify`, `kat-bench` |

## Listeners e portas

`iam-server` sobe três listeners no mesmo processo:

| Bind | Função |
| :--- | :--- |
| `:8460` | REST, OIDC Discovery, OAuth 2.1, Hosted Login & Consent UI, Portal `/docs`, `/openapi.yaml`, Passkeys, SCIM 2.0, AuthZ REST, `/health`, `/ready` |
| `:8461` | gRPC HTTP/2 `sovereign.iam.authz.v1.AuthzService` |
| `127.0.0.1:8462` | `/metrics`, `/health` e `/ready` no loopback |

`iam-worker` não publica porta no host. O Compose mapeia só o health interno do worker. O processo drena `kernel.outbox_events` com `FOR UPDATE SKIP LOCKED` e sela lotes WORM. PostgreSQL 16 escuta em `127.0.0.1:8469`. O modelo está em [modelo-postgresql-7-schemas](../02-operacao-e-deploy/modelo-postgresql-7-schemas.md) e no ER longo [docs/database-model.md](../database-model.md).

```mermaid
flowchart TB
    RP["Produto RP/PEP"] --> REST[":8460 REST/OIDC/SCIM"]
    RP --> GRPC[":8461 gRPC AuthZ"]
    REST --> PG["PostgreSQL 16 :8469"]
    WRK["iam-worker"] --> PG
    REST --> MET["127.0.0.1:8462 /metrics"]
    WRK --> WORM["audit.worm_anchors"]
```

Pools no código: `iam-server` abre no máximo 20 conexões; `iam-worker` abre no máximo 8. O PostgreSQL do Compose usa `max_connections=60`.

## Persistência e fronteiras

Os schemas `kernel`, `tenants`, `defense`, `authn`, `federation`, `authz` e `audit` somam 27 tabelas (`V1..V9`). Não há FK nem `JOIN` cross-schema. Referências entre contextos usam UUID validado na aplicação. Tabelas filhas intra-schema usam FK composta `(tenant_id, parent_id)`.

KATs determinísticos (`SHA3-256` cravados, zero chamadas ao CSPRNG do SO) rodam no boot de `iam-server` e `iam-worker` via `kernel_pqc::verify_nist_kats()`. Falha aborta o processo antes de abrir socket. `/health` devolve `pqc_kat_verified`. Detalhe em [kats-cbom-suites-e-health](../04-criptografia-pos-quantica/kats-cbom-suites-e-health.md).

## TLS no template local

O código em `crates/kernel-pqc` monta TLS 1.3 com grupo `X25519MLKEM768` (`rustls` + `aws-lc-rs`). O template `.env.example` define `IAM_TLS_ENABLED=false`. Com essa flag, `:8460` e `:8461` falam HTTP. Um cliente TLS contra essa porta recebe erro de versão (`wrong version number`). `:8462` permanece HTTP mesmo com TLS ligado nos outros listeners.

Produção com TLS exige `IAM_TLS_ENABLED=true` e certificados legíveis. O Compose atual não declara volume de certificados. O procedimento está em [tls-pqc-preflight-e-probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md). Limites restantes estão no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Discovery e tenant

Não existe slug público fixo. O operador escolhe `tenant_slug` no `POST /api/v1/bootstrap`. O slug precisa casar `^[a-z0-9][a-z0-9-]{1,62}$` (`validate_tenant_slug`). Discovery fica em `/t/{slug}/.well-known/openid-configuration`. O quickstart usa `acme-root` como exemplo de bootstrap.

```bash
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/openid-configuration | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/jwks.json | jq .
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/pqc-jwks.json | jq .
```

Discovery de slug inexistente devolve `404`. JWKS clássico: `kty=OKP`, `crv=Ed25519`, `alg=Ed25519`/`EdDSA`. JWKS PQC: `akp_keys` (`kty=AKP` RFC 9964 para `ML-DSA-65` e RFC 10073 `MLDSA65-Ed25519-SHA512`) e `keys` (`kty=PQC-COMPOSITE`).

## Split-Token e `DPoP` `< 8 KB` em uma frase por canal

Assinatura `ML-DSA-65` ocupa 3.309 bytes. Cookie HTTP tem teto de 4.096 bytes e proxies HTTP aplicam orçamento de 8.192 bytes nos cabeçalhos. Por isso o Salus emite cookie Phantom (`SameSite=Lax`) para browser/Hosted UI, JWS `Ed25519`/`EdDSA` de 3 partes para RPs clássicos e JWS pós-quânticos de 3 partes (**RFC 10073** / **`AKP`**) + **RFC 9449 `DPoP`** `< 8 KB` para S2S. Ver [split-token-phantom-eddsa-hibrido](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).

## Onde ler o restante

| Tema | Guia ou arquivo |
| :--- | :--- |
| Plugar em 5 minutos (Node.js, Python, Go, Rust) | [plugar-salus-em-5-minutos-nodejs-python-go-rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md) |
| Payloads `curl` e diagnóstico de erros | [referencia-pratica-api-payloads-e-erros](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md) |
| Contrato mínimo para produto novo | [salus-engine-iam-central-para-produtos-novos](salus-engine-iam-central-para-produtos-novos.md) |
| Subida Compose | [instalacao-docker-compose-e-variaveis](../02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) |
| Login, OAuth, Passkeys, SCIM | categoria `autenticacao-oauth-e-diretorio` |
| Limites da release | [roadmap-limites-e-features](../02-operacao-e-deploy/roadmap-limites-e-features.md) |
| Contrato OpenAPI e Protobuf | [docs/contracts/openapi-v1.yaml](../contracts/openapi-v1.yaml), [docs/contracts/authz-v1.proto](../contracts/authz-v1.proto) |
| Runbook Day-2 | [docs/runbook-sre.md](../runbook-sre.md) |
