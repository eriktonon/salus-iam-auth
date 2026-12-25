---
title: "Introdução e Arquitetura do Salus IAM Auth"
slug: "introducao-e-arquitetura"
sidebar_position: 1
category: "visao-geral"
order: 1
version: "1.0.0"
---

# Introdução e Arquitetura do Salus IAM Auth

O Salus IAM Auth (`v1.0.0`) é o plano de controle IAM headless deste repositório. Ele emite identidade (IdP) e decide autorização (PDP). Produtos consumidores entram como Relying Party (RP) e Policy Enforcement Point (PEP). O runtime interno permanece `sovereign-iam`: crates `iam-server` e `iam-worker`, cookie `sovereign_iam_sid` e portas `:8460..8469`.

A `v1.0.0` não serve console web, Hosted Login UI nem portal `#/docs`. Operadores e produtos falam com a API. Login no browser, quando o produto precisa de tela, passa pelo BFF do consumidor. Invariantes `AD-01..AD-10` estão em [ARCHITECTURE-SPINE.md](../../ARCHITECTURE-SPINE.md). Capacidades `CAP-01..CAP-08` estão em [SPEC.md](../../SPEC.md).

## Workspace e crates

O Cargo workspace tem 15 membros. CI exige zero import `bc-X -> bc-Y`, zero `kernel-* -> bc-*` e zero `sqlx` dentro de `iam-pqc-sdk`.

| Crate / binário | Schema PostgreSQL | Função |
| :--- | :--- | :--- |
| `kernel-types` | nenhum | IDs tipados, `Zookie`, `KernelError` |
| `kernel-pqc` | nenhum | FIPS 203/204/205, KATs, CBOM, TLS `X25519MLKEM768` |
| `kernel-http-guard` | nenhum | `PublicWanClient` anti-SSRF e `SovereignLanClient` |
| `kernel-vault` | nenhum | Envelope PQC e `HttpKvVaultAdapter` (Vault / OpenBao KV v2) |
| `kernel-outbox` | `kernel` | Outbox CloudEvents, DLQ, inbox |
| `kernel-observability` | nenhum | Tracing, probes, métricas Prometheus |
| `iam-pqc-sdk` | nenhum | Verificação offline Zero-DB |
| `bc-tenants` | `tenants` | Bootstrap, tenants, apps, rotação de chaves |
| `bc-bot-defense` | `defense` | Challenge HMAC, atestação, rate-limit |
| `bc-authn-oidc` | `authn` | Argon2id, Passkeys, OAuth 2.1, Split-Token |
| `bc-federation-scim` | `federation` | IdPs upstream, SCIM 2.0, anti-auto-merge |
| `bc-authz-zanzibar` | `authz` | Schema DSL, tuplas, Check, Zookie |
| `bc-audit-worm` | `audit` | Cadeia SHA3-256 e âncoras SLH-DSA |
| `iam-server` | via `bc-*` | Listeners `:8460`, `:8461`, `:8462` |
| `iam-worker` | via `kernel` / `bc-*` | Outbox e âncoras WORM, sem porta no host |

## Listeners e portas

`iam-server` sobe três listeners no mesmo processo:

| Bind | Função |
| :--- | :--- |
| `:8460` | REST, OIDC Discovery, OAuth 2.1, Passkeys, SCIM 2.0, AuthZ REST, `/health`, `/ready` |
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

Os schemas `kernel`, `tenants`, `defense`, `authn`, `federation`, `authz` e `audit` somam 26 tabelas (`V1..V8`). Não há FK nem `JOIN` cross-schema. Referências entre contextos usam UUID validado na aplicação. Tabelas filhas intra-schema usam FK composta `(tenant_id, parent_id)`.

KATs rodam no boot de `iam-server` e `iam-worker` via `kernel_pqc::verify_nist_kats()`. Falha aborta o processo antes de abrir socket. `/health` devolve `pqc_kat_verified`. O autoteste é roundtrip interno, não vetor ACVP. Detalhe em [kats-cbom-suites-e-health](../04-criptografia-pos-quantica/kats-cbom-suites-e-health.md).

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

Discovery de slug inexistente devolve `404`. JWKS clássico: `kty=OKP`, `crv=Ed25519`, `alg=EdDSA`. JWKS PQC: `kty=PQC-COMPOSITE`, `alg=Ed25519+ML-DSA-65`.

## Split-Token em uma frase por canal

Assinatura `ML-DSA-65` ocupa 3309 bytes. Cookie HTTP tem teto de 4096 bytes. JWT RFC 7519 tem 3 partes. Por isso o Salus emite cookie Phantom para browser/BFF, JWT `EdDSA` para RP clássico e token de 4 partes para S2S. Ver [split-token-phantom-eddsa-hibrido](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).

## Onde ler o restante

| Tema | Guia ou arquivo |
| :--- | :--- |
| Contrato mínimo para produto novo | [salus-engine-iam-central-para-produtos-novos](salus-engine-iam-central-para-produtos-novos.md) |
| Subida Compose | [instalacao-docker-compose-e-variaveis](../02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) |
| Login, OAuth, Passkeys, SCIM | categoria `autenticacao-oauth-e-diretorio` |
| Limites da release | [roadmap-limites-e-features](../02-operacao-e-deploy/roadmap-limites-e-features.md) |
| Contrato OpenAPI e Protobuf | [docs/contracts/openapi-v1.yaml](../contracts/openapi-v1.yaml), [docs/contracts/authz-v1.proto](../contracts/authz-v1.proto) |
| Runbook Day-2 | [docs/runbook-sre.md](../runbook-sre.md) |
