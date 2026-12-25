---
title: "Contrato HTTP, gRPC, probes e métricas"
slug: "contrato-http-grpc-probes-e-metricas"
sidebar_position: 1
category: "referencia-api-e-seguranca"
order: 1
version: "1.0.0"
---

# Contrato HTTP, gRPC, probes e métricas

Este guia mapeia a superfície real de `bins/iam-server/src/handlers/mod.rs` e do gRPC em `:8461`. Schemas, exemplos e códigos de erro ficam em:

- [docs/contracts/openapi-v1.yaml](../contracts/openapi-v1.yaml)
- [docs/contracts/sovereign-iam-api-contract.md](../contracts/sovereign-iam-api-contract.md)
- [docs/contracts/authz-v1.proto](../contracts/authz-v1.proto)

Não copie o OpenAPI para cá.

## Portas

| Porta | Superfície |
| :--- | :--- |
| `:8460` | REST, OIDC, OAuth 2.1, Passkeys, SCIM, AuthZ REST, `/health`, `/ready` |
| `:8461` | gRPC `AuthzService` |
| `127.0.0.1:8462` | `/metrics`, `/health`, `/ready` |
| `127.0.0.1:8469` | PostgreSQL 16 |

Template local: HTTP. TLS: [tls-pqc-preflight-e-probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md).

## Envelope de erro

Toda falha HTTP de handler devolve JSON:

```json
{
  "error": "UNAUTHORIZED",
  "message": "...",
  "correlation_id": "00000000-0000-0000-0000-000000000000"
}
```

`fields` aparece em erro de validação por campo. Header `X-Correlation-Id` ecoa o id. `429` inclui `Retry-After: 2`.

| HTTP | `error` |
| :--- | :--- |
| `400` | `VALIDATION_ERROR` |
| `401` | `UNAUTHORIZED` |
| `403` | `FORBIDDEN` ou código de domínio (`BOT_ATTESTATION_REQUIRED`) |
| `404` | `NOT_FOUND` |
| `409` | `CONFLICT` ou `NONCE_REPLAY_DETECTED` |
| `413` | `PAYLOAD_TOO_LARGE` |
| `422` | `UNPROCESSABLE` ou código de domínio (`AUTHZ_SCHEMA_CYCLE`, `AUTO_MERGE_FORBIDDEN`) |
| `423` | `ACCOUNT_LOCKED` |
| `429` | `RATE_LIMITED` |
| `503` | `DEPENDENCY_UNAVAILABLE` |
| `500` | `INTERNAL_ERROR` |

## Rotas `:8460`

Fonte: `build_rest_router`.

| Método | Path | Auth |
| :--- | :--- | :--- |
| `GET` | `/health`, `/ready` | Pública |
| `GET` | `/api/v1/pqc/posture` | Sessão / Bearer |
| `GET` | `/api/v1/pqc/cbom` | `iam:admin` ou `iam:audit:read` |
| `POST` | `/api/v1/bootstrap` | `X-Bootstrap-Token` |
| `GET\|POST` | `/api/v1/tenants` | Bearer admin raiz |
| `GET\|POST` | `/api/v1/tenants/{id}/apps` | Bearer |
| `GET\|POST` | `/api/v1/tenants/{id}/users` | Diretório admin |
| `PATCH\|DELETE` | `/api/v1/tenants/{id}/users/{principal_id}` | Diretório admin |
| `POST` | `/api/v1/tenants/{id}/keys:rotate` | Bearer plano de controle |
| `POST` | `/api/v1/defense/challenge`, `/verify` | Pública |
| `GET` | `/t/{slug}/.well-known/openid-configuration` | Pública |
| `GET` | `/t/{slug}/.well-known/jwks.json` | Pública |
| `GET` | `/t/{slug}/.well-known/pqc-jwks.json` | Pública |
| `POST` | `/t/{slug}/authn/register`, `/login` | BotDefense |
| `POST` | `/t/{slug}/authn/logout` | Sessão |
| `GET` | `/t/{slug}/authn/me` | Sessão / Bearer |
| `POST` | `/t/{slug}/authn/passkeys/register/begin\|finish` | Sessão |
| `POST` | `/t/{slug}/authn/passkeys/authenticate/begin\|finish` | Pública / emite cookie |
| `POST` | `/t/{slug}/oauth2/par`, `/token` | Cliente |
| `GET` | `/t/{slug}/oauth2/authorize` | Sessão Phantom |
| `POST` | `/t/{slug}/oauth2/introspect` | `iam:admin` ou `iam:authz:check` |
| `POST` | `/t/{slug}/oauth2/revoke` | Sessão / Bearer |
| `GET\|POST` | `/api/v1/tenants/{id}/idps` | `iam:admin` ou `iam:tenants:write` |
| `POST` | `/api/v1/tenants/{id}/scim/tokens` | `iam:admin` ou `iam:tenants:write` |
| `POST` | `/t/{slug}/federation/{idp_id}/exchange` | BotDefense |
| `GET\|POST` | `/t/{slug}/scim/v2/Users` | Token SCIM `scim:users:write` |
| `PATCH\|DELETE` | `/t/{slug}/scim/v2/Users/{user_id}` | Token SCIM |
| `GET\|POST` | `/t/{slug}/scim/v2/Groups` | Token SCIM `scim:groups:write` |
| `DELETE` | `/t/{slug}/scim/v2/Groups/{group_id}` | Token SCIM |
| `PUT` | `/api/v1/tenants/{id}/authz/schema` | AuthZ write |
| `POST` | `/api/v1/tenants/{id}/authz/tuples:write` | AuthZ write |
| `POST` | `/api/v1/tenants/{id}/authz/check` | AuthZ check |
| `POST` | `/api/v1/tenants/{id}/authz/batch-check` | AuthZ check |
| `POST` | `/api/v1/tenants/{id}/authz/expand` | AuthZ check |
| `POST` | `/api/v1/tenants/{id}/authz/list-objects` | AuthZ check |
| `GET` | `/api/v1/tenants/{id}/audit/anchors` | Híbrido + `iam:audit:read` |

Não há rota REST `LookupSubjects`. Essa RPC existe só no gRPC.

Probe rápido:

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/openid-configuration" | jq .
```

## gRPC `:8461`

Serviço `sovereign.iam.authz.v1.AuthzService`:

- `Check`
- `BatchCheck`
- `Expand`
- `ListObjects`
- `LookupSubjects`
- `WriteTuples`
- `IntrospectToken`

Com TLS desligado, o listener gRPC sobe sem TLS, no mesmo `serve_router_auto` do REST.

## Métricas `:8462`

```bash
curl -fsS http://127.0.0.1:8462/metrics
```

Séries atuais: `iam_pqc_kat_verified`, `iam_db_pool_connections_active`, `iam_db_pool_connections_idle`, `iam_argon2_semaphore_available`, `iam_argon2_semaphore_rejected_total`, `iam_bot_defense_decisions_total{verdict}`, `iam_authz_zookie_lag`, `iam_outbox_pending_events`, `iam_worm_anchors_sealed_total`.

Alertas e séries ausentes: [alertas-prometheus-e-playbooks](../02-operacao-e-deploy/alertas-prometheus-e-playbooks.md). Playbooks longos: [docs/runbook-sre.md](../runbook-sre.md). Relatório white-box: [docs/security-audit-report.md](../security-audit-report.md).
