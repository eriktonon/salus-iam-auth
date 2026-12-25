---
title: "HTTP, gRPC, probes and metrics contract"
slug: "contrato-http-grpc-probes-e-metricas"
sidebar_position: 1
category: "referencia-api-e-seguranca"
order: 1
version: "1.0.0"
---

# HTTP, gRPC, probes and metrics contract

This guide maps the real surface in `bins/iam-server/src/handlers/mod.rs` and gRPC on `:8461`. Schemas, examples and error codes live in:

- [docs/contracts/openapi-v1.yaml](../../contracts/openapi-v1.yaml)
- [docs/contracts/sovereign-iam-api-contract.md](../contracts/sovereign-iam-api-contract.md)
- [docs/contracts/authz-v1.proto](../../contracts/authz-v1.proto)

Do not copy OpenAPI here.

## Ports

| Port | Surface |
| :--- | :--- |
| `:8460` | REST, OIDC, OAuth 2.1, Passkeys, SCIM, AuthZ REST, `/health`, `/ready` |
| `:8461` | gRPC `AuthzService` |
| `127.0.0.1:8462` | `/metrics`, `/health`, `/ready` |
| `127.0.0.1:8469` | PostgreSQL 16 |

Local template: HTTP. TLS: [tls-pqc-preflight-e-probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md).

## Error envelope

Every handler HTTP failure returns JSON:

```json
{
  "error": "UNAUTHORIZED",
  "message": "...",
  "correlation_id": "00000000-0000-0000-0000-000000000000"
}
```

`fields` appears on field validation errors. Header `X-Correlation-Id` echoes the id. `429` includes `Retry-After: 2`.

| HTTP | `error` |
| :--- | :--- |
| `400` | `VALIDATION_ERROR` |
| `401` | `UNAUTHORIZED` |
| `403` | `FORBIDDEN` or domain code (`BOT_ATTESTATION_REQUIRED`) |
| `404` | `NOT_FOUND` |
| `409` | `CONFLICT` or `NONCE_REPLAY_DETECTED` |
| `413` | `PAYLOAD_TOO_LARGE` |
| `422` | `UNPROCESSABLE` or domain code (`AUTHZ_SCHEMA_CYCLE`, `AUTO_MERGE_FORBIDDEN`) |
| `423` | `ACCOUNT_LOCKED` |
| `429` | `RATE_LIMITED` |
| `503` | `DEPENDENCY_UNAVAILABLE` |
| `500` | `INTERNAL_ERROR` |

## `:8460` routes

Source: `build_rest_router`.

| Method | Path | Auth |
| :--- | :--- | :--- |
| `GET` | `/health`, `/ready` | Public |
| `GET` | `/api/v1/pqc/posture` | Session / Bearer |
| `GET` | `/api/v1/pqc/cbom` | `iam:admin` or `iam:audit:read` |
| `POST` | `/api/v1/bootstrap` | `X-Bootstrap-Token` |
| `GET\|POST` | `/api/v1/tenants` | Root admin Bearer |
| `GET\|POST` | `/api/v1/tenants/{id}/apps` | Bearer |
| `GET\|POST` | `/api/v1/tenants/{id}/users` | Admin directory |
| `PATCH\|DELETE` | `/api/v1/tenants/{id}/users/{principal_id}` | Admin directory |
| `POST` | `/api/v1/tenants/{id}/keys:rotate` | Control-plane Bearer |
| `POST` | `/api/v1/defense/challenge`, `/verify` | Public |
| `GET` | `/t/{slug}/.well-known/openid-configuration` | Public |
| `GET` | `/t/{slug}/.well-known/jwks.json` | Public |
| `GET` | `/t/{slug}/.well-known/pqc-jwks.json` | Public |
| `POST` | `/t/{slug}/authn/register`, `/login` | BotDefense |
| `POST` | `/t/{slug}/authn/logout` | Session |
| `GET` | `/t/{slug}/authn/me` | Session / Bearer |
| `POST` | `/t/{slug}/authn/passkeys/register/begin\|finish` | Session |
| `POST` | `/t/{slug}/authn/passkeys/authenticate/begin\|finish` | Public / issues cookie |
| `POST` | `/t/{slug}/oauth2/par`, `/token` | Client |
| `GET` | `/t/{slug}/oauth2/authorize` | Phantom session |
| `POST` | `/t/{slug}/oauth2/introspect` | `iam:admin` or `iam:authz:check` |
| `POST` | `/t/{slug}/oauth2/revoke` | Session / Bearer |
| `GET\|POST` | `/api/v1/tenants/{id}/idps` | `iam:admin` or `iam:tenants:write` |
| `POST` | `/api/v1/tenants/{id}/scim/tokens` | `iam:admin` or `iam:tenants:write` |
| `POST` | `/t/{slug}/federation/{idp_id}/exchange` | BotDefense |
| `GET\|POST` | `/t/{slug}/scim/v2/Users` | SCIM token `scim:users:write` |
| `PATCH\|DELETE` | `/t/{slug}/scim/v2/Users/{user_id}` | SCIM token |
| `GET\|POST` | `/t/{slug}/scim/v2/Groups` | SCIM token `scim:groups:write` |
| `DELETE` | `/t/{slug}/scim/v2/Groups/{group_id}` | SCIM token |
| `PUT` | `/api/v1/tenants/{id}/authz/schema` | AuthZ write |
| `POST` | `/api/v1/tenants/{id}/authz/tuples:write` | AuthZ write |
| `POST` | `/api/v1/tenants/{id}/authz/check` | AuthZ check |
| `POST` | `/api/v1/tenants/{id}/authz/batch-check` | AuthZ check |
| `POST` | `/api/v1/tenants/{id}/authz/expand` | AuthZ check |
| `POST` | `/api/v1/tenants/{id}/authz/list-objects` | AuthZ check |
| `GET` | `/api/v1/tenants/{id}/audit/anchors` | Hybrid + `iam:audit:read` |

There is no REST `LookupSubjects` route. That RPC exists only on gRPC.

Quick probe:

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/openid-configuration" | jq .
```

## gRPC `:8461`

Service `sovereign.iam.authz.v1.AuthzService`:

- `Check`
- `BatchCheck`
- `Expand`
- `ListObjects`
- `LookupSubjects`
- `WriteTuples`
- `IntrospectToken`

With TLS off, the gRPC listener starts without TLS, on the same `serve_router_auto` as REST.

## Metrics `:8462`

```bash
curl -fsS http://127.0.0.1:8462/metrics
```

Current series: `iam_pqc_kat_verified`, `iam_db_pool_connections_active`, `iam_db_pool_connections_idle`, `iam_argon2_semaphore_available`, `iam_argon2_semaphore_rejected_total`, `iam_bot_defense_decisions_total{verdict}`, `iam_authz_zookie_lag`, `iam_outbox_pending_events`, `iam_worm_anchors_sealed_total`.

Alerts and missing series: [alertas-prometheus-e-playbooks](../02-operacao-e-deploy/alertas-prometheus-e-playbooks.md). Long playbooks: [docs/runbook-sre.md](../runbook-sre.md). White-box report: [docs/security-audit-report.md](../security-audit-report.md).
