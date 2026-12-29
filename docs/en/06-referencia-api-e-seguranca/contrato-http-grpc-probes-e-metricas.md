---
title: "HTTP, gRPC, probes and metrics contract"
slug: "contrato-http-grpc-probes-e-metricas"
sidebar_position: 1
category: "referencia-api-e-seguranca"
order: 1
version: "1.1.0"
---

# HTTP, gRPC, probes and metrics contract

This guide maps the real surface in `bins/iam-server/src/handlers/mod.rs` and gRPC on `:8461` in `v1.1.0`. Practical `curl` examples, JSON payloads, and the 10-second troubleshooting table live in [Practical API Reference: Payloads, Workflows, and Error Troubleshooting](referencia-pratica-api-payloads-e-erros.md), alongside:

- Built-in Zero-CDN interactive API portal: `GET http://127.0.0.1:8460/docs` and `GET http://127.0.0.1:8460/openapi.yaml`
- [docs/contracts/openapi-v1.yaml](../../contracts/openapi-v1.yaml)
- [docs/contracts/sovereign-iam-api-contract.md](../contracts/sovereign-iam-api-contract.md)
- [docs/contracts/authz-v1.proto](../../contracts/authz-v1.proto)

## Ports

| Port | Surface |
| :--- | :--- |
| `:8460` | REST, OIDC, OAuth 2.1, Hosted Login & Consent UI, `/docs` Portal, `/openapi.yaml`, Passkeys, SCIM, AuthZ REST, `/health`, `/ready` |
| `:8461` | gRPC `AuthzService` |
| `127.0.0.1:8462` | `/metrics`, `/health`, `/ready` |
| `127.0.0.1:8469` | PostgreSQL 16 |

Local template: HTTP. TLS: [PQC TLS, preflight and probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md).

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
| `GET` | `/docs`, `/openapi.yaml`, `/api/v1/openapi.yaml` | Public (Zero-CDN interactive API portal & OpenAPI 3.1 YAML) |
| `GET` | `/health`, `/ready` | Public |
| `GET` | `/api/v1/pqc/posture` | Session / Bearer / `DPoP` |
| `GET` | `/api/v1/pqc/cbom` | `iam:admin` or `iam:audit:read` |
| `POST` | `/api/v1/bootstrap` | `X-Bootstrap-Token` |
| `GET\|POST` | `/api/v1/tenants` | Root admin Session / Bearer |
| `GET\|POST` | `/api/v1/tenants/{id}/apps` | Admin Session / Bearer |
| `GET\|POST` | `/api/v1/tenants/{id}/users` | Admin directory |
| `PATCH\|DELETE` | `/api/v1/tenants/{id}/users/{principal_id}` | Admin directory |
| `POST` | `/api/v1/tenants/{id}/keys:rotate` | Control-plane Bearer (`sovereign-iam-api`) |
| `POST` | `/api/v1/defense/challenge`, `/verify` | Public |
| `GET` | `/t/{slug}/.well-known/openid-configuration` | Public |
| `GET` | `/t/{slug}/.well-known/jwks.json` | Public |
| `GET` | `/t/{slug}/.well-known/pqc-jwks.json` | Public |
| `GET\|POST` | `/t/{slug}/login` | Public (Zero-CDN WCAG 2.1 AA SSR Hosted Login, CSRF + BotDefense) |
| `GET\|POST` | `/t/{slug}/consent` | Phantom session (Zero-CDN WCAG 2.1 AA SSR OIDC Consent) |
| `POST` | `/t/{slug}/authn/register`, `/login` | BotDefense (`X-Bot-Attestation`) |
| `POST` | `/t/{slug}/authn/logout` | Session / Bearer |
| `GET` | `/t/{slug}/authn/me` | Session / Bearer / `DPoP` |
| `POST` | `/t/{slug}/authn/passkeys/register/begin\|finish` | Session / Bearer |
| `POST` | `/t/{slug}/authn/passkeys/authenticate/begin\|finish` | Public / issues cookie |
| `POST` | `/t/{slug}/oauth2/par`, `/token` | Client (`Authorization: Basic` or body, + optional `DPoP`) |
| `GET` | `/t/{slug}/oauth2/authorize` | Phantom session (or `302 -> /t/{slug}/login` redirect for HTML browsers) |
| `GET\|POST` | `/t/{slug}/oauth2/userinfo` | `Authorization: Bearer` or `Authorization: DPoP` + `DPoP` |
| `POST` | `/t/{slug}/oauth2/introspect` | `Authorization: Basic` (confidential client) or `iam:admin` / `iam:authz:check` |
| `POST` | `/t/{slug}/oauth2/revoke` | `Authorization: Basic` or Session / Bearer |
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

Exported series in `v1.1.0`: `iam_pqc_kat_verified`, `iam_db_pool_connections_active`, `iam_db_pool_connections_idle`, `iam_db_pool_connections_wait_ms`, `iam_argon2_semaphore_available`, `iam_argon2_semaphore_rejected_total`, `iam_bot_defense_decisions_total{verdict}`, `iam_refresh_token_reuse_detected_total`, `iam_security_events_total{event="REFRESH_TOKEN_REUSE_DETECTED"}`, `iam_tls_certificate_not_after_timestamp_seconds`, `iam_authz_zookie_lag`, `iam_outbox_pending_events`, `iam_worm_anchors_sealed_total`, and the `iam_authz_check_duration_seconds_{bucket,sum,count}{path="check"}` histogram.

Prometheus alert rules and playbooks: [Prometheus alerts and playbooks](../02-operacao-e-deploy/alertas-prometheus-e-playbooks.md). Long playbooks: [docs/runbook-sre.md](../runbook-sre.md). White-box report: [docs/security-audit-report.md](../security-audit-report.md).
