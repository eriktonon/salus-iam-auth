---
title: "OAuth 2.1: PAR, PKCE, refresh and introspect"
slug: "oauth21-par-pkce-refresh-e-introspect"
sidebar_position: 1
category: "autenticacao-oauth-e-diretorio"
order: 1
version: "1.0.0"
---

# OAuth 2.1: PAR, PKCE, refresh and introspect

The tenant exposes OAuth 2.1 at `/t/{slug}/oauth2/*`. Discovery announces PAR, PKCE `S256` and `EdDSA`. Implicit flow is not in the document. Long payloads: [docs/sdk-integration-guide.md](../sdk-integration-guide.md) and [docs/contracts/openapi-v1.yaml](../../contracts/openapi-v1.yaml).

`GET /oauth2/authorize` requires a Phantom session. Without Hosted Login UI, the BFF authenticates first. Limit: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Endpoints

| Method | Path | Auth |
| :--- | :--- | :--- |
| `POST` | `/t/{slug}/oauth2/par` | `client_id` (+ secret if confidential) |
| `GET` | `/t/{slug}/oauth2/authorize` | Phantom session |
| `POST` | `/t/{slug}/oauth2/token` | JSON or `application/x-www-form-urlencoded` |
| `POST` | `/t/{slug}/oauth2/introspect` | `iam:admin` or `iam:authz:check` |
| `POST` | `/t/{slug}/oauth2/revoke` | tenant session or Bearer |

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/openid-configuration" | jq .
```

## 1. PAR with PKCE S256

```bash
CODE_VERIFIER="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')"
CODE_CHALLENGE="$(printf '%s' "${CODE_VERIFIER}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

PAR_RESP="$(curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/par" \
  -H "Content-Type: application/json" \
  -d "{
    \"client_id\": \"${CLIENT_ID}\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://product.example.internal/auth/callback\",
    \"response_type\": \"code\",
    \"scope\": \"openid profile email\",
    \"state\": \"$(uuidgen)\",
    \"nonce\": \"$(uuidgen)\",
    \"code_challenge\": \"${CODE_CHALLENGE}\",
    \"code_challenge_method\": \"S256\"
  }")"
printf '%s\n' "${PAR_RESP}" | jq .
REQUEST_URI="$(printf '%s' "${PAR_RESP}" | jq -r '.request_uri')"
```

`ParRequestInput` requires `code_challenge` and `code_challenge_method`. A method other than `S256` fails. PAR returns `201` with `request_uri` and `expires_in`.

## 2. Authorize with a Phantom session

Log in first ([login-phantom-argon2-e-sessoes](login-phantom-argon2-e-sessoes.md)) and reuse the cookie jar.

```bash
curl -fsS -b /tmp/salus-cookie.jar -D - -o /dev/null \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/authorize?client_id=${CLIENT_ID}&request_uri=${REQUEST_URI}"
```

Success: `302` with `Location` containing `code` and `state`. No session: `401` `Phantom session required for /oauth2/authorize`. Non-admin principal requesting `iam:*` or `scim:*`: `403`.

On the HTTP template the `Secure` cookie does not stick in a browser. Use `curl` with a jar in HTTP lab.

## 3. authorization_code token

```bash
curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"authorization_code\",
    \"client_id\": \"${CLIENT_ID}\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://product.example.internal/auth/callback\",
    \"code\": \"${AUTH_CODE}\",
    \"code_verifier\": \"${CODE_VERIFIER}\"
  }" | jq .
```

Response: `access_token`, `token_type`, `expires_in`, and when applicable `id_token` and `refresh_token`. Headers include `Cache-Control: no-store`.

The same endpoint accepts `grant_type=refresh_token` and RFC 8693. S2S: [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](../05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).

## 4. Refresh and reuse

Refresh is single-use. Presenting a consumed refresh revokes the family and the associated Phantom session. Alert and SQL: [alertas-prometheus-e-playbooks](../02-operacao-e-deploy/alertas-prometheus-e-playbooks.md).

```bash
curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"refresh_token\",
    \"client_id\": \"${CLIENT_ID}\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"refresh_token\": \"${REFRESH_TOKEN}\"
  }" | jq .
```

## 5. Introspect and revoke

```bash
curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/introspect" \
  -H "Authorization: Bearer ${ADMIN_OR_AUTHZ_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"token\": \"${ACCESS_TOKEN}\"}" | jq .

curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/revoke" \
  -H "Authorization: Bearer ${SESSION_OR_BEARER}" \
  -H "Content-Type: application/json" \
  -d "{\"token\": \"${ACCESS_TOKEN}\"}" | jq .
```

Introspect returns `active` and, if active, claims. Revoke returns `{"revoked": true}`.

## Errors

| HTTP | Code | Typical cause |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | Invalid JSON, missing PKCE, unknown grant |
| `401` | `UNAUTHORIZED` | Authorize without session; invalid client secret |
| `403` | `FORBIDDEN` | Privileged scope without admin; empty scope intersection on exchange |
| `404` | `NOT_FOUND` | Unknown slug |
| `409` | `CONFLICT` | Code or refresh already consumed |

Classic RP (GitLab, Grafana, Kubernetes): [oidc-relying-parties-gitlab-grafana-k8s](../05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md).
