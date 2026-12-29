---
title: "OAuth 2.1: PAR, PKCE, refresh and introspect"
slug: "oauth21-par-pkce-refresh-e-introspect"
sidebar_position: 1
category: "autenticacao-oauth-e-diretorio"
order: 1
version: "1.1.0"
---

# OAuth 2.1: PAR, PKCE, refresh and introspect

The tenant exposes OAuth 2.1 and OIDC Core at `/t/{slug}/oauth2/*`. Discovery announces PAR, PKCE `S256`, `client_secret_basic` (`Authorization: Basic`), `/oauth2/userinfo`, `Ed25519` (RFC 9864) / `EdDSA`, and `dpop_signing_alg_values_supported` (`ML-DSA-65`, `MLDSA65-Ed25519-SHA512`, `Ed25519`, `EdDSA`). Implicit flow is excluded. Runnable Node.js, Python, Go, and Rust examples: [Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

On unauthenticated browser requests (`Accept: text/html`), `GET /t/{slug}/oauth2/authorize` redirects `302 -> /t/{slug}/login` (WCAG 2.1 AA Hosted Login UI) and, when `first_party_skip_consent=false`, to `/t/{slug}/consent`. Non-HTML API calls without a session receive JSON `401`.

## Endpoints

| Method | Path | Auth |
| :--- | :--- | :--- |
| `POST` | `/t/{slug}/oauth2/par` | `Authorization: Basic` (`client_secret_basic`) or body `client_id` (+ secret) (+ opt. `DPoP`) |
| `GET` | `/t/{slug}/oauth2/authorize` | Phantom session (or `302 -> /t/{slug}/login` for HTML browsers) |
| `POST` | `/t/{slug}/oauth2/token` | `Authorization: Basic` or body (JSON or `application/x-www-form-urlencoded`, + opt. `DPoP`) |
| `GET\|POST` | `/t/{slug}/oauth2/userinfo` | `Authorization: Bearer <access_token>` or `Authorization: DPoP <access_token>` + `DPoP` |
| `POST` | `/t/{slug}/oauth2/introspect` | `Authorization: Basic` (confidential client) or Bearer `iam:admin` / `iam:authz:check` |
| `POST` | `/t/{slug}/oauth2/revoke` | `Authorization: Basic` or tenant session / Bearer |

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/openid-configuration" | jq .
```

Fields include `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `pushed_authorization_request_endpoint`, `introspection_endpoint`, `revocation_endpoint`, `jwks_uri`, `pqc_jwks_uri`, `token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"]`, `code_challenge_methods_supported: ["S256"]`, `id_token_signing_alg_values_supported: ["EdDSA", "Ed25519"]`, and `dpop_signing_alg_values_supported`.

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

Log in first ([Phantom login, Argon2id and sessions](login-phantom-argon2-e-sessoes.md)) and reuse the cookie jar.

```bash
curl -fsS -b /tmp/salus-cookie.jar -D - -o /dev/null \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/authorize?client_id=${CLIENT_ID}&request_uri=${REQUEST_URI}"
```

Success: `302` with `Location` carrying `code`, `state`, and `iss`. Missing session: `302 -> /t/{slug}/login` for HTML browsers (`Accept: text/html`) or JSON `401` for API callers. Non-admin principal requesting `iam:*` or `scim:*`: `403`.

## 3. `authorization_code` token and `/oauth2/userinfo`

> **RFC 6749 §2.3 rule:** When authenticating via `Authorization: Basic` (`-u "${CLIENT_ID}:${CLIENT_SECRET}"`), do **not** duplicate `client_secret` in the request body.

```bash
TOKENS="$(curl -fsS -u "${CLIENT_ID}:${CLIENT_SECRET}" \
  -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "redirect_uri=https://product.example.internal/auth/callback" \
  --data-urlencode "code=${AUTH_CODE}" \
  --data-urlencode "code_verifier=${CODE_VERIFIER}")"

ACCESS_TOKEN="$(printf '%s' "${TOKENS}" | jq -r '.access_token')"
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/userinfo" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" | jq .
```

`/oauth2/token` response: `access_token` (`typ: "at+jwt"`, `token_use: "access"`), `token_type` (`Bearer` or `DPoP`), `expires_in`, and when applicable `id_token` (`token_use: "id"`, strictly for RP login callbacks — never send `id_token` as an API `Bearer` token) and `refresh_token`. Headers include `Cache-Control: no-store`.

The same endpoint accepts `grant_type=refresh_token`, `grant_type=client_credentials`, and RFC 8693 (`urn:ietf:params:oauth:grant-type:token-exchange`). PQC S2S + `DPoP`: [S2S with iam-pqc-sdk, RFC 8693, Post-Quantum DPoP, and Zanzibar](../05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).

## 4. Refresh and reuse

Refresh is single-use. Presenting a consumed refresh revokes the family and the associated Phantom session. Alert and SQL: [Prometheus alerts and playbooks](../02-operacao-e-deploy/alertas-prometheus-e-playbooks.md).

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

Classic RP (GitLab, Grafana, Kubernetes): [OIDC Relying Parties: GitLab, Grafana and Kubernetes](../05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md).
