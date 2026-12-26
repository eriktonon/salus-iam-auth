---
title: "OAuth 2.1: PAR, PKCE, refresh e introspect"
slug: "oauth21-par-pkce-refresh-e-introspect"
sidebar_position: 1
category: "autenticacao-oauth-e-diretorio"
order: 1
version: "1.1.0"
---

# OAuth 2.1: PAR, PKCE, refresh e introspect

O tenant expõe OAuth 2.1 e OIDC Core em `/t/{slug}/oauth2/*`. Discovery anuncia PAR, PKCE `S256`, `client_secret_basic` (`Authorization: Basic`), `/oauth2/userinfo`, `Ed25519` (RFC 9864) / `EdDSA` e `dpop_signing_alg_values_supported` (`ML-DSA-65`, `MLDSA65-Ed25519-SHA512`, `Ed25519`, `EdDSA`). Implicit flow não entra no documento. Receitas completas em Node.js, Python, Go e Rust: [plugar-salus-em-5-minutos-nodejs-python-go-rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

Em requisições de navegador (`Accept: text/html`) sem sessão Phantom, `GET /t/{slug}/oauth2/authorize` redireciona `302 -> /t/{slug}/login` (Hosted Login UI WCAG 2.1 AA) e, quando `first_party_skip_consent=false`, para `/t/{slug}/consent`. Chamadas de API sem `Accept: text/html` e sem sessão recebem `401` JSON.

## Endpoints

| Método | Path | Auth |
| :--- | :--- | :--- |
| `POST` | `/t/{slug}/oauth2/par` | `Authorization: Basic` (`client_secret_basic`) ou `client_id` (+ secret) no body (+ `DPoP` opc.) |
| `GET` | `/t/{slug}/oauth2/authorize` | sessão Phantom (ou `302 -> /t/{slug}/login` em browser HTML) |
| `POST` | `/t/{slug}/oauth2/token` | `Authorization: Basic` ou body (JSON ou `application/x-www-form-urlencoded`, + `DPoP` opc.) |
| `GET\|POST` | `/t/{slug}/oauth2/userinfo` | `Authorization: Bearer <access_token>` ou `Authorization: DPoP <access_token>` + `DPoP` |
| `POST` | `/t/{slug}/oauth2/introspect` | `Authorization: Basic` (cliente confidencial) ou Bearer `iam:admin` / `iam:authz:check` |
| `POST` | `/t/{slug}/oauth2/revoke` | `Authorization: Basic` ou sessão / Bearer do tenant |

Discovery:

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/openid-configuration" | jq .
```

Campos incluem `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `pushed_authorization_request_endpoint`, `introspection_endpoint`, `revocation_endpoint`, `jwks_uri`, `pqc_jwks_uri`, `token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"]`, `code_challenge_methods_supported: ["S256"]`, `id_token_signing_alg_values_supported: ["EdDSA", "Ed25519"]` e `dpop_signing_alg_values_supported`.

## 1. PAR com PKCE S256

```bash
CODE_VERIFIER="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')"
CODE_CHALLENGE="$(printf '%s' "${CODE_VERIFIER}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

PAR_RESP="$(curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/par" \
  -H "Content-Type: application/json" \
  -d "{
    \"client_id\": \"${CLIENT_ID}\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://produto.example.internal/auth/callback\",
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

`ParRequestInput` exige `code_challenge` e `code_challenge_method`. Método diferente de `S256` falha. PAR devolve `201` com `request_uri` e `expires_in`.

## 2. Authorize com sessão Phantom

Faça login antes ([login-phantom-argon2-e-sessoes](login-phantom-argon2-e-sessoes.md)) e reutilize o cookie jar.

```bash
curl -fsS -b /tmp/salus-cookie.jar -D - -o /dev/null \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/authorize?client_id=${CLIENT_ID}&request_uri=${REQUEST_URI}"
```

Sucesso: `302` com `Location` contendo `code`, `state` e `iss`. Sem sessão: `302 -> /t/{slug}/login` para browser (`Accept: text/html`) ou `401` JSON para cliente de API. Principal não admin pedindo escopo `iam:*` ou `scim:*`: `403`.

## 3. Token `authorization_code` e `/oauth2/userinfo`

> **Regra RFC 6749 §2.3:** Ao autenticar com `Authorization: Basic` (`-u "${CLIENT_ID}:${CLIENT_SECRET}"`), **não** envie `client_secret` duplicado no body.

```bash
TOKENS="$(curl -fsS -u "${CLIENT_ID}:${CLIENT_SECRET}" \
  -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "redirect_uri=https://produto.example.internal/auth/callback" \
  --data-urlencode "code=${AUTH_CODE}" \
  --data-urlencode "code_verifier=${CODE_VERIFIER}")"

ACCESS_TOKEN="$(printf '%s' "${TOKENS}" | jq -r '.access_token')"
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/userinfo" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" | jq .
```

Resposta de `/oauth2/token`: `access_token` (`typ: "at+jwt"`, `token_use: "access"`), `token_type` (`Bearer` ou `DPoP`), `expires_in` e, quando couber, `id_token` (`token_use: "id"`, exclusivo para sessão OIDC do RP — nunca envie `id_token` como `Bearer` de API) e `refresh_token`. Headers incluem `Cache-Control: no-store`.

O mesmo endpoint aceita `grant_type=refresh_token`, `grant_type=client_credentials` e RFC 8693 (`urn:ietf:params:oauth:grant-type:token-exchange`). S2S PQC + `DPoP`: [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](../05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).

## 4. Refresh e reuse

Refresh é single-use. Reapresentar um refresh já consumido revoga a família e a sessão Phantom associada. Alerta e SQL: [alertas-prometheus-e-playbooks](../02-operacao-e-deploy/alertas-prometheus-e-playbooks.md).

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

## 5. Introspect e revoke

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

Introspect devolve `active` e, se ativo, claims. Revoke devolve `{"revoked": true}`.

## Erros

| HTTP | Código | Causa típica |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | JSON inválido, PKCE ausente, grant desconhecido |
| `401` | `UNAUTHORIZED` | Authorize sem sessão; client secret inválido |
| `403` | `FORBIDDEN` | Escopo privilegiado sem admin; interseção de escopos vazia no exchange |
| `404` | `NOT_FOUND` | Slug inexistente |
| `409` | `CONFLICT` | Code ou refresh já consumido |

RP clássico (GitLab, Grafana, Kubernetes): [oidc-relying-parties-gitlab-grafana-k8s](../05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md).
