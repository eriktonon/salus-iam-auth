---
title: "OAuth 2.1: PAR, PKCE, refresh e introspect"
slug: "oauth21-par-pkce-refresh-e-introspect"
sidebar_position: 1
category: "autenticacao-oauth-e-diretorio"
order: 1
version: "1.0.0"
---

# OAuth 2.1: PAR, PKCE, refresh e introspect

O tenant expõe OAuth 2.1 em `/t/{slug}/oauth2/*`. Discovery anuncia PAR, PKCE `S256` e `EdDSA`. Implicit flow não entra no documento. Payloads longos estão em [docs/sdk-integration-guide.md](../sdk-integration-guide.md) e [docs/contracts/openapi-v1.yaml](../contracts/openapi-v1.yaml).

`GET /oauth2/authorize` exige sessão Phantom. Sem Hosted Login UI, o BFF autentica antes. Limite no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Endpoints

| Método | Path | Auth |
| :--- | :--- | :--- |
| `POST` | `/t/{slug}/oauth2/par` | `client_id` (+ secret se confidencial) |
| `GET` | `/t/{slug}/oauth2/authorize` | sessão Phantom |
| `POST` | `/t/{slug}/oauth2/token` | JSON ou `application/x-www-form-urlencoded` |
| `POST` | `/t/{slug}/oauth2/introspect` | `iam:admin` ou `iam:authz:check` |
| `POST` | `/t/{slug}/oauth2/revoke` | sessão ou Bearer do tenant |

Discovery:

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/openid-configuration" | jq .
```

Campos: `issuer`, `authorization_endpoint`, `token_endpoint`, `pushed_authorization_request_endpoint`, `introspection_endpoint`, `revocation_endpoint`, `jwks_uri`, `pqc_jwks_uri`, `code_challenge_methods_supported: ["S256"]`, `id_token_signing_alg_values_supported: ["EdDSA"]`.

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

Sucesso: `302` com `Location` contendo `code` e `state`. Sem sessão: `401` `Phantom session required for /oauth2/authorize`. Principal não admin pedindo escopo `iam:*` ou `scim:*`: `403`.

No template HTTP o cookie `Secure` não grava no browser. Use `curl` com jar em laboratório HTTP.

## 3. Token authorization_code

```bash
curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"authorization_code\",
    \"client_id\": \"${CLIENT_ID}\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://produto.example.internal/auth/callback\",
    \"code\": \"${AUTH_CODE}\",
    \"code_verifier\": \"${CODE_VERIFIER}\"
  }" | jq .
```

Resposta: `access_token`, `token_type`, `expires_in`, e quando couber `id_token` e `refresh_token`. Headers `Cache-Control: no-store`.

O mesmo endpoint aceita `grant_type=refresh_token` e RFC 8693 (`urn:ietf:params:oauth:grant-type:token-exchange`). S2S: [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](../05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).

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
