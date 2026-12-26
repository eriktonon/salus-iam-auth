---
title: "Login Phantom, Argon2id e sessões"
slug: "login-phantom-argon2-e-sessoes"
sidebar_position: 3
category: "autenticacao-oauth-e-diretorio"
order: 3
version: "1.1.0"
---

# Login Phantom, Argon2id e sessões

Login local verifica senha com Argon2id e emite cookie opaco `sovereign_iam_sid`. O banco guarda apenas o hash `SHA-256` em `authn.sessions`. O cookie ocupa cerca de 135 bytes com `HttpOnly; [Secure;] SameSite=Lax` (`Secure` entra automaticamente quando `IAM_TLS_ENABLED=true` ou `IAM_ISSUER_BASE_URL` começa com `https://`, permitindo login web no quickstart HTTP local e redirecionamentos SSO OIDC top-level).

O bulkhead Argon2id é configurado pelas variáveis `IAM_ARGON2_*` (`bins/iam-server/src/config.rs`), com padrão de 8 slots concorrentes, 64 MiB (`65536` KiB) e espera máxima de 250 ms (`512 MiB` de teto de memória). Estouro devolve `429 RATE_LIMITED` com `Retry-After: 2`.

Para aplicações web no navegador, use a **Hosted Login UI** nativa em `/t/{slug}/login` (acionada automaticamente ao redirecionar o browser para `GET /t/{slug}/oauth2/authorize`). As rotas JSON `/t/{slug}/authn/*` abaixo atendem fluxos headless, CLIs e BFFs dedicados.

Registro self-service só ocorre se o tenant tiver `allow_self_registration`. Login e registro headless passam pelo BotDefense.

## Rotas

| Método | Path | Auth |
| :--- | :--- | :--- |
| `GET\|POST` | `/t/{slug}/login` | Hosted Login SSR Zero-CDN WCAG 2.1 AA (CSRF + BotDefense integrado) |
| `POST` | `/t/{slug}/authn/register` | BotDefense (`X-Bot-Attestation`); tenant com self-registration |
| `POST` | `/t/{slug}/authn/login` | BotDefense (`X-Bot-Attestation`) |
| `POST` | `/t/{slug}/authn/logout` | sessão ou Bearer |
| `GET` | `/t/{slug}/authn/me` | sessão, Bearer ou `DPoP` com subject |

Senha: 12 a 128 caracteres. Lockout no login: 5 tentativas em 900 s. TTL de sessão: `session_ttl_seconds` do tenant (bootstrap usa 28800).

## 1. Atestação BotDefense

```bash
CHALLENGE="$(curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/challenge \
  -H "Content-Type: application/json" \
  -d "{\"tenant_slug\":\"${TENANT_SLUG}\",\"action\":\"authn_login\",\"client_capabilities\":[\"hmac_nonce_v1\"]}")"

ATTEST="$(curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/verify \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": $(printf '%s' "$CHALLENGE" | jq '.challenge_id'),
    \"tenant_slug\": \"${TENANT_SLUG}\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": $(printf '%s' "$CHALLENGE" | jq '.nonce_b64u'),
      \"hmac_tag_b64u\": $(printf '%s' "$CHALLENGE" | jq '.hmac_tag_b64u')
    }
  }" | jq -r '.attestation_token')"
```

## 2. Login

```bash
curl -fsS -c /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/login" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d "{
    \"email\": \"admin@example.internal\",
    \"password\": \"${ADMIN_PASS}\",
    \"totp_code\": null
  }" | jq .
```

Resposta: `principal_id`, `tenant_id`, `email`, `display_name`, `mfa_totp_enabled`, `amr`, `direct_roles`, `session.{session_id,issued_at,expires_at,transport_pqc_suite}`. Header `Set-Cookie` traz `sovereign_iam_sid`.

`totp_code` é opcional no DTO e aplica proteção atômica anti-replay (`totp_last_used_step`, RFC 6238 §5.2) quando o principal tem TOTP habilitado.

Como `cookie_secure()` é sensível ao transporte (`IAM_TLS_ENABLED` ou `IAM_ISSUER_BASE_URL` `https://`), o cookie funciona tanto no navegador em `http://127.0.0.1:8460` durante o quickstart local quanto com `; Secure` obrigatório sob HTTPS em produção.

## 3. Sessão atual e logout

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .

curl -fsS -b /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/logout" -D -
```

Logout devolve `204` e cookie com `Max-Age=0`. A sessão fica revogada em `authn.sessions`.

## 4. Registro self-service

```bash
# action do challenge: authn_register
curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/register" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST_REGISTER}" \
  -d '{
    "email": "alice@example.internal",
    "password": "correct-horse-battery",
    "display_name": "Alice"
  }' | jq .
```

Sucesso: `201`. Tenant com self-registration desligado: `403`.

Admin cria usuário sem self-registration: [diretorio-usuarios-admin](diretorio-usuarios-admin.md).

## Conferir hash e sessão

```sql
SELECT email, status, mfa_totp_enabled FROM authn.principals
WHERE tenant_id = '<tenant-uuid>' AND email = 'admin@example.internal';

SELECT id, expires_at, revoked_at, amr
FROM authn.sessions
WHERE tenant_id = '<tenant-uuid>'
ORDER BY issued_at DESC
LIMIT 5;
```

A senha não aparece em claro. A sessão guarda `token_sha256`, não o cookie.

## Erros

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | Senha fora de 12..128 |
| `401` | `UNAUTHORIZED` | Credencial inválida ou `/me` sem subject |
| `403` | `BOT_ATTESTATION_REQUIRED` | Sem ticket BotDefense |
| `403` | `FORBIDDEN` | Self-registration desligado |
| `404` | `NOT_FOUND` | Slug inexistente |
| `409` | `NONCE_REPLAY_DETECTED` | Ticket reutilizado |
| `423` | `ACCOUNT_LOCKED` | Lockout após 5 falhas |
| `429` | `RATE_LIMITED` | Bulkhead Argon2id ou rate-limit |

Passkey: [passkeys-webauthn-fido2](passkeys-webauthn-fido2.md). Modalidades de token: [split-token-phantom-eddsa-hibrido](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).
