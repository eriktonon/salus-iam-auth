---
title: "Phantom login, Argon2id and sessions"
slug: "login-phantom-argon2-e-sessoes"
sidebar_position: 3
category: "autenticacao-oauth-e-diretorio"
order: 3
version: "1.0.0"
---

# Phantom login, Argon2id and sessions

Local login verifies the password with Argon2id and issues opaque cookie `sovereign_iam_sid`. The database stores only the SHA-256 hash in `authn.sessions`. The cookie is about 135 bytes, `HttpOnly; Secure; SameSite=Strict`.

The Argon2id bulkhead uses `production_default()`: 8 slots, 64 MiB, max wait 250 ms. Overflow returns `429 RATE_LIMITED` with `Retry-After: 2`. Template `IAM_ARGON2_*` variables are not read. See [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Self-service registration runs only if the tenant has `allow_self_registration`. Root bootstrap turns that flag on. Login and registration go through BotDefense.

## Routes

| Method | Path | Auth |
| :--- | :--- | :--- |
| `POST` | `/t/{slug}/authn/register` | BotDefense; tenant with self-registration |
| `POST` | `/t/{slug}/authn/login` | BotDefense |
| `POST` | `/t/{slug}/authn/logout` | session |
| `GET` | `/t/{slug}/authn/me` | session or Bearer with subject |

Password: 12 to 128 characters. Login lockout: 5 attempts in 900 s. Session TTL: tenant `session_ttl_seconds` (bootstrap uses 28800).

## 1. BotDefense attestation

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

Response: `principal_id`, `tenant_id`, `email`, `display_name`, `mfa_totp_enabled`, `amr`, `direct_roles`, `session.{session_id,issued_at,expires_at,transport_pqc_suite}`. `Set-Cookie` carries `sovereign_iam_sid`.

`totp_code` is optional on the DTO. Use it only if the principal has TOTP enabled.

On the HTTP template the `Secure` attribute stops a browser from storing the cookie. `curl -c` in HTTP lab works for the API. Web login needs TLS.

## 3. Current session and logout

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .

curl -fsS -b /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/logout" -D -
```

Logout returns `204` and a cookie with `Max-Age=0`. The session is revoked in `authn.sessions`.

## 4. Self-service registration

```bash
# challenge action: authn_register
curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/register" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST_REGISTER}" \
  -d '{
    "email": "alice@example.internal",
    "password": "correct-horse-battery",
    "display_name": "Alice"
  }' | jq .
```

Success: `201`. Tenant with self-registration off: `403`.

Admin creates a user without self-registration: [diretorio-usuarios-admin](diretorio-usuarios-admin.md).

## Check hash and session

```sql
SELECT email, status, mfa_totp_enabled FROM authn.principals
WHERE tenant_id = '<tenant-uuid>' AND email = 'admin@example.internal';

SELECT id, expires_at, revoked_at, amr
FROM authn.sessions
WHERE tenant_id = '<tenant-uuid>'
ORDER BY issued_at DESC
LIMIT 5;
```

The password is not stored in clear. The session stores `token_sha256`, not the cookie.

## Errors

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | Password outside 12..128 |
| `401` | `UNAUTHORIZED` | Invalid credential or `/me` without subject |
| `403` | `BOT_ATTESTATION_REQUIRED` | Missing BotDefense ticket |
| `403` | `FORBIDDEN` | Self-registration disabled |
| `404` | `NOT_FOUND` | Unknown slug |
| `409` | `NONCE_REPLAY_DETECTED` | Reused ticket |
| `423` | `ACCOUNT_LOCKED` | Lockout after 5 failures |
| `429` | `RATE_LIMITED` | Argon2id bulkhead or rate limit |

Passkey: [passkeys-webauthn-fido2](passkeys-webauthn-fido2.md). Token modalities: [split-token-phantom-eddsa-hibrido](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).
