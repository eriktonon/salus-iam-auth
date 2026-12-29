---
title: "Phantom login, Argon2id and sessions"
slug: "login-phantom-argon2-e-sessoes"
sidebar_position: 3
category: "autenticacao-oauth-e-diretorio"
order: 3
version: "1.1.0"
---

# Phantom login, Argon2id and sessions

Local login verifies the password with Argon2id and issues opaque cookie `sovereign_iam_sid`. The database stores only the `SHA-256` hash in `authn.sessions`. The cookie is roughly 135 bytes with `HttpOnly; [Secure;] SameSite=Lax` (`Secure` is added automatically when `IAM_TLS_ENABLED=true` or `IAM_ISSUER_BASE_URL` starts with `https://`, supporting both local HTTP quickstart browser login and top-level OIDC SSO redirects).

The Argon2id bulkhead reads `IAM_ARGON2_*` from `bins/iam-server/src/config.rs`, defaulting to 8 concurrent slots, 64 MiB (`65536` KiB), and a 250 ms max queue wait (`512 MiB` peak memory ceiling). Queue overflow returns `429 RATE_LIMITED` with `Retry-After: 2`.

For browser applications, use the built-in **Hosted Login UI** at `/t/{slug}/login` (triggered automatically when redirecting a browser to `GET /t/{slug}/oauth2/authorize`). The JSON `/t/{slug}/authn/*` endpoints below serve headless workflows, CLIs, and custom BFFs.

Self-service registration runs only when `allow_self_registration` is enabled on the tenant. Headless login and registration go through BotDefense.

## Routes

| Method | Path | Auth |
| :--- | :--- | :--- |
| `GET\|POST` | `/t/{slug}/login` | Zero-CDN WCAG 2.1 AA SSR Hosted Login (built-in CSRF + BotDefense) |
| `POST` | `/t/{slug}/authn/register` | BotDefense (`X-Bot-Attestation`); tenant with self-registration |
| `POST` | `/t/{slug}/authn/login` | BotDefense (`X-Bot-Attestation`) |
| `POST` | `/t/{slug}/authn/logout` | session or Bearer |
| `GET` | `/t/{slug}/authn/me` | session, Bearer, or `DPoP` with subject |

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

`totp_code` is optional on the DTO and enforces atomic anti-replay (`totp_last_used_step`, RFC 6238 §5.2) when TOTP is enabled on the principal.

Because `cookie_secure()` is transport-aware (`IAM_TLS_ENABLED` or `https://` `IAM_ISSUER_BASE_URL`), the cookie works both in a local browser against `http://127.0.0.1:8460` during quickstart evaluation and with mandatory `; Secure` over HTTPS in production.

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

Admin creates a user without self-registration: [Admin user directory](diretorio-usuarios-admin.md).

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

Passkey: [WebAuthn FIDO2 Passkeys](passkeys-webauthn-fido2.md). Token modalities: [Split-Token: Phantom, EdDSA, RFC 10073 / AKP, and PQC DPoP](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).
