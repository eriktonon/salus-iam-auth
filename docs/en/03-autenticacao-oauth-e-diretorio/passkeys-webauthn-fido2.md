---
title: "WebAuthn FIDO2 Passkeys"
slug: "passkeys-webauthn-fido2"
sidebar_position: 2
category: "autenticacao-oauth-e-diretorio"
order: 2
version: "1.1.0"
---

# WebAuthn FIDO2 Passkeys

Passkeys live in `authn.passkey_credentials` (supporting COSE `alg: -8` `Ed25519` and post-quantum `alg: -49` `ML-DSA-65` `AKP` keys). Registration requires a session. Authentication issues the same Phantom cookie (`SameSite=Lax`) as password login. Test `phantom_cookie_size_argon2_dummy_hash_and_passkey_anti_cloning` in `bc-authn-oidc` covers registration, authentication, and clone refusal (`sign_count`).

RP ID and origin come from `IAM_WEBAUTHN_RP_ID` (default `localhost`) and `IAM_WEBAUTHN_ORIGIN` (default `https://localhost:8460`). Point both at the public host. The built-in **Hosted Login UI** at `/t/{slug}/login` drives `navigator.credentials.get` directly in the browser, or a consumer BFF can call the JSON ceremonies below.

## Routes

| Method | Path | Auth |
| :--- | :--- | :--- |
| `POST` | `/t/{slug}/authn/passkeys/register/begin` | session |
| `POST` | `/t/{slug}/authn/passkeys/register/finish` | session |
| `POST` | `/t/{slug}/authn/passkeys/authenticate/begin` | public (existing tenant) |
| `POST` | `/t/{slug}/authn/passkeys/authenticate/finish` | public; issues cookie |

Begin returns `ceremony_id`, `options` and `expires_at`. Register `options` carries `challenge` and `rp.id`. Authenticate `options` carries `challenge` and `rpId`.

## Register

Prerequisite: login with cookie in `/tmp/salus-cookie.jar`.

```bash
BEGIN="$(curl -fsS -b /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/passkeys/register/begin")"
printf '%s\n' "${BEGIN}" | jq .
```

The browser (or test authenticator) produces `credential_id_b64u`, `public_key_cose_b64u`, `client_data_json_b64u` and `authenticator_data_b64u`. Finish:

```bash
curl -fsS -b /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/passkeys/register/finish" \
  -H "Content-Type: application/json" \
  -d "{
    \"ceremony_id\": \"${CEREMONY_ID}\",
    \"label\": \"YubiKey 5\",
    \"credential\": {
      \"credential_id_b64u\": \"${CRED_ID}\",
      \"public_key_cose_b64u\": \"${COSE}\",
      \"client_data_json_b64u\": \"${CLIENT_DATA}\",
      \"authenticator_data_b64u\": \"${AUTH_DATA}\"
    }
  }" | jq .
```

Success: `201` with `credential_id_b64u`, `label`, `sign_count`, `created_at`. Omitted label becomes `Hardware Passkey`.

## Authenticate

```bash
BEGIN="$(curl -fsS -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/passkeys/authenticate/begin")"
printf '%s\n' "${BEGIN}" | jq .

curl -fsS -c /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/passkeys/authenticate/finish" \
  -H "Content-Type: application/json" \
  -d "{
    \"ceremony_id\": \"${CEREMONY_ID}\",
    \"credential\": {
      \"credential_id_b64u\": \"${CRED_ID}\",
      \"client_data_json_b64u\": \"${CLIENT_DATA}\",
      \"authenticator_data_b64u\": \"${AUTH_DATA}\",
      \"signature_b64u\": \"${SIGNATURE}\"
    }
  }" | jq .
```

Success: `200` with the same `LoginRespDto` as password login and `Set-Cookie: sovereign_iam_sid`. `amr` includes the passkey factor.

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .
```

## Check the database

```sql
SELECT credential_id_b64u, label, sign_count, created_at
FROM authn.passkey_credentials
WHERE tenant_id = '<tenant-uuid>' AND principal_id = '<principal-uuid>';
```

Clone: finish with a `sign_count` that does not advance must fail. The test cited above asserts that refusal.

## Errors

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Register without session |
| `400` | `VALIDATION_ERROR` | Expired ceremony or incomplete payload |
| `404` | `NOT_FOUND` | Unknown tenant or principal |
| `409` | `CONFLICT` | Credential already registered |

A Passkey can also serve as a BotDefense Tier 1 proof when the authenticator completes the assertion on the defense flow. Challenge/verify: [BotDefense: tiers and attestation](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md).
