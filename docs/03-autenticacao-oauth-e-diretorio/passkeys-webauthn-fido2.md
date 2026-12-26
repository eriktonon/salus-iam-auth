---
title: "Passkeys WebAuthn FIDO2"
slug: "passkeys-webauthn-fido2"
sidebar_position: 2
category: "autenticacao-oauth-e-diretorio"
order: 2
version: "1.1.0"
---

# Passkeys WebAuthn FIDO2

Passkeys ficam em `authn.passkey_credentials` (suportando chaves COSE `alg: -8` `Ed25519` e `alg: -49` `ML-DSA-65` `AKP`). Registro exige sessão. Autenticação emite o mesmo cookie Phantom (`SameSite=Lax`) do login por senha. O teste `phantom_cookie_size_argon2_dummy_hash_and_passkey_anti_cloning` em `bc-authn-oidc` cobre registro, autenticação e recusa de clone (`sign_count`).

RP ID e origin vêm de `IAM_WEBAUTHN_RP_ID` (default `localhost`) e `IAM_WEBAUTHN_ORIGIN` (default `https://localhost:8460`). Ajuste os dois ao host público. A **Hosted Login UI** em `/t/{slug}/login` aciona `navigator.credentials.get` diretamente no navegador, ou o BFF consumidor pode chamar as rotas JSON abaixo.

## Rotas

| Método | Path | Auth |
| :--- | :--- | :--- |
| `POST` | `/t/{slug}/authn/passkeys/register/begin` | sessão |
| `POST` | `/t/{slug}/authn/passkeys/register/finish` | sessão |
| `POST` | `/t/{slug}/authn/passkeys/authenticate/begin` | pública (tenant existente) |
| `POST` | `/t/{slug}/authn/passkeys/authenticate/finish` | pública; emite cookie |

Begin devolve `ceremony_id`, `options` e `expires_at`. Register `options` traz `challenge` e `rp.id`. Authenticate `options` traz `challenge` e `rpId`.

## Registrar

Pré-requisito: login com cookie em `/tmp/salus-cookie.jar`.

```bash
BEGIN="$(curl -fsS -b /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/passkeys/register/begin")"
printf '%s\n' "${BEGIN}" | jq .
```

O browser (ou o autenticador de teste) produz `credential_id_b64u`, `public_key_cose_b64u`, `client_data_json_b64u` e `authenticator_data_b64u`. Finish:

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

Sucesso: `201` com `credential_id_b64u`, `label`, `sign_count`, `created_at`. Label omitido vira `Hardware Passkey`.

## Autenticar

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

Sucesso: `200` com o mesmo `LoginRespDto` do login por senha e `Set-Cookie: sovereign_iam_sid`. `amr` inclui o fator passkey.

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .
```

## Conferir no banco

```sql
SELECT credential_id_b64u, label, sign_count, created_at
FROM authn.passkey_credentials
WHERE tenant_id = '<tenant-uuid>' AND principal_id = '<principal-uuid>';
```

Clone: finish com `sign_count` que não avança deve falhar. O teste citado acima afirma essa recusa.

## Erros

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Register sem sessão |
| `400` | `VALIDATION_ERROR` | Ceremony expirada ou payload incompleto |
| `404` | `NOT_FOUND` | Tenant ou principal inexistente |
| `409` | `CONFLICT` | Credencial já registrada |

Passkey também entra como prova Tier 1 do BotDefense quando o autenticador completa a asserção no fluxo de defesa. Challenge/verify: [botdefense-tiers-e-attestacao](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md).
