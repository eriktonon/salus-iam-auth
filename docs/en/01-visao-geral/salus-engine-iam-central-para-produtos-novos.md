---
title: "Salus as the central IAM engine for new products"
slug: "salus-engine-iam-central-para-produtos-novos"
sidebar_position: 2
category: "visao-geral"
order: 2
version: "1.1.0"
---

# Salus as the central IAM engine for new products

A new product treats Salus as IdP and PDP. The product joins as Relying Party and Policy Enforcement Point. Password hashing, Hosted Login UI (`/t/{slug}/login` and `/t/{slug}/consent`), identity session, token minting, and Zanzibar decisions stay in Salus. The product keeps its own BFF session and enforces local resource invariants.

For runnable code in **Node.js, Python, Go, and Rust**, start with **[Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)**. The short contract is [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md) and the built-in interactive portal responds at `GET /docs` (`http://127.0.0.1:8460/docs`).

## Minimum contract

1. Provision your tenant and apps in 1 command with `salus bootstrap apply` (or `POST /api/v1/bootstrap` + `POST /api/v1/tenants/{id}/apps`).
2. Register applications with `app_kind` `confidential_web` or `s2s_pqc_service` (`require_dpop: true`).
3. Choose the channel-matched token modality.
4. Verify tokens offline (`iam-pqc-sdk`, `jose`, `PyJWT`, `go-oidc`/`circl`) or via introspection.
5. Query Zanzibar AuthZ and propagate `X-Authz-Zookie`.
6. Use Hosted Login UI for browser users or enforce BotDefense on headless login.
7. Respect consumer prohibitions.

When a browser (`Accept: text/html`) hits `GET /t/{slug}/oauth2/authorize` without an active Phantom session, Salus redirects `302 -> /t/{slug}/login` (WCAG 2.1 AA Hosted Login) and `/t/{slug}/consent` when `first_party_skip_consent = false`. Non-HTML calls without a session receive JSON `401`.

## 1. Create the tenant

Bootstrap uses the slug in the body. Public discovery uses that slug. The README example is `acme-root`. Accepted header: `X-Bootstrap-Token` or `Authorization: Bearer` with the same `IAM_BOOTSTRAP_SETUP_TOKEN` value. Comparison is constant-time.

```bash
set -a && . ./.env && set +a

curl -fsS -X POST http://127.0.0.1:8460/api/v1/bootstrap \
  -H "Content-Type: application/json" \
  -H "X-Bootstrap-Token: ${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  -d '{
    "org_name": "Acme Security",
    "tenant_slug": "acme-root",
    "admin_email": "admin@example.internal",
    "admin_password": "<password-12-to-128>",
    "admin_display_name": "Platform Administrator"
  }' | jq .
```

`201` body: `tenant_id`, `tenant_slug`, `admin_principal_id`, `active_key_id`, `created_at`. Missing token: `401`. Wrong token: `403`. Slug outside the regex: `400`.

Later tenants: `POST /api/v1/tenants` with a root-tenant admin Bearer. Example issuer: `https://iam.example.internal:8460/t/acme-prod`. Local HTTP template: `http://127.0.0.1:8460/t/acme-root`.

## 2. Register the application

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "new-product-bff",
    "app_kind": "confidential_web",
    "redirect_uris": ["https://product.example.internal/auth/callback"],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["openid", "profile", "email"]
  }' | jq .
```

`confidential_web` and `s2s_pqc_service` return `client_secret_once` only on `201`. Store the secret outside the repository. `public_spa_mobile` exists for public PKCE clients.

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | No session or Bearer |
| `403` | `FORBIDDEN` | Missing tenant admin scope |
| `409` | `CONFLICT` | Duplicate name or client_id |

## 3. Choose the token modality

| Consumer | Modality | Verification |
| :--- | :--- | :--- |
| Browser / Hosted Login / BFF | Phantom cookie `sovereign_iam_sid` (`SameSite=Lax`) | `/t/{slug}/authn/me` or `/oauth2/userinfo` |
| Classic OIDC RP / APIs | 3-part `Ed25519`/`EdDSA` JWS (`at+jwt`) | `GET /t/{slug}/.well-known/jwks.json` |
| S2S, runner, agent (Auth 2027) | 3-part **RFC 10073** / **`AKP`** JWS + **`< 8 KB` `DPoP`** (plus 4-part legacy) | `iam-pqc-sdk` / Go `circl` + `pqc-jwks.json` |

Do not put a JWT in `localStorage`. Do not put an `ML-DSA-65` signature in a cookie. Detail: [Split-Token: Phantom, EdDSA, RFC 10073 / AKP, and PQC DPoP](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).

## 4. Verify offline or introspect

A Rust service uses `verify_eddsa_oidc_jwt` or `verify_hybrid_pqc_token`. Any invalid signature fails closed. A consumer without the SDK calls `POST /t/{slug}/oauth2/introspect` with `iam:admin` or `iam:authz:check`.

Expected issuer: `{IAM_ISSUER_BASE_URL}/t/{slug}`. Audience: the value registered on the application, or `sovereign-iam-api` on control-plane routes.

## 5. Zanzibar AuthZ and Zookie

Publish an acyclic schema at `PUT /api/v1/tenants/{id}/authz/schema`. Write tuples at `POST .../authz/tuples:write` and keep the response `zookie`. Check: `POST .../authz/check` on `:8460` or `AuthzService/Check` on `:8461`. Send `X-Authz-Zookie` after a relation mutation. Procedure: [Zanzibar: schema, tuples, Check and Zookie](../05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md).

## 6. BotDefense on login

Before `POST /t/{slug}/authn/login` or `register`:

1. `POST /api/v1/defense/challenge`
2. `POST /api/v1/defense/verify`
3. Send `X-Bot-Attestation` on the protected route

The ticket is single-use. Replay returns `409 NONCE_REPLAY_DETECTED`. Missing ticket returns `403 BOT_ATTESTATION_REQUIRED`. Procedure: [BotDefense: tiers and attestation](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md).

## 7. Consumer prohibitions

- Do not run a parallel IdP with a local application password.
- Do not persist a JWT in `localStorage`.
- Do not enable auto-merge on a mutable email (`422 AUTO_MERGE_FORBIDDEN`).
- Do not send an OIDC `id_token` (`token_use: "id"`) as an API `Bearer` token.
- Do not serialize `ML-DSA-65` inside an HTTP cookie or stack a PQC `at+jwt` + `ML-DSA-65` `DPoP` proof above `8,192 B`.

## Next step

Follow [RP and PEP consumer contract](../05-integracao-de-produtos/contrato-consumidor-rp-e-pep.md). Local login: [Phantom login, Argon2id and sessions](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).
