---
title: "Salus as the central IAM engine for new products"
slug: "salus-engine-iam-central-para-produtos-novos"
sidebar_position: 2
category: "visao-geral"
order: 2
version: "1.0.0"
---

# Salus as the central IAM engine for new products

A new product treats Salus as IdP and PDP. The product joins as Relying Party and Policy Enforcement Point. Password hashing, identity session, token mint and Zanzibar decisions stay in Salus. The product keeps its own BFF session and applies local resource invariants.

The short contract is [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Facade and RP/PEP split: [docs/architecture/adr-salus-facade-aegis-rp.md](../architecture/adr-salus-facade-aegis-rp.md). Long recipes: [docs/sdk-integration-guide.md](../sdk-integration-guide.md). Index of the four recipes: [receitas-sdk-bff-oidc-s2s-botdefense](../05-integracao-de-produtos/receitas-sdk-bff-oidc-s2s-botdefense.md).

## Minimum contract

1. Create the tenant (bootstrap or `POST /api/v1/tenants`).
2. Register the application with `app_kind` `confidential_web` or `s2s_pqc_service`.
3. Choose the token modality.
4. Verify the token offline or by introspection.
5. Query Zanzibar AuthZ and propagate the Zookie.
6. Require BotDefense on login and registration.
7. Keep the consumer prohibitions.

Hosted Login UI is outside this contract. `GET /t/{slug}/oauth2/authorize` requires a Phantom session and returns JSON `401` without it. Limit: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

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
| Browser / BFF | Phantom cookie `sovereign_iam_sid` | `/t/{slug}/authn/me` or introspection |
| Classic OIDC RP | 3-part `EdDSA` JWT | `GET /t/{slug}/.well-known/jwks.json` |
| S2S, runner, agent | 4-part `Ed25519+ML-DSA-65` token | `iam-pqc-sdk` + `pqc-jwks.json` |

Do not put a JWT in `localStorage`. Do not put an `ML-DSA-65` signature in a cookie. Detail: [split-token-phantom-eddsa-hibrido](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).

## 4. Verify offline or introspect

A Rust service uses `verify_eddsa_oidc_jwt` or `verify_hybrid_pqc_token`. Any invalid signature fails closed. A consumer without the SDK calls `POST /t/{slug}/oauth2/introspect` with `iam:admin` or `iam:authz:check`.

Expected issuer: `{IAM_ISSUER_BASE_URL}/t/{slug}`. Audience: the value registered on the application, or `sovereign-iam-api` on control-plane routes.

## 5. Zanzibar AuthZ and Zookie

Publish an acyclic schema at `PUT /api/v1/tenants/{id}/authz/schema`. Write tuples at `POST .../authz/tuples:write` and keep the response `zookie`. Check: `POST .../authz/check` on `:8460` or `AuthzService/Check` on `:8461`. Send `X-Authz-Zookie` after a relation mutation. Procedure: [zanzibar-schema-tuples-check-e-zookie](../05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md).

## 6. BotDefense on login

Before `POST /t/{slug}/authn/login` or `register`:

1. `POST /api/v1/defense/challenge`
2. `POST /api/v1/defense/verify`
3. Send `X-Bot-Attestation` on the protected route

The ticket is single-use. Replay returns `409 NONCE_REPLAY_DETECTED`. Missing ticket returns `403 BOT_ATTESTATION_REQUIRED`. Procedure: [botdefense-tiers-e-attestacao](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md).

## 7. Consumer prohibitions

- Do not run a parallel IdP with a local application password.
- Do not persist a JWT in `localStorage`.
- Do not enable auto-merge on a mutable email (`422 AUTO_MERGE_FORBIDDEN`).
- Do not serialize `ML-DSA-65` inside an HTTP cookie.
- Do not treat Salus as a hosted login UI in this release.

## Next step

Follow [contrato-consumidor-rp-e-pep](../05-integracao-de-produtos/contrato-consumidor-rp-e-pep.md). Local login: [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).
