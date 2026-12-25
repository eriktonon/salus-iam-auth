---
title: "Wally West, Aegis and new products"
slug: "wally-west-aegis-e-novos-produtos"
sidebar_position: 5
category: "integracao-de-produtos"
order: 5
version: "1.0.0"
---

# Wally West, Aegis and new products

Wally West and Aegis consume Salus as RP and PEP. The facade decision is in [docs/architecture/adr-salus-facade-aegis-rp.md](../architecture/adr-salus-facade-aegis-rp.md). The short contract is in [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). A new product follows the same contract: [salus-engine-iam-central-para-produtos-novos](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

Salus does not embed Wally West. The two processes start separately. Wally West can also run without Salus (`LocalBearer` or generic OIDC); that belongs to Wally West documentation.

## Example applications in the contract

| App | `app_kind` | Use |
| :--- | :--- | :--- |
| `aegis-adp-bff` | `confidential_web` | Portal through same-origin BFF |
| `aegis-execution-runner` | `s2s_pqc_service` | S2S API `runner:execute` |
| `wally-west-ci` | `confidential_web` | CI/CD control plane |

## Register the Wally West app

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "wally-west-ci",
    "app_kind": "confidential_web",
    "redirect_uris": ["https://wally.example.internal/auth/callback"],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["openid", "profile", "email", "wally:pipelines:read"]
  }' | jq .
```

Store `client_id` and `client_secret_once`.

## Wally West variables

```dotenv
WALLY_SALUS_ISSUER_URL=https://iam.example.internal:8460/t/<tenant>
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<client_id_from_salus>
WALLY_SALUS_CLIENT_SECRET=<client_secret_once_from_salus>
WALLY_SALUS_REQUIRED=true
```

On the local HTTP template, the issuer uses `http://127.0.0.1:8460/t/<slug>` only in lab. A `Secure` cookie and a browser RP need HTTPS.

Wally West discovers OIDC/PQC from the issuer, requires BotDefense on operator login, and validates S2S tokens against `WALLY_SALUS_AUDIENCE`. Calls to the Salus control plane use `WALLY_SALUS_CONTROL_PLANE_AUDIENCE`.

Default Salus admin directory roles already include `wally:pipelines:read`, `wally:pipelines:write`, `wally:runs:trigger`, `wally:runs:approve` and `wally:vault:manage` on the `admin` role. See [diretorio-usuarios-admin](../03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md).

## Check discovery from the issuer

```bash
ISSUER="http://127.0.0.1:8460/t/${TENANT_SLUG}"
curl -fsS "${ISSUER}/.well-known/openid-configuration" | jq '{issuer, jwks_uri, pqc_jwks_uri, token_endpoint}'
curl -fsS "${ISSUER}/.well-known/jwks.json" | jq '.keys[0] | {kty, crv, alg}'
curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" | jq '.keys[0] | {kty, alg}'
```

## Aegis

Aegis stops issuing `AegisHybridPQC` as IdP. It verifies `SovereignHybridPQC` with the SDK or an equivalent PEP. Legacy dual-run, when it still exists on the consumer, stays on the Aegis side. Salus does not read `AEGIS_AUTH_LEGACY`.

Aegis browser: same-origin BFF. Without Hosted Login UI on Salus, the BFF authenticates against the headless API. Limit: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Aegis runner: `s2s_pqc_service` app, RFC 8693, `iam-pqc-sdk` verification. See [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).

## New product

1. Tenant and app on Salus.
2. Token modality for the channel.
3. Fail-closed verification.
4. AuthZ on Salus for identity and relation; local policy in the product.
5. No local password, no JWT in `localStorage`, no email auto-merge.

Do not invent a documentation portal on Salus. Guides live in `docs/` and `docs/en/`, indexed by the manifests.
