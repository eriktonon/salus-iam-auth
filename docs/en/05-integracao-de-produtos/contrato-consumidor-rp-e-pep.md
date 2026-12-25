---
title: "RP and PEP consumer contract"
slug: "contrato-consumidor-rp-e-pep"
sidebar_position: 1
category: "integracao-de-produtos"
order: 1
version: "1.0.0"
---

# RP and PEP consumer contract

This guide summarizes the contract. The short canonical text is [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Payloads and errors: [docs/contracts/sovereign-iam-api-contract.md](../contracts/sovereign-iam-api-contract.md) and [docs/contracts/openapi-v1.yaml](../../contracts/openapi-v1.yaml). Minimum onboarding: [salus-engine-iam-central-para-produtos-novos](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

Salus is IdP and PDP. The consumer product is RP and PEP.

## Discovery

Use the slug created at bootstrap or `POST /api/v1/tenants`. Do not assume a fixed slug.

```bash
export SALUS="http://127.0.0.1:8460"
export TENANT="acme-root"

curl -fsS "${SALUS}/t/${TENANT}/.well-known/openid-configuration" | jq .
curl -fsS "${SALUS}/t/${TENANT}/.well-known/jwks.json" | jq .
curl -fsS "${SALUS}/t/${TENANT}/.well-known/pqc-jwks.json" | jq .
```

Example production issuer: `https://iam.example.internal:8460/t/acme-prod`. Discovery for an unknown slug returns `404`.

The document announces PAR, token, introspect, revoke, classic JWKS, PQC JWKS, PKCE `S256` and `EdDSA`.

## Credentials

1. Browser/BFF: Phantom cookie `sovereign_iam_sid`. The BFF keeps an opaque session on its own host.
2. Human API / OIDC: 3-part `EdDSA` JWT.
3. S2S: 4-part token via RFC 8693, TTL `60..900` s.

Pick one format per channel. Do not send hybrid tokens to a classic RP.

## Verification

Offline with `iam-pqc-sdk`:

- `verify_eddsa_oidc_jwt`
- `verify_hybrid_pqc_token`
- `TokenVerificationOptions { expected_issuer, expected_audience, clock_skew }`

Without the SDK: `POST /t/{slug}/oauth2/introspect` with `iam:admin` or `iam:authz:check`.

Expected issuer: `{IAM_ISSUER_BASE_URL}/t/{slug}`. Audience: the registered application value, or `sovereign-iam-api` on the control plane.

## AuthZ

```bash
curl -fsS -X POST "${SALUS}/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "X-Authz-Zookie: ${ZOOKIE}" \
  -d '{
    "subject": "user:<principal-uuid>",
    "relation": "viewer",
    "object": "folder:eng-specs",
    "consistency": {"mode": "at_least_as_fresh", "zookie": "'"${ZOOKIE}"'"}
  }' | jq .
```

- REST `POST /api/v1/tenants/{tenant_id}/authz/check`
- gRPC `:8461` `sovereign.iam.authz.v1.AuthzService/Check`
- Header `X-Authz-Zookie` (monotonic decimal `u64`)

Local resource invariants (RLS, domain policy) stay in the product PEP. Schema and tuple procedure: [zanzibar-schema-tuples-check-e-zookie](zanzibar-schema-tuples-check-e-zookie.md).

## BotDefense

Public login and registration require `X-Bot-Attestation` after `/api/v1/defense/challenge` and `/api/v1/defense/verify`. Missing ticket: `403 BOT_ATTESTATION_REQUIRED`. Replay: `409 NONCE_REPLAY_DETECTED`.

## Forbidden on the consumer

- Local password acting as a parallel IdP
- JWT in `localStorage`
- Auto-merge on a mutable email
- `ML-DSA-65` signature inside an HTTP cookie

## Hosted Login

There is no hosted login UI in this release. `GET /t/{slug}/oauth2/authorize` requires a Phantom session. Without a session the API returns JSON `401`. The BFF authenticates through `POST /t/{slug}/authn/login` and only then continues authorize. Limit: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Common consumer errors

| HTTP | Code | What the PEP should do |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Reject the request; do not fall back to anonymous |
| `403` | `FORBIDDEN` | Reject; do not try another tenant |
| `404` | `NOT_FOUND` | Unknown slug or resource |
| `409` | `NONCE_REPLAY_DETECTED` | Request a new challenge |
| `429` | `RATE_LIMITED` | Honor `Retry-After` |

Next: [oidc-relying-parties-gitlab-grafana-k8s](oidc-relying-parties-gitlab-grafana-k8s.md) or [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).
