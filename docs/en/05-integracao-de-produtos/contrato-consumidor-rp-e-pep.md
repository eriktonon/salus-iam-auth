---
title: "RP and PEP consumer contract"
slug: "contrato-consumidor-rp-e-pep"
sidebar_position: 1
category: "integracao-de-produtos"
order: 1
version: "1.1.0"
---

# RP and PEP consumer contract

This guide summarizes the integration contract. The short canonical text is [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Practical payloads, `curl` snippets, and error fixes live in [Practical API Reference: Payloads, Workflows, and Error Troubleshooting](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md), the built-in interactive portal `GET /docs` (`http://127.0.0.1:8460/docs`), and [docs/contracts/openapi-v1.yaml](../../contracts/openapi-v1.yaml). Copy-paste Node.js, Python, Go, and Rust recipes: [Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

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

The document announces PAR, authorize, token, `/oauth2/userinfo`, introspect, revoke, classic JWKS (`Ed25519`/`EdDSA`), PQC JWKS (`AKP` + `RFC 10073`), PKCE `S256`, and `dpop_signing_alg_values_supported`.

## Credentials

1. Browser / Hosted Login / BFF: Phantom cookie `sovereign_iam_sid` (`~135 B`, `SameSite=Lax`). The BFF keeps its own opaque session on its host.
2. Human API / OIDC: 3-part `Ed25519` (RFC 9864) or `EdDSA` JWS (`typ: "at+jwt"`).
3. Auth 2027 Post-Quantum S2S: 3-part **RFC 10073** (`MLDSA65-Ed25519-SHA512`) or **RFC 9964 `AKP`** (`ML-DSA-65`) + **RFC 9449 `DPoP`** (`< 8,192 B` combined HTTP headers), TTL `60..900` s (with backwards compatibility for 4-part tokens).

Pick one format per channel. Never pass a 4-part hybrid token or an OIDC `id_token` as a classic API `Bearer` token.

## Verification

Offline Zero-DB with `iam-pqc-sdk` (or `cloudflare/circl` `mldsa65` in Go at `28.4 µs`):

- `verify_pqc_access_token` + `verify_dpop_proof` (covers RFC 10073, `AKP`, `Ed25519`/`EdDSA`, and 4-part tokens)
- `verify_eddsa_oidc_jwt` / `verify_hybrid_pqc_token`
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

Local resource invariants (RLS, domain policy) stay in the product PEP. Schema and tuple procedure: [Zanzibar: schema, tuples, Check and Zookie](zanzibar-schema-tuples-check-e-zookie.md).

## BotDefense

Public login and registration require `X-Bot-Attestation` after `/api/v1/defense/challenge` and `/api/v1/defense/verify`. Missing ticket: `403 BOT_ATTESTATION_REQUIRED`. Replay: `409 NONCE_REPLAY_DETECTED`.

## Forbidden on the consumer

- Local password acting as a parallel IdP
- JWT in `localStorage`
- Auto-merge on a mutable email
- `ML-DSA-65` signature inside an HTTP cookie

## Hosted Login & Consent UI (`v1.1.0`)

`iam-server` natively serves a Zero-CDN WCAG 2.1 AA Hosted Login and Consent UI at `/t/{slug}/login` and `/t/{slug}/consent` (strict `'self'` CSP). When a browser (`Accept: text/html`) navigates to `GET /t/{slug}/oauth2/authorize` without an active Phantom session, Salus redirects `302 -> /t/{slug}/login` (supporting Argon2id, atomic TOTP, and COSE `-8`/`-49` Passkeys) and, when `first_party_skip_consent=false`, displays `/t/{slug}/consent` (`authn.oidc_consents`) before returning the `code`. Non-HTML API requests without a session receive JSON `401`.

## Common consumer errors

| HTTP | Code | What the PEP should do |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Reject the request; do not fall back to anonymous |
| `403` | `FORBIDDEN` | Reject; do not try another tenant |
| `404` | `NOT_FOUND` | Unknown slug or resource |
| `409` | `NONCE_REPLAY_DETECTED` | Request a new challenge |
| `429` | `RATE_LIMITED` | Honor `Retry-After` |

Next: [OIDC Relying Parties: GitLab, Grafana and Kubernetes](oidc-relying-parties-gitlab-grafana-k8s.md) or [S2S with iam-pqc-sdk, RFC 8693, Post-Quantum DPoP, and Zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).
