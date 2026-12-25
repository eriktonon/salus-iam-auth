# Salus IAM Auth v1 Consumer Contract

> Product facade of the `sovereign-iam` API ([Apache-2.0](../../../LICENSE)). Runtime identifiers unchanged.

## Discovery

- `GET {SALUS}/t/{tenant}/.well-known/openid-configuration`
- `GET {SALUS}/t/{tenant}/.well-known/jwks.json`
- `GET {SALUS}/t/{tenant}/.well-known/pqc-jwks.json`

Default issuer per tenant: `https://iam.example.internal:8460/t/{tenant}` (or `https://localhost:8460/t/{tenant}` in a local environment).

## Example Consumer Applications (tenant `acme-prod`)

| App | `app_kind` | Use |
|---|---|---|
| `aegis-adp-bff` | `confidential_web` | Web portal via same-origin BFF |
| `aegis-execution-runner` | `s2s_pqc_service` | S2S Pull API `runner:execute` |
| `wally-west-ci` | `confidential_web` | CI/CD control plane (`WALLY_SALUS_ISSUER_URL`) |

## Credentials

1. Browser/BFF: Phantom cookie `sovereign_iam_sid` (`~135 B`) on the **Salus host**; the consumer BFF keeps its own opaque same-origin session.
2. Human API / standard OIDC: 3-part RFC 7519 `EdDSA` JWT (`~620 B`).
3. S2S: RFC 8693 Token Exchange, 4-part composite token `typ=SovereignHybridPQC`, context `sovereign-iam-hybrid-jwt-v1`, TTL `60..900 s`. Fail-closed if **either** of the two signatures (`Ed25519` or `ML-DSA-65`) fails.

## Offline Verification (contract [iam-pqc-sdk](../../../crates/iam-pqc-sdk/src/lib.rs))

- `verify_eddsa_oidc_jwt`
- `verify_hybrid_pqc_token`
- `TokenVerificationOptions { expected_issuer, expected_audience, clock_skew }`

## AuthZ

- REST `POST /api/v1/tenants/{tenant_id}/authz/check` or gRPC `:8461` `sovereign.iam.authz.v1.AuthzService/Check`
- Header `X-Authz-Zookie` (decimal string representing a monotonic `u64`)

## BotDefense

Public login and registration routes require `X-Bot-Attestation` issued after `/api/v1/defense/{challenge,verify}` (`hmac_nonce_v1` at Tier 0 or offline attestation `Ed25519 + ML-DSA-65` / Passkey / Privacy Pass at Tier 1).

## Forbidden on the Consumer

Storing a local password while acting as a parallel IdP of the application, persisting a JWT in `localStorage`, enabling auto-merge by mutable email, or serializing an `ML-DSA-65` signature inside an HTTP cookie.
