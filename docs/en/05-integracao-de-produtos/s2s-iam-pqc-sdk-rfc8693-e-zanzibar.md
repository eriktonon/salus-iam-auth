---
title: "S2S with iam-pqc-sdk, RFC 8693 and Zanzibar"
slug: "s2s-iam-pqc-sdk-rfc8693-e-zanzibar"
sidebar_position: 3
category: "integracao-de-produtos"
order: 3
version: "1.1.0"
---

# S2S with iam-pqc-sdk, RFC 8693, Post-Quantum DPoP, and Zanzibar

Service-to-service calls in `v1.1.0` use `s2s_pqc_service` applications (`require_dpop: true`), `client_credentials` or RFC 8693 Token Exchange, **Auth 2027** post-quantum signatures (3-part **RFC 10073** `MLDSA65-Ed25519-SHA512` or **RFC 9964 `AKP`** `ML-DSA-65`), and **RFC 9449 `DPoP`** proofs calibrated below the `8,192 B` L7 proxy header budget. Runnable Rust and Go (`cloudflare/circl` `28.4 µs`) recipes live in [Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md) and [docs/sdk-integration-guide.md](../sdk-integration-guide.md).

## 1. Register the S2S client (or via `salus bootstrap apply`)

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "orders-agent-s2s",
    "app_kind": "s2s_pqc_service",
    "redirect_uris": [],
    "allowed_grant_types": [
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["orders:read", "orders:approve", "orders:region:*"],
    "require_dpop": true
  }' | jq .
```

Store `client_id` and `client_secret_once` (or generate `./out-creds/salus-agent-creds.json` with `salus bootstrap apply`).

## 2. Token Exchange / Client Credentials and `< 8 KB` Profiles

To stay below the `8,192 B` HTTP header ceiling on NGINX, Envoy, and AWS ALB, select one of the two sender-constrained profiles:

- **Profile 1 (`~5.7 KB`):** `requested_token_type = "urn:ietf:params:oauth:token-type:pqc-composite-jws"` (3-part **RFC 10073** JWS) + `Ed25519` `DPoP` proof.
- **Profile 2 (`~7.9 KB`):** `requested_token_type = "urn:ietf:params:oauth:token-type:access_token"` (compact `~680 B` `EdDSA` `at+jwt` carrying `cnf.jkt`) + **`ML-DSA-65` `AKP`** `DPoP` proof.
- *(Legacy 4-part `urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt` and pure 3-part `urn:ietf:params:oauth:token-type:mldsa65-jws` tokens remain supported when not stacking a second PQC DPoP header).*

```bash
curl -fsS -u "${CLIENT_ID}:${S2S_CLIENT_SECRET}" \
  -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/token" \
  -H "DPoP: ${DPOP_PROOF_FOR_TOKEN_ENDPOINT}" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"subject_token\": \"${SUBJECT_TOKEN}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:ietf:params:oauth:token-type:pqc-composite-jws\",
    \"audience\": \"orders-core-api\",
    \"scope\": \"orders:read\",
    \"ttl_seconds\": 300
  }" | jq .
```

`expires_in` stays between 60 and 900 s. Effective scopes: intersection `subject ∩ client ∩ requested` (empty intersection: `403`). On `client_credentials`, prefix-wildcard scopes like `orders:region:*` authorize concrete scopes like `orders:region:br-se1`.

Audience `sovereign-iam-api` is reserved for control-plane endpoints (`keys:rotate`, `/tenants`). The token endpoint accepts JSON or `application/x-www-form-urlencoded`.

## 3. Verify offline (`verify_pqc_access_token` + `verify_dpop_proof`)

Cache `GET /t/{slug}/.well-known/pqc-jwks.json` (RFC 9964 `akp_keys` + composite `keys`). Crate `iam-pqc-sdk` has zero `sqlx` dependency.

```rust
use chrono::Utc;
use iam_pqc_sdk::{TokenVerificationOptions, verify_dpop_proof, verify_pqc_access_token};
use kernel_pqc::PqcJwksDocument;

pub fn verify_s2s_dpop(
    token: &str,
    dpop_proof: &str,
    method: &str,
    url: &str,
    jwks: &PqcJwksDocument,
) -> Result<kernel_pqc::JwtClaims, iam_pqc_sdk::SdkVerifyError> {
    let now = Utc::now();
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        now,
    );
    let claims = verify_pqc_access_token(token, jwks, &opts)?;
    let expected_jkt = claims.cnf.as_ref().map(|c| c.jkt.as_str());
    verify_dpop_proof(dpop_proof, method, url, Some(token), expected_jkt, now, 60)?;
    Ok(claims)
}
```

`verify_pqc_access_token` verifies 3-part JWS tokens (`RFC 10073`, `ML-DSA-65` `AKP`, `Ed25519`/`EdDSA`) and legacy 4-part tokens fail-closed (rejecting `id_token` on API routes). `verify_hybrid_pqc_token` remains available for 4-part tokens.

## 4. Zanzibar and Zookie

1. `PUT /api/v1/tenants/{id}/authz/schema` with acyclic DSL. Cycle: `422 AUTHZ_SCHEMA_CYCLE`.
2. `POST .../authz/tuples:write`. Keep `zookie`.
3. REST or gRPC Check with `consistency.mode = at_least_as_fresh` and the mutation Zookie.
4. Propagate `X-Authz-Zookie` on later calls.

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${HYBRID_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "subject": "user:<uuid>",
    "relation": "viewer",
    "object": "folder:eng-specs",
    "consistency": {"mode": "minimize_latency"}
  }' | jq .
```

gRPC: `sovereign.iam.authz.v1.AuthzService` on `:8461` (`Check`, `BatchCheck`, `Expand`, `ListObjects`, `LookupSubjects`, `WriteTuples`, `IntrospectToken`). With TLS off, the gRPC listener also speaks without TLS.

Engine limits: `max_depth = 10`, `max_fanout_visited = 2048`. Typed caveats include `ip_cidr`, `time_window`, `amr_level` and `lan_or_passkey`.

## Errors

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | grant or TTL out of range |
| `401` | `UNAUTHORIZED` | invalid client secret or subject token |
| `403` | `FORBIDDEN` | empty scope intersection; Check without scope |
| `422` | `AUTHZ_SCHEMA_CYCLE` | cyclic DSL |
