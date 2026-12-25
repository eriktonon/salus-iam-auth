---
title: "S2S with iam-pqc-sdk, RFC 8693 and Zanzibar"
slug: "s2s-iam-pqc-sdk-rfc8693-e-zanzibar"
sidebar_position: 3
category: "integracao-de-produtos"
order: 3
version: "1.0.0"
---

# S2S with iam-pqc-sdk, RFC 8693 and Zanzibar

Service-to-service calls use an `s2s_pqc_service` application, RFC 8693 Token Exchange and offline verification. Recipe 3 of [docs/sdk-integration-guide.md](../sdk-integration-guide.md) has the full payload. Protobuf: [docs/contracts/authz-v1.proto](../../contracts/authz-v1.proto). Schema and Check: [zanzibar-schema-tuples-check-e-zookie](zanzibar-schema-tuples-check-e-zookie.md).

## 1. Register the S2S client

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
    "allowed_scopes": ["orders:read", "orders:approve"]
  }' | jq .
```

Store `client_id` and `client_secret_once`.

## 2. Token Exchange

```bash
curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"client_id\": \"${CLIENT_ID}\",
    \"client_secret\": \"${S2S_CLIENT_SECRET}\",
    \"subject_token\": \"${SUBJECT_TOKEN}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt\",
    \"audience\": \"orders-core-api\",
    \"scope\": \"orders:read\",
    \"ttl_seconds\": 300
  }" | jq .
```

The issued token has 4 parts. `expires_in` stays between 60 and 900. Effective scopes: intersection of subject permissions, client scopes and requested scopes. Empty intersection: `403`.

Audience `sovereign-iam-api` is the control-plane audience. A token with an external service audience does not authorize `keys:rotate`.

The endpoint also accepts `application/x-www-form-urlencoded`.

## 3. Verify offline

Cache `GET /t/{slug}/.well-known/pqc-jwks.json`. Crate `iam-pqc-sdk` does not depend on `sqlx`.

```rust
use chrono::Utc;
use iam_pqc_sdk::{TokenVerificationOptions, verify_hybrid_pqc_token};
use kernel_pqc::PqcJwksDocument;

pub fn verify_s2s(
    bearer: &str,
    jwks: &PqcJwksDocument,
) -> Result<kernel_pqc::JwtClaims, iam_pqc_sdk::SdkVerifyError> {
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        Utc::now(),
    );
    verify_hybrid_pqc_token(bearer, jwks, &opts)
}
```

On the HTTP template, the effective issuer follows `IAM_ISSUER_BASE_URL`. Set `expected_issuer` to the value issued in the token.

Fails closed if `Ed25519` or `ML-DSA-65` fails. 3-part OIDC fallback: `verify_eddsa_oidc_jwt`.

Without the SDK: introspect on the tenant.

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
