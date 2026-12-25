---
title: "S2S com iam-pqc-sdk, RFC 8693 e Zanzibar"
slug: "s2s-iam-pqc-sdk-rfc8693-e-zanzibar"
sidebar_position: 3
category: "integracao-de-produtos"
order: 3
version: "1.0.0"
---

# S2S com iam-pqc-sdk, RFC 8693 e Zanzibar

Chamada serviço-a-serviço usa aplicação `s2s_pqc_service`, Token Exchange RFC 8693 e verificação offline. A Receita 3 de [docs/sdk-integration-guide.md](../sdk-integration-guide.md) traz o payload completo. O Protobuf está em [docs/contracts/authz-v1.proto](../contracts/authz-v1.proto). Schema e Check: [zanzibar-schema-tuples-check-e-zookie](zanzibar-schema-tuples-check-e-zookie.md).

## 1. Registrar o cliente S2S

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

Guarde `client_id` e `client_secret_once`.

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

O token emitido tem 4 partes. `expires_in` fica entre 60 e 900. Escopos efetivos: interseção de permissões do subject, escopos do cliente e escopos pedidos. Interseção vazia: `403`.

Audience `sovereign-iam-api` é a do plano de controle. Token com audience de serviço externo não autoriza `keys:rotate`.

O endpoint também aceita `application/x-www-form-urlencoded`.

## 3. Verificar offline

Cacheie `GET /t/{slug}/.well-known/pqc-jwks.json`. A crate `iam-pqc-sdk` não depende de `sqlx`.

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

No template HTTP, o issuer efetivo segue `IAM_ISSUER_BASE_URL`. Ajuste `expected_issuer` ao valor emitido no token.

Falha fechado se `Ed25519` ou `ML-DSA-65` falhar. Fallback OIDC de 3 partes: `verify_eddsa_oidc_jwt`.

Sem SDK: introspect no tenant.

## 4. Zanzibar e Zookie

1. `PUT /api/v1/tenants/{id}/authz/schema` com DSL acíclica. Ciclo: `422 AUTHZ_SCHEMA_CYCLE`.
2. `POST .../authz/tuples:write`. Guarde `zookie`.
3. Check REST ou gRPC com `consistency.mode = at_least_as_fresh` e o Zookie da mutação.
4. Propague `X-Authz-Zookie` nas chamadas seguintes.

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

gRPC: `sovereign.iam.authz.v1.AuthzService` em `:8461` (`Check`, `BatchCheck`, `Expand`, `ListObjects`, `LookupSubjects`, `WriteTuples`, `IntrospectToken`). Com TLS desligado, o listener gRPC também fala sem TLS.

Limites do motor: `max_depth = 10`, `max_fanout_visited = 2048`. Caveats tipados incluem `ip_cidr`, `time_window`, `amr_level` e `lan_or_passkey`.

## Erros

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | grant ou TTL fora da faixa |
| `401` | `UNAUTHORIZED` | client secret ou subject token inválido |
| `403` | `FORBIDDEN` | interseção de escopos vazia; Check sem escopo |
| `422` | `AUTHZ_SCHEMA_CYCLE` | DSL cíclica |
