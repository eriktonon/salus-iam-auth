---
title: "S2S com iam-pqc-sdk, RFC 8693 e Zanzibar"
slug: "s2s-iam-pqc-sdk-rfc8693-e-zanzibar"
sidebar_position: 3
category: "integracao-de-produtos"
order: 3
version: "1.1.0"
---

# S2S com iam-pqc-sdk, RFC 8693, DPoP Pós-Quântico e Zanzibar

Chamadas serviço-a-serviço na `v1.1.0` utilizam aplicações `s2s_pqc_service` (`require_dpop: true`), `client_credentials` ou Token Exchange RFC 8693, assinaturas pós-quânticas **Auth 2027** (JWS de 3 partes **RFC 10073** `MLDSA65-Ed25519-SHA512` ou **RFC 9964 `AKP`** `ML-DSA-65`) e provas **RFC 9449 `DPoP`** abaixo do teto de `8.192 B` dos proxies L7. Snippets completos em Rust e Go (`cloudflare/circl` `28,4 µs`) estão em [plugar-salus-em-5-minutos-nodejs-python-go-rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md) e [docs/sdk-integration-guide.md](../sdk-integration-guide.md).

## 1. Registrar o cliente S2S (ou via `salus bootstrap apply`)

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

Guarde `client_id` e `client_secret_once` (ou gere `./out-creds/salus-agent-creds.json` com `salus bootstrap apply`).

## 2. Token Exchange / Client Credentials e Perfis `< 8 KB`

Para respeitar o orçamento HTTP `< 8.192 B` em proxies NGINX, Envoy e ALB, escolha um dos dois perfis sender-constrained:

- **Perfil 1 (`~5,7 KB`):** `requested_token_type = "urn:ietf:params:oauth:token-type:pqc-composite-jws"` (JWS 3 partes **RFC 10073**) + prova `DPoP` `Ed25519`.
- **Perfil 2 (`~7,9 KB`):** `requested_token_type = "urn:ietf:params:oauth:token-type:access_token"` (`at+jwt` compacto `EdDSA` `~680 B` com `cnf.jkt`) + prova `DPoP` **`ML-DSA-65` `AKP`**.
- *(Tokens legados de 4 partes `urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt` e JWS puros `urn:ietf:params:oauth:token-type:mldsa65-jws` permanecem suportados para chamadas sem DPoP PQC duplo).*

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

`expires_in` fica entre 60 e 900 s. Escopos efetivos: interseção `subject ∩ client ∩ requested` (interseção vazia: `403`). Em `client_credentials`, escopos prefix-wildcard como `orders:region:*` autorizam escopos concretos como `orders:region:br-se1`.

Audience `sovereign-iam-api` é exclusiva do plano de controle (`keys:rotate`, `/tenants`). O endpoint aceita JSON ou `application/x-www-form-urlencoded`.

## 3. Verificar offline (`verify_pqc_access_token` + `verify_dpop_proof`)

Cacheie `GET /t/{slug}/.well-known/pqc-jwks.json` (`akp_keys` RFC 9964 + `keys` compostas). A crate `iam-pqc-sdk` não depende de `sqlx`.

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

`verify_pqc_access_token` valida JWS de 3 partes (`RFC 10073`, `ML-DSA-65` `AKP`, `Ed25519`/`EdDSA`) e tokens híbridos legados de 4 partes em modo fail-closed (rejeitando `id_token` em rotas de API). Para tokens 4 partes legados isolados, `verify_hybrid_pqc_token` continua disponível.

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
