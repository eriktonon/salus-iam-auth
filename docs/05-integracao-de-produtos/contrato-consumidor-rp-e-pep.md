---
title: "Contrato do consumidor RP e PEP"
slug: "contrato-consumidor-rp-e-pep"
sidebar_position: 1
category: "integracao-de-produtos"
order: 1
version: "1.1.0"
---

# Contrato do consumidor RP e PEP

Este guia resume o contrato de integração. O texto canônico curto é [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Payloads, `curl` e erros práticos estão em [referencia-pratica-api-payloads-e-erros](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md), no portal interativo `GET /docs` (`http://127.0.0.1:8460/docs`) e em [docs/contracts/openapi-v1.yaml](../contracts/openapi-v1.yaml). Receitas prontas em Node.js, Python, Go e Rust: [plugar-salus-em-5-minutos-nodejs-python-go-rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

O Salus é IdP e PDP. O produto consumidor é RP e PEP.

## Discovery

Use o slug criado no bootstrap ou em `POST /api/v1/tenants`. Não assuma um slug fixo.

```bash
export SALUS="http://127.0.0.1:8460"
export TENANT="acme-root"

curl -fsS "${SALUS}/t/${TENANT}/.well-known/openid-configuration" | jq .
curl -fsS "${SALUS}/t/${TENANT}/.well-known/jwks.json" | jq .
curl -fsS "${SALUS}/t/${TENANT}/.well-known/pqc-jwks.json" | jq .
```

Issuer de exemplo em produção: `https://iam.example.internal:8460/t/acme-prod`. Discovery de slug inexistente devolve `404`.

O documento anuncia PAR, authorize, token, `/oauth2/userinfo`, introspect, revoke, JWKS clássico (`Ed25519`/`EdDSA`), JWKS PQC (`AKP` + `RFC 10073`), PKCE `S256` e `dpop_signing_alg_values_supported`.

## Credenciais

1. Browser / Hosted Login / BFF: cookie Phantom `sovereign_iam_sid` (`~135 B`, `SameSite=Lax`). O BFF mantém sessão opaca no próprio host.
2. API humana / OIDC: JWS `Ed25519` (RFC 9864) ou `EdDSA` de 3 partes (`typ: "at+jwt"`).
3. S2S Pós-Quântico Auth 2027: JWS 3 partes **RFC 10073** (`MLDSA65-Ed25519-SHA512`) ou **RFC 9964 `AKP`** (`ML-DSA-65`) + **RFC 9449 `DPoP`** (`< 8.192 B` somados nos headers HTTP), TTL `60..900` s (mantendo suporte a tokens híbridos legados de 4 partes).

Escolha um formato por canal. Não envie token híbrido de 4 partes nem `id_token` como `Bearer` de API.

## Verificação

Offline Zero-DB com `iam-pqc-sdk` (ou `cloudflare/circl` `mldsa65` em Go em `28,4 µs`):

- `verify_pqc_access_token` + `verify_dpop_proof` (cobre RFC 10073, `AKP`, `Ed25519`/`EdDSA` e 4 partes)
- `verify_eddsa_oidc_jwt` / `verify_hybrid_pqc_token`
- `TokenVerificationOptions { expected_issuer, expected_audience, clock_skew }`

Sem SDK: `POST /t/{slug}/oauth2/introspect` com `iam:admin` ou `iam:authz:check`.

Issuer esperado: `{IAM_ISSUER_BASE_URL}/t/{slug}`. Audience: a da aplicação registrada, ou `sovereign-iam-api` no plano de controle.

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
- Header `X-Authz-Zookie` (decimal `u64` monotônico)

Invariantes locais de recurso (RLS, política de domínio) ficam no PEP do produto. Procedimento de schema e tuplas: [zanzibar-schema-tuples-check-e-zookie](zanzibar-schema-tuples-check-e-zookie.md).

## BotDefense

Login e registro públicos exigem `X-Bot-Attestation` depois de `/api/v1/defense/challenge` e `/api/v1/defense/verify`. Sem ticket: `403 BOT_ATTESTATION_REQUIRED`. Replay: `409 NONCE_REPLAY_DETECTED`.

## Proibido no consumidor

- Senha local atuando como IdP paralelo
- JWT em `localStorage`
- Auto-merge por e-mail mutável
- Assinatura `ML-DSA-65` dentro de cookie HTTP

## Hosted Login e Consent UI (`v1.1.0`)

O `iam-server` serve nativamente a Hosted Login e Consent UI Zero-CDN WCAG 2.1 AA em `/t/{slug}/login` e `/t/{slug}/consent` (CSP estrito `'self'`). Quando o navegador (`Accept: text/html`) acessa `GET /t/{slug}/oauth2/authorize` sem sessão Phantom, o servidor redireciona `302 -> /t/{slug}/login` (suportando Argon2id, TOTP atômico e Passkeys COSE `-8`/`-49`) e, se `first_party_skip_consent=false`, apresenta `/t/{slug}/consent` (`authn.oidc_consents`) antes de devolver o `code`. Chamadas não-HTML sem sessão recebem `401` JSON.

## Erros comuns do consumidor

| HTTP | Código | O que o PEP deve fazer |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Recusar a request; não cair para anônimo |
| `403` | `FORBIDDEN` | Recusar; não tentar outro tenant |
| `404` | `NOT_FOUND` | Slug ou recurso inexistente |
| `409` | `NONCE_REPLAY_DETECTED` | Pedir novo challenge |
| `429` | `RATE_LIMITED` | Respeitar `Retry-After` |

Próximo: [oidc-relying-parties-gitlab-grafana-k8s](oidc-relying-parties-gitlab-grafana-k8s.md) ou [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).
