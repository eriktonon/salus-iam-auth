---
title: "Contrato do consumidor RP e PEP"
slug: "contrato-consumidor-rp-e-pep"
sidebar_position: 1
category: "integracao-de-produtos"
order: 1
version: "1.0.0"
---

# Contrato do consumidor RP e PEP

Este guia resume o contrato. O texto canônico curto é [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Payloads e erros estão em [docs/contracts/sovereign-iam-api-contract.md](../contracts/sovereign-iam-api-contract.md) e [docs/contracts/openapi-v1.yaml](../contracts/openapi-v1.yaml). Onboarding mínimo: [salus-engine-iam-central-para-produtos-novos](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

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

O documento anuncia PAR, token, introspect, revoke, JWKS clássico, JWKS PQC, PKCE `S256` e `EdDSA`.

## Credenciais

1. Browser/BFF: cookie Phantom `sovereign_iam_sid`. O BFF guarda sessão opaca no próprio host.
2. API humana / OIDC: JWT `EdDSA` de 3 partes.
3. S2S: token 4 partes via RFC 8693, TTL `60..900` s.

Escolha um formato por canal. Não misture híbrido em RP clássico.

## Verificação

Offline com `iam-pqc-sdk`:

- `verify_eddsa_oidc_jwt`
- `verify_hybrid_pqc_token`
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

## Hosted Login

Não há UI de login hospedada nesta release. `GET /t/{slug}/oauth2/authorize` exige sessão Phantom. Sem sessão, a API responde `401` JSON. O BFF autentica via `POST /t/{slug}/authn/login` e só então segue o authorize. Limite no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## Erros comuns do consumidor

| HTTP | Código | O que o PEP deve fazer |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Recusar a request; não cair para anônimo |
| `403` | `FORBIDDEN` | Recusar; não tentar outro tenant |
| `404` | `NOT_FOUND` | Slug ou recurso inexistente |
| `409` | `NONCE_REPLAY_DETECTED` | Pedir novo challenge |
| `429` | `RATE_LIMITED` | Respeitar `Retry-After` |

Próximo: [oidc-relying-parties-gitlab-grafana-k8s](oidc-relying-parties-gitlab-grafana-k8s.md) ou [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).
