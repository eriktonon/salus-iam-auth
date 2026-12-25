---
title: "Wally West, Aegis e produtos novos"
slug: "wally-west-aegis-e-novos-produtos"
sidebar_position: 5
category: "integracao-de-produtos"
order: 5
version: "1.0.0"
---

# Wally West, Aegis e produtos novos

Wally West e Aegis consomem o Salus como RP e PEP. A decisão de fachada está em [docs/architecture/adr-salus-facade-aegis-rp.md](../architecture/adr-salus-facade-aegis-rp.md). O contrato curto está em [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Produto novo segue o mesmo contrato: [salus-engine-iam-central-para-produtos-novos](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

O Salus não embute o Wally West. Os dois processos sobem separados. O Wally West também opera sem Salus (`LocalBearer` ou OIDC genérico); isso é assunto da documentação do Wally West.

## Aplicações de exemplo no contrato

| App | `app_kind` | Uso |
| :--- | :--- | :--- |
| `aegis-adp-bff` | `confidential_web` | Portal via BFF same-origin |
| `aegis-execution-runner` | `s2s_pqc_service` | API S2S `runner:execute` |
| `wally-west-ci` | `confidential_web` | Plano de controle CI/CD |

## Registrar a app do Wally West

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

Guarde `client_id` e `client_secret_once`.

## Variáveis do Wally West

```dotenv
WALLY_SALUS_ISSUER_URL=https://iam.example.internal:8460/t/<tenant>
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<client_id_from_salus>
WALLY_SALUS_CLIENT_SECRET=<client_secret_once_from_salus>
WALLY_SALUS_REQUIRED=true
```

No template HTTP local, o issuer usa `http://127.0.0.1:8460/t/<slug>` somente em laboratório. Cookie `Secure` e RP de browser pedem HTTPS.

O Wally West descobre OIDC/PQC a partir do issuer, exige BotDefense no login de operador e valida tokens S2S contra `WALLY_SALUS_AUDIENCE`. Chamadas ao plano de controle do Salus usam `WALLY_SALUS_CONTROL_PLANE_AUDIENCE`.

Papéis default do diretório admin do Salus já incluem `wally:pipelines:read`, `wally:pipelines:write`, `wally:runs:trigger`, `wally:runs:approve` e `wally:vault:manage` no papel `admin`. Ver [diretorio-usuarios-admin](../03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md).

## Conferir discovery a partir do issuer

```bash
ISSUER="http://127.0.0.1:8460/t/${TENANT_SLUG}"
curl -fsS "${ISSUER}/.well-known/openid-configuration" | jq '{issuer, jwks_uri, pqc_jwks_uri, token_endpoint}'
curl -fsS "${ISSUER}/.well-known/jwks.json" | jq '.keys[0] | {kty, crv, alg}'
curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" | jq '.keys[0] | {kty, alg}'
```

## Aegis

Aegis deixa de emitir `AegisHybridPQC` como IdP. Passa a verificar `SovereignHybridPQC` com o SDK ou com PEP equivalente. Dual-run legado, quando ainda existir no consumidor, fica no lado Aegis. O Salus não lê `AEGIS_AUTH_LEGACY`.

Browser Aegis: BFF same-origin. Sem Hosted Login UI no Salus, o BFF autentica na API headless. Limite no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Runner Aegis: app `s2s_pqc_service`, RFC 8693, verificação `iam-pqc-sdk`. Ver [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md).

## Produto novo

1. Tenant e app no Salus.
2. Modalidade de token conforme o canal.
3. Verificação fail-closed.
4. AuthZ no Salus para identidade e relação; política local no produto.
5. Sem senha local, sem JWT em `localStorage`, sem auto-merge por e-mail.

Não invente um portal de documentação no Salus. Os guias estão em `docs/` e `docs/en/`, indexados pelos manifests.
