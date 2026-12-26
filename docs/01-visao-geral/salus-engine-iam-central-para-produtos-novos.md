---
title: "Salus como engine IAM central para produtos novos"
slug: "salus-engine-iam-central-para-produtos-novos"
sidebar_position: 2
category: "visao-geral"
order: 2
version: "1.1.0"
---

# Salus como engine IAM central para produtos novos

Produto novo trata o Salus como IdP e PDP. O produto entra como Relying Party e Policy Enforcement Point. Senha, Hosted Login UI (`/t/{slug}/login` e `/t/{slug}/consent`), sessão de identidade, mint de token e decisão Zanzibar ficam no Salus. O produto guarda a sessão do próprio BFF e aplica invariantes locais de recurso.

Para código pronto em **Node.js, Python, Go e Rust**, comece em **[plugar-salus-em-5-minutos-nodejs-python-go-rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)**. O contrato curto está em [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md) e o portal interativo responde em `GET /docs` (`http://127.0.0.1:8460/docs`).

## Contrato mínimo

1. Provisionar tenant e aplicações em 1 comando com `salus bootstrap apply` (ou `POST /api/v1/bootstrap` + `POST /api/v1/tenants/{id}/apps`).
2. Registrar a aplicação com `app_kind` `confidential_web` ou `s2s_pqc_service` (`require_dpop: true`).
3. Escolher a modalidade de token por canal.
4. Verificar o token offline (`iam-pqc-sdk`, `jose`, `PyJWT`, `go-oidc`/`circl`) ou por introspecção.
5. Consultar AuthZ Zanzibar e propagar o `X-Authz-Zookie`.
6. Usar Hosted Login UI para usuários no navegador ou exigir BotDefense em login headless.
7. Cumprir as proibições do consumidor.

Quando o navegador (`Accept: text/html`) acessa `GET /t/{slug}/oauth2/authorize` sem sessão Phantom, o Salus redireciona `302 -> /t/{slug}/login` (Hosted Login WCAG 2.1 AA) e `/t/{slug}/consent` quando `first_party_skip_consent = false`. Chamadas não-HTML sem sessão recebem `401` JSON.

## 1. Criar tenant

O bootstrap usa o slug enviado no body. Discovery público usa esse slug. O exemplo do README é `acme-root`. Header aceito: `X-Bootstrap-Token` ou `Authorization: Bearer` com o mesmo valor de `IAM_BOOTSTRAP_SETUP_TOKEN`. Comparação em tempo constante.

```bash
set -a && . ./.env && set +a

curl -fsS -X POST http://127.0.0.1:8460/api/v1/bootstrap \
  -H "Content-Type: application/json" \
  -H "X-Bootstrap-Token: ${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  -d '{
    "org_name": "Acme Security",
    "tenant_slug": "acme-root",
    "admin_email": "admin@example.internal",
    "admin_password": "<senha-12-a-128>",
    "admin_display_name": "Platform Administrator"
  }' | jq .
```

Resposta `201`: `tenant_id`, `tenant_slug`, `admin_principal_id`, `active_key_id`, `created_at`. Token ausente: `401`. Token inválido: `403`. Slug fora do regex: `400`.

Tenants seguintes: `POST /api/v1/tenants` com Bearer de admin do tenant raiz. Issuer de exemplo: `https://iam.example.internal:8460/t/acme-prod`. No template HTTP local: `http://127.0.0.1:8460/t/acme-root`.

## 2. Registrar aplicação

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "produto-novo-bff",
    "app_kind": "confidential_web",
    "redirect_uris": ["https://produto.example.internal/auth/callback"],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["openid", "profile", "email"]
  }' | jq .
```

`confidential_web` e `s2s_pqc_service` devolvem `client_secret_once` só no `201`. Grave o segredo fora do repositório. `public_spa_mobile` existe para clientes públicos com PKCE.

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Sem sessão ou Bearer |
| `403` | `FORBIDDEN` | Sem escopo de admin do tenant |
| `409` | `CONFLICT` | Nome ou client_id duplicado |

## 3. Escolher modalidade de token

| Consumidor | Modalidade | Verificação |
| :--- | :--- | :--- |
| Browser / Hosted Login / BFF | Cookie Phantom `sovereign_iam_sid` (`SameSite=Lax`) | `/t/{slug}/authn/me` ou `/oauth2/userinfo` |
| RP OIDC clássico / APIs | JWS `Ed25519`/`EdDSA` de 3 partes (`at+jwt`) | `GET /t/{slug}/.well-known/jwks.json` |
| S2S, runner, agente (Auth 2027) | JWS 3 partes **RFC 10073** / **`AKP`** + **`DPoP` `< 8 KB`** (e 4 partes legado) | `iam-pqc-sdk` / Go `circl` + `pqc-jwks.json` |

Não coloque JWT em `localStorage`. Não coloque assinatura `ML-DSA-65` em cookie. Detalhe em [split-token-phantom-eddsa-hibrido](../04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md).

## 4. Verificar offline ou introspect

Serviço Rust usa `verify_eddsa_oidc_jwt` ou `verify_hybrid_pqc_token`. Qualquer assinatura inválida falha fechado. Consumidor sem SDK chama `POST /t/{slug}/oauth2/introspect` com escopo `iam:admin` ou `iam:authz:check`.

Issuer esperado: `{IAM_ISSUER_BASE_URL}/t/{slug}`. Audience: o valor registrado na aplicação, ou `sovereign-iam-api` nas rotas do plano de controle.

## 5. AuthZ Zanzibar e Zookie

Publique schema acíclico em `PUT /api/v1/tenants/{id}/authz/schema`. Grave tuplas em `POST .../authz/tuples:write` e leia o `zookie` da resposta. Check: `POST .../authz/check` em `:8460` ou `AuthzService/Check` em `:8461`. Envie `X-Authz-Zookie` depois de mutação de relação. Procedimento: [zanzibar-schema-tuples-check-e-zookie](../05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md).

## 6. BotDefense no login

Antes de `POST /t/{slug}/authn/login` ou `register`:

1. `POST /api/v1/defense/challenge`
2. `POST /api/v1/defense/verify`
3. Enviar `X-Bot-Attestation` na rota protegida

O ticket é de uso único. Replay devolve `409 NONCE_REPLAY_DETECTED`. Sem ticket, a rota protegida devolve `403 BOT_ATTESTATION_REQUIRED`. Procedimento: [botdefense-tiers-e-attestacao](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md).

## 7. Proibições do consumidor

- Não operar IdP paralelo com senha local da aplicação.
- Não persistir JWT em `localStorage`.
- Não habilitar auto-merge por e-mail mutável (`422 AUTO_MERGE_FORBIDDEN`).
- Não enviar `id_token` (`token_use: "id"`) como `Bearer` de API.
- Não serializar `ML-DSA-65` dentro de cookie HTTP nem empilhar `at+jwt` PQC + `DPoP` `ML-DSA-65` acima de `8.192 B`.

## Próximo passo

Siga [contrato-consumidor-rp-e-pep](../05-integracao-de-produtos/contrato-consumidor-rp-e-pep.md). Login local: [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).
