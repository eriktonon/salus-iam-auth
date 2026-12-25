---
title: "Receitas SDK: BFF, OIDC, S2S e BotDefense"
slug: "receitas-sdk-bff-oidc-s2s-botdefense"
sidebar_position: 6
category: "integracao-de-produtos"
order: 6
version: "1.0.0"
---

# Receitas SDK: BFF, OIDC, S2S e BotDefense

O guia longo [docs/sdk-integration-guide.md](../sdk-integration-guide.md) tem quatro receitas. Esta página é o índice operacional: quando usar cada uma, os passos mínimos e o link para o guia longo. Não duplica o OpenAPI.

Pré-requisito comum: tenant criado e app registrada. `client_secret_once` só sai no `201`.

| Perfil | Credencial | Receita no guia SDK | Guia desta árvore |
| :--- | :--- | :--- | :--- |
| Web SPA / BFF | Phantom + PAR/PKCE | Receita 1 | [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) |
| GitLab, Grafana, K8s | JWT EdDSA 3 partes | Receita 2 | [oidc-relying-parties-gitlab-grafana-k8s](oidc-relying-parties-gitlab-grafana-k8s.md) |
| Microsserviço / agente | Híbrido 4 partes | Receita 3 | [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) |
| Login / registro público | `X-Bot-Attestation` | Receita 4 | [botdefense-tiers-e-attestacao](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

## Receita 1. BFF com Phantom e PKCE S256

1. Gerar `code_verifier` e `code_challenge` S256.
2. `POST /t/{slug}/oauth2/par`.
3. BotDefense + `POST /t/{slug}/authn/login` (ou Passkey). Guardar cookie no BFF, nunca JWT no `localStorage`.
4. `GET /t/{slug}/oauth2/authorize?client_id=...&request_uri=...` com o cookie.
5. `POST /t/{slug}/oauth2/token` com `code` e `code_verifier`.
6. Refresh single-use. Reuse mata a família.

Sem Hosted Login UI, o passo 4 falha com `401` se o browser chegar no authorize sem sessão. O BFF precisa autenticar antes. Ver [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Detalhe e JSON: Receita 1 do guia SDK.

## Receita 2. RP OIDC clássico

1. Discovery em `/t/{slug}/.well-known/openid-configuration`.
2. JWKS `OKP`/`Ed25519`/`EdDSA`.
3. Configurar issuer, client id/secret, PKCE.
4. Validar JWT de 3 partes. Recusar token híbrido de 4 partes.

Grafana e GitLab em browser esbarram no mesmo limite de authorize sem sessão. Kubernetes `AuthenticationConfiguration` valida JWT no apiserver e não depende de cookie Phantom.

Detalhe: Receita 2 do guia SDK.

## Receita 3. S2S com RFC 8693 e SDK

1. App `s2s_pqc_service`.
2. Token Exchange com `requested_token_type=urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`, TTL 60..900.
3. Cachear `pqc-jwks.json`.
4. `verify_hybrid_pqc_token` fail-closed.
5. Check Zanzibar com Zookie.

Detalhe: Receita 3 do guia SDK.

## Receita 4. BotDefense

1. `POST /api/v1/defense/challenge` com `tenant_slug`, `action`, `client_capabilities`.
2. `POST /api/v1/defense/verify` com a prova.
3. Enviar `attestation_token` em `X-Bot-Attestation` na rota protegida.
4. Não reutilizar o ticket.

Actions aceitas: `authn_login`, `authn_register`, `federation_exchange`, `password_recovery`.

Detalhe: Receita 4 do guia SDK.

## Erros que o consumidor deve tratar

| HTTP | Código | Receita |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | 1, 2, 3 |
| `403` | `BOT_ATTESTATION_REQUIRED` | 4 |
| `409` | `NONCE_REPLAY_DETECTED` | 4 |
| `429` | `RATE_LIMITED` | 1, 4 |

Contrato RP/PEP: [contrato-consumidor-rp-e-pep](contrato-consumidor-rp-e-pep.md).
