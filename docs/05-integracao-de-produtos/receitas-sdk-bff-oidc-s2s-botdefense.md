---
title: "Receitas SDK: BFF, OIDC, S2S e BotDefense"
slug: "receitas-sdk-bff-oidc-s2s-botdefense"
sidebar_position: 6
category: "integracao-de-produtos"
order: 6
version: "1.1.0"
---

# Receitas SDK: BFF, OIDC, S2S e BotDefense

Para código pronto para copiar e rodar em **Node.js, Python, Go e Rust**, comece por **[Plugar o Salus em 5 Minutos: Node.js, Python, Go e Rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md)**. Para payloads `curl` e erros: **[Referência Prática da API: Payloads, Fluxos e Diagnóstico de Erros](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)** e o portal `GET /docs`.

O guia [docs/sdk-integration-guide.md](../sdk-integration-guide.md) detalha quatro receitas arquiteturais. Esta página é o índice operacional.

Pré-requisito comum: `salus bootstrap apply` (ou tenant criado e app registrada via API; `client_secret_once` só sai no `201`).

| Perfil | Credencial | Receita no guia SDK | Guia desta árvore |
| :--- | :--- | :--- | :--- |
| Web SPA / Hosted Login / BFF | Phantom (`SameSite=Lax`) + Hosted Login + PAR/PKCE | Receita 1 | [plugar-salus-em-5-minutos-nodejs-python-go-rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md) |
| GitLab, Grafana, K8s | JWT `Ed25519`/`EdDSA` 3 partes + `/oauth2/userinfo` | Receita 2 | [oidc-relying-parties-gitlab-grafana-k8s](oidc-relying-parties-gitlab-grafana-k8s.md) |
| Microsserviço / agente (Auth 2027) | JWS 3 partes **RFC 10073** / **`AKP`** + **`DPoP` `< 8 KB`** | Receita 3 | [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) |
| Login / registro headless | `X-Bot-Attestation` | Receita 4 | [botdefense-tiers-e-attestacao](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

## Receita 1. Web SPA, Hosted Login e BFF com PKCE S256

1. Gerar `code_verifier` e `code_challenge` S256 (com `POST /t/{slug}/oauth2/par` opcional).
2. Redirecionar o navegador para `GET /t/{slug}/oauth2/authorize`: sem sessão, o Salus envia `302 -> /t/{slug}/login` (Hosted Login WCAG 2.1 AA) e `/t/{slug}/consent` quando aplicável.
3. No callback do BFF, trocar `code` + `code_verifier` em `POST /t/{slug}/oauth2/token` usando `client_secret_basic` (`Authorization: Basic`), sem duplicar `client_secret` no body.
4. Consultar `/t/{slug}/oauth2/userinfo` com `access_token` (`typ: "at+jwt"`). Nunca gravar JWT em `localStorage`.
5. Refresh single-use com mutex por sessão no BFF (reuso revoga toda a `family_id`).

## Receita 2. RP OIDC clássico

1. Discovery em `/t/{slug}/.well-known/openid-configuration` e UserInfo em `/t/{slug}/oauth2/userinfo`.
2. JWKS `OKP`/`Ed25519`/`EdDSA`.
3. Configurar issuer, client id/secret (`client_secret_basic`) e PKCE `S256`.
4. GitLab e Grafana funcionam direto no navegador via Hosted Login UI; Kubernetes `AuthenticationConfiguration` valida o JWT no `kube-apiserver`.

## Receita 3. S2S Pós-Quântico Auth 2027 (`RFC 10073`, `DPoP` `< 8 KB` e SDK)

1. App `s2s_pqc_service` (`require_dpop: true`).
2. `client_credentials` ou RFC 8693 Token Exchange emitindo JWS 3 partes `urn:ietf:params:oauth:token-type:pqc-composite-jws` (**Perfil 1** + `Ed25519` `DPoP`) ou `at+jwt` compacto com `cnf.jkt` (**Perfil 2** + `ML-DSA-65` `AKP` `DPoP`), mantendo headers `< 8.192 B`.
3. Cachear `/.well-known/pqc-jwks.json`.
4. `verify_pqc_access_token` + `verify_dpop_proof` em Rust (`< 0,25 ms`) ou `cloudflare/circl` `mldsa65` em Go (`28,4 µs`).
5. Check Zanzibar REST ou gRPC `:8461` propagando `X-Authz-Zookie`.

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
