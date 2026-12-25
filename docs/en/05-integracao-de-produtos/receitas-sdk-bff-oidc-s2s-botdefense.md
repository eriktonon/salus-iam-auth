---
title: "SDK recipes: BFF, OIDC, S2S and BotDefense"
slug: "receitas-sdk-bff-oidc-s2s-botdefense"
sidebar_position: 6
category: "integracao-de-produtos"
order: 6
version: "1.0.0"
---

# SDK recipes: BFF, OIDC, S2S and BotDefense

The long guide [docs/sdk-integration-guide.md](../sdk-integration-guide.md) has four recipes. This page is the operational index: when to use each one, the minimum steps, and the link to the long guide. It does not duplicate OpenAPI.

Common prerequisite: tenant created and app registered. `client_secret_once` is returned only on `201`.

| Profile | Credential | Recipe in the SDK guide | Guide in this tree |
| :--- | :--- | :--- | :--- |
| Web SPA / BFF | Phantom + PAR/PKCE | Recipe 1 | [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) |
| GitLab, Grafana, K8s | 3-part EdDSA JWT | Recipe 2 | [oidc-relying-parties-gitlab-grafana-k8s](oidc-relying-parties-gitlab-grafana-k8s.md) |
| Microservice / agent | 4-part hybrid | Recipe 3 | [s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) |
| Public login / register | `X-Bot-Attestation` | Recipe 4 | [botdefense-tiers-e-attestacao](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

## Recipe 1. BFF with Phantom and PKCE S256

1. Generate `code_verifier` and S256 `code_challenge`.
2. `POST /t/{slug}/oauth2/par`.
3. BotDefense + `POST /t/{slug}/authn/login` (or Passkey). Keep the cookie on the BFF, never a JWT in `localStorage`.
4. `GET /t/{slug}/oauth2/authorize?client_id=...&request_uri=...` with the cookie.
5. `POST /t/{slug}/oauth2/token` with `code` and `code_verifier`.
6. Single-use refresh. Reuse kills the family.

Without Hosted Login UI, step 4 fails with `401` if the browser reaches authorize without a session. The BFF must authenticate first. See [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Detail and JSON: Recipe 1 of the SDK guide.

## Recipe 2. Classic OIDC RP

1. Discovery at `/t/{slug}/.well-known/openid-configuration`.
2. JWKS `OKP`/`Ed25519`/`EdDSA`.
3. Configure issuer, client id/secret, PKCE.
4. Validate a 3-part JWT. Reject a 4-part hybrid token.

Grafana and GitLab in a browser hit the same authorize-without-session limit. Kubernetes `AuthenticationConfiguration` validates JWT on the apiserver and does not depend on a Phantom cookie.

Detail: Recipe 2 of the SDK guide.

## Recipe 3. S2S with RFC 8693 and the SDK

1. App `s2s_pqc_service`.
2. Token Exchange with `requested_token_type=urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`, TTL 60..900.
3. Cache `pqc-jwks.json`.
4. Fail-closed `verify_hybrid_pqc_token`.
5. Zanzibar Check with Zookie.

Detail: Recipe 3 of the SDK guide.

## Recipe 4. BotDefense

1. `POST /api/v1/defense/challenge` with `tenant_slug`, `action`, `client_capabilities`.
2. `POST /api/v1/defense/verify` with the proof.
3. Send `attestation_token` in `X-Bot-Attestation` on the protected route.
4. Do not reuse the ticket.

Accepted actions: `authn_login`, `authn_register`, `federation_exchange`, `password_recovery`.

Detail: Recipe 4 of the SDK guide.

## Errors the consumer must handle

| HTTP | Code | Recipe |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | 1, 2, 3 |
| `403` | `BOT_ATTESTATION_REQUIRED` | 4 |
| `409` | `NONCE_REPLAY_DETECTED` | 4 |
| `429` | `RATE_LIMITED` | 1, 4 |

RP/PEP contract: [contrato-consumidor-rp-e-pep](contrato-consumidor-rp-e-pep.md).
