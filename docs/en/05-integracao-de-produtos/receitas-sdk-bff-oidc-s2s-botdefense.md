---
title: "SDK recipes: BFF, OIDC, S2S and BotDefense"
slug: "receitas-sdk-bff-oidc-s2s-botdefense"
sidebar_position: 6
category: "integracao-de-produtos"
order: 6
version: "1.1.0"
---

# SDK recipes: BFF, OIDC, S2S and BotDefense

For runnable copy-paste code in **Node.js, Python, Go, and Rust**, start with **[Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md)**. For concrete `curl` payloads and error fixes, see **[Practical API Reference: Payloads, Workflows, and Error Troubleshooting](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)** and the live `GET /docs` portal.

The full guide [docs/sdk-integration-guide.md](../sdk-integration-guide.md) details four integration recipes. This page is the operational index.

Common prerequisite: `salus bootstrap apply` (or tenant created and app registered via API; `client_secret_once` is returned only on `201`).

| Profile | Credential | Recipe in the SDK guide | Guide in this tree |
| :--- | :--- | :--- | :--- |
| Web SPA / Hosted Login / BFF | Phantom (`SameSite=Lax`) + Hosted Login + PAR/PKCE | Recipe 1 | [Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](plugar-salus-em-5-minutos-nodejs-python-go-rust.md) |
| GitLab, Grafana, K8s | 3-part `Ed25519`/`EdDSA` JWT + `/oauth2/userinfo` | Recipe 2 | [OIDC Relying Parties: GitLab, Grafana and Kubernetes](oidc-relying-parties-gitlab-grafana-k8s.md) |
| Microservice / agent (Auth 2027) | 3-part **RFC 10073** / **`AKP`** JWS + **`< 8 KB` `DPoP`** | Recipe 3 | [S2S with iam-pqc-sdk, RFC 8693, Post-Quantum DPoP, and Zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) |
| Headless public login / register | `X-Bot-Attestation` | Recipe 4 | [BotDefense: tiers and attestation](../06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

## Recipe 1. Web SPA, Hosted Login, and BFF with PKCE S256

1. Generate `code_verifier` and S256 `code_challenge` (with optional `POST /t/{slug}/oauth2/par`).
2. Redirect the browser to `GET /t/{slug}/oauth2/authorize`: when unauthenticated, Salus redirects `302 -> /t/{slug}/login` (WCAG 2.1 AA Hosted Login) and `/t/{slug}/consent` when required.
3. On your BFF callback, exchange `code` + `code_verifier` at `POST /t/{slug}/oauth2/token` using `client_secret_basic` (`Authorization: Basic`), omitting `client_secret` from the body.
4. Call `/t/{slug}/oauth2/userinfo` with the `access_token` (`typ: "at+jwt"`). Never store JWTs in `localStorage`.
5. Rotate single-use refresh tokens under a per-session BFF mutex (reuse kills the entire `family_id`).

## Recipe 2. Classic OIDC RP

1. Discovery at `/t/{slug}/.well-known/openid-configuration` and UserInfo at `/t/{slug}/oauth2/userinfo`.
2. JWKS `OKP`/`Ed25519`/`EdDSA`.
3. Configure issuer, client id/secret (`client_secret_basic`), and PKCE `S256`.
4. GitLab and Grafana work directly in the browser via Hosted Login UI; Kubernetes `AuthenticationConfiguration` verifies JWTs on `kube-apiserver`.

## Recipe 3. Auth 2027 Post-Quantum S2S (`RFC 10073`, `< 8 KB` `DPoP`, and SDK)

1. App `s2s_pqc_service` (`require_dpop: true`).
2. `client_credentials` or RFC 8693 Token Exchange minting a 3-part `urn:ietf:params:oauth:token-type:pqc-composite-jws` (**Profile 1** + `Ed25519` `DPoP`) or compact `at+jwt` carrying `cnf.jkt` (**Profile 2** + `ML-DSA-65` `AKP` `DPoP`), keeping combined HTTP headers `< 8,192 B`.
3. Cache `/.well-known/pqc-jwks.json`.
4. `verify_pqc_access_token` + `verify_dpop_proof` in Rust (`< 0.25 ms`) or `cloudflare/circl` `mldsa65` in Go (`28.4 µs`).
5. Zanzibar Check over REST or gRPC `:8461` propagating `X-Authz-Zookie`.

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

RP/PEP contract: [RP and PEP consumer contract](contrato-consumidor-rp-e-pep.md).
