---
title: "OIDC Relying Parties: GitLab, Grafana and Kubernetes"
slug: "oidc-relying-parties-gitlab-grafana-k8s"
sidebar_position: 2
category: "integracao-de-produtos"
order: 2
version: "1.0.0"
---

# OIDC Relying Parties: GitLab, Grafana and Kubernetes

RFC 7519 RPs consume 3-part `EdDSA` JWTs. Discovery and JWKS are public per slug. Full GitLab, Grafana and `kube-apiserver` snippets are in Recipe 2 of [docs/sdk-integration-guide.md](../sdk-integration-guide.md). This guide fixes the contract, the minimum flow and the UI limit.

Register the application as `confidential_web` (or the matching `app_kind`) at `POST /api/v1/tenants/{id}/apps`. Store `client_secret_once`.

## Endpoints

Replace `{slug}` with the tenant created at bootstrap.

| Function | URL |
| :--- | :--- |
| Discovery | `https://iam.example.internal:8460/t/{slug}/.well-known/openid-configuration` |
| JWKS | `https://iam.example.internal:8460/t/{slug}/.well-known/jwks.json` |
| PAR | `POST /t/{slug}/oauth2/par` |
| Authorize | `GET /t/{slug}/oauth2/authorize` |
| Token | `POST /t/{slug}/oauth2/token` |

Supported `code_challenge_method`: `S256`. Implicit flow is not in Discovery.

On the local HTTP template, use `http://127.0.0.1:8460`. A production RP needs HTTPS on the issuer.

## Authorize without Hosted Login UI

`handle_authorize` requires a Phantom session. Without a session cookie or Bearer, the response is `401` with `Phantom session required for /oauth2/authorize`. There is no HTML login page in this release.

A classic RP that redirects the browser to `/oauth2/authorize` completes the flow only if the user already has a Phantom session on the Salus host. Until Hosted Login UI exists, the supported web path is BFF: BotDefense, `POST /t/{slug}/authn/login`, Phantom cookie, then PAR/authorize/token. See [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Federated browser login (`idp_hint`, GitHub/Google callback) is on the Phase 2 plan.

## Minimum procedure

1. Discovery and JWKS.
2. Register the app and store the secret.
3. Phantom login on the BFF (lab: cookie jar).
4. PAR + PKCE S256.
5. Authorize with the cookie.
6. Token with `code_verifier`.
7. Validate the JWT with JWKS `OKP`/`Ed25519`.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" \
  | jq '.keys[] | {kty, crv, alg, kid}'
```

Expect `OKP` / `Ed25519` / `EdDSA`. After `keys:rotate`, JWKS lists `active` and `retiring` keys.

PAR/authorize/token flow: [oauth21-par-pkce-refresh-e-introspect](../03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md).

## GitLab

Point `issuer` at `https://iam.example.internal:8460/t/{slug}`. `discovery: true`. Client ID and secret from the registered app. Do not enable auto-link on a mutable email. Keep PKCE on.

GitLab must reach the issuer and JWKS. The Salus certificate must be trusted by the GitLab host.

## Grafana

```ini
[auth.generic_oauth]
enabled = true
name = Salus IAM Auth
client_id = grafana-observability-rp
client_secret = $__file{/etc/secrets/salus_client_secret}
scopes = openid profile email
auth_url = https://iam.example.internal:8460/t/acme-prod/oauth2/authorize
token_url = https://iam.example.internal:8460/t/acme-prod/oauth2/token
api_url = https://iam.example.internal:8460/t/acme-prod/authn/me
use_pkce = true
```

Grafana `auth_url` triggers a browser redirect. Without a prior Phantom session and without Hosted Login UI, authorize returns JSON `401`. Production needs the BFF or a session already established on the Salus host. Do not document Grafana browser login as a ready flow while the UI is missing.

## Kubernetes

```yaml
apiVersion: apiserver.config.k8s.io/v1beta1
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://iam.example.internal:8460/t/acme-prod
      audiences:
        - k8s-cluster-apiserver
    claimMappings:
      username:
        claim: sub
        prefix: "salus:"
      groups:
        claim: direct_roles
        prefix: "iam:"
```

The apiserver validates an `EdDSA` JWT against the issuer. Do not send a 4-part hybrid token to kube-apiserver. Kubernetes manifests for Salus itself are not in this repository.

## Upstream federation

IdP registration: `POST /api/v1/tenants/{id}/idps` with `auto_merge_by_email: false`. Assertion exchange: `POST /t/{slug}/federation/{idp_id}/exchange`. See [federacao-idps-e-anti-auto-merge](../03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md).

## Errors

| HTTP | Cause |
| :--- | :--- |
| `401` | Authorize without Phantom session |
| `403` | `iam:*` / `scim:*` scope without admin |
| `404` | Unknown slug on Discovery/JWKS |
