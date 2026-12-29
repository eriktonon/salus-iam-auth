---
title: "OIDC Relying Parties: GitLab, Grafana and Kubernetes"
slug: "oidc-relying-parties-gitlab-grafana-k8s"
sidebar_position: 2
category: "integracao-de-produtos"
order: 2
version: "1.1.0"
---

# OIDC Relying Parties: GitLab, Grafana and Kubernetes

RFC 7519 RPs consume 3-part `Ed25519` (RFC 9864) / `EdDSA` JWTs. Discovery, JWKS, Hosted Login (`/t/{slug}/login`), Consent (`/t/{slug}/consent`), and UserInfo (`/t/{slug}/oauth2/userinfo`) work out-of-the-box per slug in `v1.1.0`. Full GitLab, Grafana, and `kube-apiserver` snippets live in Recipe 2 of [docs/sdk-integration-guide.md](../sdk-integration-guide.md).

Register the application as `confidential_web` (or provision in 1 command via `salus bootstrap apply`) at `POST /api/v1/tenants/{id}/apps`. Store `client_secret_once`.

## Endpoints

Replace `{slug}` with the tenant created at bootstrap.

| Function | URL |
| :--- | :--- |
| Discovery | `https://iam.example.internal:8460/t/{slug}/.well-known/openid-configuration` |
| JWKS | `https://iam.example.internal:8460/t/{slug}/.well-known/jwks.json` |
| Hosted Login & Consent | `GET\|POST /t/{slug}/login` · `GET\|POST /t/{slug}/consent` |
| PAR | `POST /t/{slug}/oauth2/par` |
| Authorize | `GET /t/{slug}/oauth2/authorize` |
| Token (`client_secret_basic` or `post`) | `POST /t/{slug}/oauth2/token` |
| UserInfo (`Bearer` or `DPoP`) | `GET\|POST /t/{slug}/oauth2/userinfo` |

Supported `code_challenge_method`: `S256`. Implicit flow is excluded from Discovery.

On the local HTTP template, use `http://127.0.0.1:8460` (`sovereign_iam_sid` uses `SameSite=Lax` and omits `Secure` automatically on plain local HTTP). Production RPs require HTTPS on the issuer.

## Browser Authorize with Built-In Hosted Login UI (`v1.1.0`)

When a browser (`Accept: text/html`) is redirected by GitLab or Grafana to `GET /t/{slug}/oauth2/authorize` without an active Phantom session, Salus creates an internal 300-second PAR and returns `302 Found -> /t/{slug}/login?client_id=...&request_uri=...`.

After authenticating with Argon2id (+ atomic TOTP) or a WebAuthn Passkey (COSE `-8`/`-49`), Salus sets `Set-Cookie: sovereign_iam_sid=...; SameSite=Lax`, displays `/t/{slug}/consent` when `first_party_skip_consent = false`, and redirects back to the RP `redirect_uri` with `code` and `state`. Non-HTML API calls without a session still receive JSON `401`.

Browser-redirect upstream federated login (`idp_hint` + OAuth callbacks) remains on the [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md); upstream assertion exchange operates via `POST /t/{slug}/federation/{idp_id}/exchange`.

## Minimum procedure

1. Discovery and JWKS.
2. Register the app (`salus bootstrap apply` or `POST /api/v1/tenants/{id}/apps`) and store the secret.
3. Redirect the browser to `/t/{slug}/oauth2/authorize` with `PKCE S256` (or call `POST /oauth2/par` first).
4. Authenticate on Hosted Login UI (`/t/{slug}/login`).
5. Exchange `code` + `code_verifier` at `/t/{slug}/oauth2/token` using `client_secret_basic` (`Authorization: Basic`).
6. Query `/t/{slug}/oauth2/userinfo` with the `access_token` and verify JWTs against `OKP`/`Ed25519` JWKS.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" \
  | jq '.keys[] | {kty, crv, alg, kid}'
```

Expect `OKP` / `Ed25519` / `EdDSA`. After `keys:rotate`, JWKS lists `active` and `retiring` keys.

PAR/authorize/token flow: [OAuth 2.1: PAR, PKCE, refresh and introspect](../03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md).

## GitLab

Point `issuer` at `https://iam.example.internal:8460/t/{slug}`, set `discovery: true`, `client_auth_method: 'basic'`, and `pkce: true`. Provide the Client ID and secret from the registered app. Never enable auto-link on a mutable email.

GitLab redirects users to Salus Hosted Login UI, exchanges the `code` via `Authorization: Basic` (`client_secret_basic`), and reads `/oauth2/userinfo`. The Salus TLS certificate must be trusted by the GitLab host.

## Grafana

```ini
[auth.generic_oauth]
enabled = true
name = Salus IAM Auth
allow_sign_up = true
client_id = grafana-observability-rp
client_secret = $__file{/etc/secrets/salus_client_secret}
scopes = openid profile email
auth_url = https://iam.example.internal:8460/t/acme-prod/oauth2/authorize
token_url = https://iam.example.internal:8460/t/acme-prod/oauth2/token
api_url = https://iam.example.internal:8460/t/acme-prod/oauth2/userinfo
use_pkce = true
role_attribute_path = contains(roles[*], 'admin') && 'Admin' || 'Viewer'
```

Grafana `auth_url` redirects the browser to Salus Hosted Login UI (`/t/acme-prod/login`), `token_url` exchanges the code via `client_secret_basic` + PKCE `S256`, and `api_url` reads the standard OIDC `/t/acme-prod/oauth2/userinfo` payload (`sub`, `email`, `name`, `roles`, `groups`).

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

IdP registration: `POST /api/v1/tenants/{id}/idps` with `auto_merge_by_email: false`. Assertion exchange: `POST /t/{slug}/federation/{idp_id}/exchange`. See [IdP federation and anti-auto-merge](../03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md).

## Errors

| HTTP | Cause |
| :--- | :--- |
| `401` | Authorize without Phantom session |
| `403` | `iam:*` / `scim:*` scope without admin |
| `404` | Unknown slug on Discovery/JWKS |
