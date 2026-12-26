---
title: "Relying Parties OIDC: GitLab, Grafana e Kubernetes"
slug: "oidc-relying-parties-gitlab-grafana-k8s"
sidebar_position: 2
category: "integracao-de-produtos"
order: 2
version: "1.1.0"
---

# Relying Parties OIDC: GitLab, Grafana e Kubernetes

RPs RFC 7519 consomem JWT `Ed25519` (RFC 9864) / `EdDSA` de 3 partes. Discovery, JWKS, Hosted Login (`/t/{slug}/login`), Consent (`/t/{slug}/consent`) e UserInfo (`/t/{slug}/oauth2/userinfo`) funcionam nativamente por slug na `v1.1.0`. Snippets completos estão na Receita 2 de [docs/sdk-integration-guide.md](../sdk-integration-guide.md).

Registre a aplicação como `confidential_web` (ou provisione em 1 comando via `salus bootstrap apply`) em `POST /api/v1/tenants/{id}/apps`. Guarde `client_secret_once`.

## Endpoints

Substitua `{slug}` pelo tenant criado no bootstrap.

| Função | URL |
| :--- | :--- |
| Discovery | `https://iam.example.internal:8460/t/{slug}/.well-known/openid-configuration` |
| JWKS | `https://iam.example.internal:8460/t/{slug}/.well-known/jwks.json` |
| Hosted Login & Consent | `GET\|POST /t/{slug}/login` · `GET\|POST /t/{slug}/consent` |
| PAR | `POST /t/{slug}/oauth2/par` |
| Authorize | `GET /t/{slug}/oauth2/authorize` |
| Token (`client_secret_basic` ou `post`) | `POST /t/{slug}/oauth2/token` |
| UserInfo (`Bearer` ou `DPoP`) | `GET\|POST /t/{slug}/oauth2/userinfo` |

`code_challenge_method` suportado: `S256`. Implicit flow não entra no Discovery.

No template HTTP local, troque o host por `http://127.0.0.1:8460` (o cookie `sovereign_iam_sid` usa `SameSite=Lax` e omite `Secure` automaticamente em HTTP local). RP de produção exige HTTPS no issuer.

## Authorize com Hosted Login UI (`v1.1.0`)

Quando um navegador (`Accept: text/html`) é redirecionado por GitLab ou Grafana para `GET /t/{slug}/oauth2/authorize` sem sessão Phantom ativa, o Salus cria internamente um PAR de 300 s e responde `302 Found -> /t/{slug}/login?client_id=...&request_uri=...`.

Após autenticar via Argon2id (+ TOTP atômico) ou Passkey WebAuthn (COSE `-8`/`-49`), o Salus grava `Set-Cookie: sovereign_iam_sid=...; SameSite=Lax`, apresenta `/t/{slug}/consent` caso `first_party_skip_consent = false` e redireciona de volta ao `redirect_uri` do RP com `code` e `state`. Chamadas não-HTML (API pura sem `Accept: text/html`) sem sessão continuam recebendo `401` JSON.

Login federado upstream por redirect no browser (`idp_hint` + callback OAuth) permanece no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md); federação atual opera via `POST /t/{slug}/federation/{idp_id}/exchange`.

## Procedimento mínimo

1. Discovery e JWKS.
2. Registrar app (`salus bootstrap apply` ou `POST /api/v1/tenants/{id}/apps`) e guardar secret.
3. Redirecionar browser para `/t/{slug}/oauth2/authorize` com `PKCE S256` (ou usar `POST /oauth2/par` antes).
4. Autenticar na Hosted Login UI (`/t/{slug}/login`).
5. Trocar `code` + `code_verifier` em `/t/{slug}/oauth2/token` com `client_secret_basic` (`Authorization: Basic`).
6. Consultar `/t/{slug}/oauth2/userinfo` com `access_token` e validar JWT com JWKS `OKP`/`Ed25519`.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" \
  | jq '.keys[] | {kty, crv, alg, kid}'
```

Espere `OKP` / `Ed25519` / `EdDSA`. Depois de `keys:rotate`, o JWKS lista chave `active` e `retiring`.

Fluxo PAR/authorize/token: [oauth21-par-pkce-refresh-e-introspect](../03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md).

## GitLab

Aponte `issuer` para `https://iam.example.internal:8460/t/{slug}`, `discovery: true`, `client_auth_method: 'basic'` e `pkce: true`. Informe Client ID e secret da app registrada. Não habilite auto-link por e-mail mutável.

O GitLab redireciona o usuário para a Hosted Login UI do Salus, troca o `code` via `Authorization: Basic` (`client_secret_basic`) e lê `/oauth2/userinfo`. Certificado do Salus deve ser confiável pelo host do GitLab.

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

`auth_url` redireciona o navegador para a Hosted Login UI do Salus (`/t/acme-prod/login`), `token_url` aceita `client_secret_basic` do Grafana com PKCE `S256` e `api_url` consome o endpoint OIDC padrão `/t/acme-prod/oauth2/userinfo` (`sub`, `email`, `name`, `roles`, `groups`).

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

O apiserver valida JWT `EdDSA` contra o issuer. Não envie token híbrido de 4 partes ao kube-apiserver. Manifests Kubernetes do próprio Salus não existem neste repositório.

## Federação upstream

Cadastro de IdP: `POST /api/v1/tenants/{id}/idps` com `auto_merge_by_email: false`. Troca de asserção: `POST /t/{slug}/federation/{idp_id}/exchange`. Ver [federacao-idps-e-anti-auto-merge](../03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md).

## Erros

| HTTP | Causa |
| :--- | :--- |
| `401` | Authorize sem sessão Phantom |
| `403` | Escopo `iam:*` / `scim:*` sem admin |
| `404` | Slug inexistente no Discovery/JWKS |
