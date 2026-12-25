---
title: "Relying Parties OIDC: GitLab, Grafana e Kubernetes"
slug: "oidc-relying-parties-gitlab-grafana-k8s"
sidebar_position: 2
category: "integracao-de-produtos"
order: 2
version: "1.0.0"
---

# Relying Parties OIDC: GitLab, Grafana e Kubernetes

RPs RFC 7519 consomem JWT `EdDSA` de 3 partes. Discovery e JWKS são públicos por slug. Snippets completos de GitLab, Grafana e `kube-apiserver` estão na Receita 2 de [docs/sdk-integration-guide.md](../sdk-integration-guide.md). Este guia fixa o contrato, o fluxo mínimo e o limite da UI.

Registre a aplicação como `confidential_web` (ou o `app_kind` adequado) em `POST /api/v1/tenants/{id}/apps`. Guarde `client_secret_once`.

## Endpoints

Substitua `{slug}` pelo tenant criado no bootstrap.

| Função | URL |
| :--- | :--- |
| Discovery | `https://iam.example.internal:8460/t/{slug}/.well-known/openid-configuration` |
| JWKS | `https://iam.example.internal:8460/t/{slug}/.well-known/jwks.json` |
| PAR | `POST /t/{slug}/oauth2/par` |
| Authorize | `GET /t/{slug}/oauth2/authorize` |
| Token | `POST /t/{slug}/oauth2/token` |

`code_challenge_method` suportado: `S256`. Implicit flow não entra no Discovery.

No template HTTP local, troque o host por `http://127.0.0.1:8460`. RP de produção pede HTTPS no issuer.

## Authorize sem Hosted Login UI

`handle_authorize` exige sessão Phantom. Sem cookie ou Bearer de sessão, a resposta é `401` com `Phantom session required for /oauth2/authorize`. Não há página HTML de login nesta release.

RP clássico que redireciona o browser para `/oauth2/authorize` só completa o fluxo se o usuário já tiver sessão Phantom no host do Salus. Até a Hosted Login UI existir, o caminho suportado para produto web é BFF: BotDefense, `POST /t/{slug}/authn/login`, cookie Phantom, depois PAR/authorize/token. Ver [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

Login federado por redirect (`idp_hint`, callback GitHub/Google) está no plano de Fase 2.

## Procedimento mínimo

1. Discovery e JWKS.
2. Registrar app e guardar secret.
3. Login Phantom no BFF (laboratório: cookie jar).
4. PAR + PKCE S256.
5. Authorize com cookie.
6. Token com `code_verifier`.
7. Validar JWT com JWKS `OKP`/`Ed25519`.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" \
  | jq '.keys[] | {kty, crv, alg, kid}'
```

Espere `OKP` / `Ed25519` / `EdDSA`. Depois de `keys:rotate`, o JWKS lista chave `active` e `retiring`.

Fluxo PAR/authorize/token: [oauth21-par-pkce-refresh-e-introspect](../03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md).

## GitLab

Aponte `issuer` para `https://iam.example.internal:8460/t/{slug}`. `discovery: true`. Client ID e secret da app registrada. Não habilite auto-link por e-mail mutável. PKCE ligado.

O GitLab precisa alcançar o issuer e o JWKS. Certificado do Salus deve ser confiável pelo host do GitLab.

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

`auth_url` no Grafana dispara redirect de browser. Sem sessão Phantom prévia e sem Hosted Login UI, o authorize devolve `401` JSON. Em produção isso exige o BFF ou uma sessão já estabelecida no host do Salus. Não documente Grafana browser login como fluxo pronto enquanto a UI não existir.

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
