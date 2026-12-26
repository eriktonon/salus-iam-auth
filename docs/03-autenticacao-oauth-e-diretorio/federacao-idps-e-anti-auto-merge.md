---
title: "Federação de IdPs e anti-auto-merge"
slug: "federacao-idps-e-anti-auto-merge"
sidebar_position: 6
category: "autenticacao-oauth-e-diretorio"
order: 6
version: "1.1.0"
---

# Federação de IdPs e anti-auto-merge

O Salus cadastra IdPs upstream e troca uma asserção JSON por sessão Phantom. O vínculo usa subject imutável do IdP. Auto-merge por e-mail é proibido no código e no PostgreSQL (`CHECK (auto_merge_by_email = FALSE)`).

O que esta release não faz: redirect de browser (`idp_hint`, callback GitHub/Google/Keycloak) e conector HTTP/LDAPS live no composition root. `iam-server` monta `DeterministicUpstreamVerifier`. A troca JSON só autentica asserções pré-registradas nesse adaptador. Detalhe no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md). Plano de Fase 2: [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](../plans/2026-12-20-federated-login-oidc-and-http3.md).

## Cadastro

| Método | Path | Escopo |
| :--- | :--- | :--- |
| `GET` | `/api/v1/tenants/{id}/idps` | `iam:admin` ou `iam:tenants:write` |
| `POST` | `/api/v1/tenants/{id}/idps` | `iam:admin` ou `iam:tenants:write` |
| `POST` | `/t/{slug}/federation/{idp_id}/exchange` | BotDefense |

`provider_kind` aceitos pelo parser: `entra_oidc_scim`, `ad_ldaps`, `github_oidc`, `google_oidc`, `generic_oidc`.

| `provider_kind` | Claim imutável típico |
| :--- | :--- |
| `entra_oidc_scim` | `oid` |
| `ad_ldaps` | `objectGUID` |
| `github_oidc` | `id` |
| `google_oidc` | `sub` |
| `generic_oidc` | `sub` |

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/idps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "provider_kind": "entra_oidc_scim",
    "name": "corp-entra-id",
    "enabled": true,
    "issuer_or_ldaps_url": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
    "client_id_or_bind_dn": "99999999-aaaa-bbbb-cccc-dddddddddddd",
    "immutable_subject_claim": "oid",
    "auto_merge_by_email": false,
    "secret_vault_ref": "sovereign-iam/tenants/acme-root/entra-client-secret",
    "scim_bearer_vault_ref": "sovereign-iam/tenants/acme-root/entra-scim-token"
  }' | jq .
```

`auto_merge_by_email: true` devolve `422 AUTO_MERGE_FORBIDDEN`. Segredo fica só como referência Vault (`secret_vault_ref`). Não envie o client secret em claro.

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/idps?page=1&limit=50" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq .
```

## Exchange JSON

Body (`FederatedExchangeInput`): `authorization_code`, `code_verifier`, `redirect_uri` para OIDC; `ldap_username`, `ldap_password` para LDAPS. A rota exige BotDefense com `action=federation_exchange`.

```bash
# Ticket BotDefense: challenge/verify com action federation_exchange
curl -fsS -c /tmp/salus-fed.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/federation/${IDP_ID}/exchange" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d '{
    "authorization_code": "<codigo-pre-registrado-no-verificador>",
    "code_verifier": "<pkce-verifier>",
    "redirect_uri": "https://iam.example.internal/callback"
  }' | jq .
```

Sucesso: `200`, cookie Phantom e o mesmo formato de login (`principal_id`, `amr`, `session`). Sem asserção pré-registrada no verificador determinístico, a troca falha. Não trate este endpoint como login de browser contra Entra ID ou Google.

LDAPS de laboratório no mesmo contrato:

```json
{
  "ldap_username": "alice",
  "ldap_password": "<senha-de-bind-simulada>"
}
```

O adaptador aplica escape RFC 4514/4515 nos filtros. Isso não abre socket LDAPS `:636` no processo padrão.

## Conferir

```sql
SELECT id, provider_kind, name, enabled, auto_merge_by_email, immutable_subject_claim
FROM federation.identity_providers
WHERE tenant_id = '<tenant-uuid>';

SELECT idp_id, issuer, immutable_sub, email
FROM federation.linked_identities
WHERE tenant_id = '<tenant-uuid>';
```

`auto_merge_by_email` deve ser `false` em todas as linhas.

## Erros

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Exchange sem BotDefense ou asserção inválida |
| `403` | `FORBIDDEN` | Sem escopo de admin |
| `404` | `NOT_FOUND` | Tenant ou IdP inexistente |
| `422` | `AUTO_MERGE_FORBIDDEN` | `auto_merge_by_email: true` |
| `422` | `UNPROCESSABLE` | `provider_kind` desconhecido |

SCIM do mesmo IdP: [scim-provisioning-e-offboarding](scim-provisioning-e-offboarding.md).
