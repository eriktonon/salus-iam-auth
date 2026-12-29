---
title: "IdP federation and anti-auto-merge"
slug: "federacao-idps-e-anti-auto-merge"
sidebar_position: 6
category: "autenticacao-oauth-e-diretorio"
order: 6
version: "1.1.0"
---

# IdP federation and anti-auto-merge

Salus registers upstream IdPs and exchanges a JSON assertion for a Phantom session. The link uses the IdP immutable subject. Auto-merge by email is forbidden in code and in PostgreSQL (`CHECK (auto_merge_by_email = FALSE)`).

What this release does not do: browser redirect (`idp_hint`, GitHub/Google/Keycloak callback) and a live HTTP/LDAPS connector in the composition root. `iam-server` mounts `DeterministicUpstreamVerifier`. JSON exchange authenticates only assertions pre-registered on that adapter. Detail: [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md). Phase 2 plan: [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](../plans/2026-12-20-federated-login-oidc-and-http3.md).

## Registration

| Method | Path | Scope |
| :--- | :--- | :--- |
| `GET` | `/api/v1/tenants/{id}/idps` | `iam:admin` or `iam:tenants:write` |
| `POST` | `/api/v1/tenants/{id}/idps` | `iam:admin` or `iam:tenants:write` |
| `POST` | `/t/{slug}/federation/{idp_id}/exchange` | BotDefense |

`provider_kind` values accepted by the parser: `entra_oidc_scim`, `ad_ldaps`, `github_oidc`, `google_oidc`, `generic_oidc`.

| `provider_kind` | Typical immutable claim |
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

`auto_merge_by_email: true` returns `422 AUTO_MERGE_FORBIDDEN`. The secret stays as a Vault reference (`secret_vault_ref`). Do not send the client secret in clear.

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/idps?page=1&limit=50" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq .
```

## JSON exchange

Body (`FederatedExchangeInput`): `authorization_code`, `code_verifier`, `redirect_uri` for OIDC; `ldap_username`, `ldap_password` for LDAPS. The route requires BotDefense with `action=federation_exchange`.

```bash
curl -fsS -c /tmp/salus-fed.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/federation/${IDP_ID}/exchange" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d '{
    "authorization_code": "<code-preregistered-on-the-verifier>",
    "code_verifier": "<pkce-verifier>",
    "redirect_uri": "https://iam.example.internal/callback"
  }' | jq .
```

Success: `200`, Phantom cookie and the same login shape (`principal_id`, `amr`, `session`). Without a pre-registered assertion on the deterministic verifier, the exchange fails. Do not treat this endpoint as browser login against Entra ID or Google.

Lab LDAPS on the same contract:

```json
{
  "ldap_username": "alice",
  "ldap_password": "<simulated-bind-password>"
}
```

The adapter applies RFC 4514/4515 escaping on filters. That does not open an LDAPS `:636` socket in the default process.

## Check

```sql
SELECT id, provider_kind, name, enabled, auto_merge_by_email, immutable_subject_claim
FROM federation.identity_providers
WHERE tenant_id = '<tenant-uuid>';

SELECT idp_id, issuer, immutable_sub, email
FROM federation.linked_identities
WHERE tenant_id = '<tenant-uuid>';
```

`auto_merge_by_email` must be `false` on every row.

## Errors

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Exchange without BotDefense or invalid assertion |
| `403` | `FORBIDDEN` | Missing admin scope |
| `404` | `NOT_FOUND` | Unknown tenant or IdP |
| `422` | `AUTO_MERGE_FORBIDDEN` | `auto_merge_by_email: true` |
| `422` | `UNPROCESSABLE` | Unknown `provider_kind` |

SCIM for the same IdP: [SCIM 2.0: provisioning and offboarding](scim-provisioning-e-offboarding.md).
