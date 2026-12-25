---
title: "SCIM 2.0: provisioning and offboarding"
slug: "scim-provisioning-e-offboarding"
sidebar_position: 5
category: "autenticacao-oauth-e-diretorio"
order: 5
version: "1.0.0"
---

# SCIM 2.0: provisioning and offboarding

SCIM 2.0 provisions and disables tenant principals and groups. The SCIM token is issued at `POST /api/v1/tenants/{id}/scim/tokens` and lasts 90 days. Routes `/t/{slug}/scim/v2/*` require `Authorization: Bearer` with that token and scope `scim:users:write` or `scim:groups:write`.

Emergency offboarding is in the [runbook](../runbook-sre.md), section 5. Admin directory without SCIM: [diretorio-usuarios-admin](diretorio-usuarios-admin.md).

## Issue a token

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/scim/tokens" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "entra-scim",
    "idp_id": null,
    "scopes": ["scim:users:write", "scim:groups:write"]
  }' | jq .
```

`201` body: `id`, `raw_bearer_token`, `expires_at`. The clear bearer is returned once. Store it in the vault. Issue-route scope: `iam:admin` or `iam:tenants:write`.

## Users

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Users" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" \
  -H "Accept: application/scim+json" | jq .

curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Users" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "carla@example.internal",
    "displayName": "Carla",
    "active": true,
    "emails": [{"value": "carla@example.internal", "primary": true}]
  }' | jq .
```

The list handler currently uses a fixed page 1, limit 50.

```bash
curl -fsS -X PATCH \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [{ "op": "replace", "path": "active", "value": false }]
  }' | jq .

curl -fsS -X DELETE \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${SCIM_TOKEN}"
```

`PATCH` with `active=false` disables the principal, revokes Phantom sessions and refresh tokens, and writes `iam.principal.offboarded.v1` to the outbox. `DELETE` returns `204`.

## Groups

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Groups" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" | jq .

curl -fsS -X POST "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Groups" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
    "displayName": "platform-operators",
    "members": []
  }' | jq .

curl -fsS -X DELETE \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Groups/${GROUP_ID}" \
  -H "Authorization: Bearer ${SCIM_TOKEN}"
```

The current router has no Group `PATCH`. Recreate the group or use the IdP for the full member lifecycle.

## Check offboarding

```sql
SELECT
  (SELECT status FROM authn.principals WHERE tenant_id = '<tenant>' AND id = '<principal>') AS principal_status,
  (SELECT COUNT(*) FROM authn.sessions WHERE tenant_id = '<tenant>' AND principal_id = '<principal>' AND revoked_at IS NULL) AS active_phantom_sessions,
  (SELECT COUNT(*) FROM authn.refresh_tokens WHERE tenant_id = '<tenant>' AND principal_id = '<principal>' AND revoked_at IS NULL AND consumed_at IS NULL) AS active_refresh_tokens,
  (SELECT COUNT(*) FROM kernel.outbox_events WHERE tenant_id = '<tenant>' AND event_type = 'iam.principal.offboarded.v1') AS outbox_offboard_events;
```

Expected after `active=false`: principal `offboarded`, zero active sessions, zero active refresh tokens, at least one outbox event.

```sql
SELECT id, name, expires_at FROM federation.scim_tokens
WHERE tenant_id = '<tenant>'
ORDER BY created_at DESC;
```

The clear token is not stored. Only the hash is.

## Errors

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Missing or invalid SCIM Bearer |
| `403` | `FORBIDDEN` | Token missing the route scope |
| `404` | `NOT_FOUND` | Unknown tenant, user or group |
| `409` | `CONFLICT` | Duplicate `userName` |

Success Content-Type: `application/scim+json`.
