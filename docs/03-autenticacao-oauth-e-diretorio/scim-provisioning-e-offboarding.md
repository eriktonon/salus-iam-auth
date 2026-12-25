---
title: "SCIM 2.0: provisionamento e offboarding"
slug: "scim-provisioning-e-offboarding"
sidebar_position: 5
category: "autenticacao-oauth-e-diretorio"
order: 5
version: "1.0.0"
---

# SCIM 2.0: provisionamento e offboarding

SCIM 2.0 provisiona e desliga principals e grupos do tenant. O token SCIM nasce em `POST /api/v1/tenants/{id}/scim/tokens` e vale 90 dias. As rotas `/t/{slug}/scim/v2/*` exigem `Authorization: Bearer` com esse token e o escopo `scim:users:write` ou `scim:groups:write`.

Offboarding de emergência está no [runbook](../runbook-sre.md), seção 5. Diretório admin sem SCIM: [diretorio-usuarios-admin](diretorio-usuarios-admin.md).

## Emitir token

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

Resposta `201`: `id`, `raw_bearer_token`, `expires_at`. O bearer em claro sai uma vez. Grave no cofre. Escopo da rota de emissão: `iam:admin` ou `iam:tenants:write`.

## Users

```bash
# Listar (página fixa 1, 50 no handler atual)
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/scim/v2/Users" \
  -H "Authorization: Bearer ${SCIM_TOKEN}" \
  -H "Accept: application/scim+json" | jq .

# Criar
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

`PATCH` e `DELETE`:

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

`PATCH` com `active=false` desliga o principal, revoga sessões Phantom e refresh tokens e grava `iam.principal.offboarded.v1` no outbox. `DELETE` devolve `204`.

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

Não há `PATCH` de Group no router atual. Recrie ou use o IdP para o ciclo completo de membros.

## Conferir offboarding

```sql
SELECT
  (SELECT status FROM authn.principals WHERE tenant_id = '<tenant>' AND id = '<principal>') AS principal_status,
  (SELECT COUNT(*) FROM authn.sessions WHERE tenant_id = '<tenant>' AND principal_id = '<principal>' AND revoked_at IS NULL) AS active_phantom_sessions,
  (SELECT COUNT(*) FROM authn.refresh_tokens WHERE tenant_id = '<tenant>' AND principal_id = '<principal>' AND revoked_at IS NULL AND consumed_at IS NULL) AS active_refresh_tokens,
  (SELECT COUNT(*) FROM kernel.outbox_events WHERE tenant_id = '<tenant>' AND event_type = 'iam.principal.offboarded.v1') AS outbox_offboard_events;
```

Esperado depois de `active=false`: principal `offboarded`, zero sessões ativas, zero refresh ativos, pelo menos um evento de outbox.

```sql
SELECT id, name, expires_at FROM federation.scim_tokens
WHERE tenant_id = '<tenant>'
ORDER BY created_at DESC;
```

O token em claro não fica no banco. Só o hash.

## Erros

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Bearer SCIM ausente ou inválido |
| `403` | `FORBIDDEN` | Token sem o escopo da rota |
| `404` | `NOT_FOUND` | Tenant, user ou group inexistente |
| `409` | `CONFLICT` | `userName` duplicado |

Content-Type de sucesso: `application/scim+json`.
