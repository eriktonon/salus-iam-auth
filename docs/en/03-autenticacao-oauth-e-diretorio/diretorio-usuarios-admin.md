---
title: "Admin user directory"
slug: "diretorio-usuarios-admin"
sidebar_position: 4
category: "autenticacao-oauth-e-diretorio"
order: 4
version: "1.1.0"
---

# Admin user directory

The tenant directory API lives at `/api/v1/tenants/{tenant_id}/users`. Operators create, list, update and remove principals without SCIM. Corporate IdP offboarding uses SCIM: [SCIM 2.0: provisioning and offboarding](scim-provisioning-e-offboarding.md).

Accepted roles: `admin`, `operator`, `viewer`. Default permissions include `iam:admin` on admin and `wally:*` scopes used by Wally West. Code: `bins/iam-server/src/handlers/users_admin.rs` and `users_admin_roles.rs`.

## Routes and scopes

| Method | Path | Scope |
| :--- | :--- | :--- |
| `GET` | `/api/v1/tenants/{id}/users` | `iam:admin`, `iam:users:read` or `iam:tenants:read` |
| `POST` | `/api/v1/tenants/{id}/users` | `iam:admin` or `iam:users:write` |
| `PATCH` | `/api/v1/tenants/{id}/users/{principal_id}` | `iam:admin` or `iam:users:write` |
| `DELETE` | `/api/v1/tenants/{id}/users/{principal_id}` | `iam:admin` or `iam:users:write` |

Pagination: query `page` and `limit` (`PaginationQuery`). Response: `{ data, total, page, limit }`.

Each item carries `principal_id`, `email`, `display_name`, `status`, `mfa_totp_enabled`, `role`, `permissions`, `created_at`. Role and permissions come from Zanzibar tuples of subject `user:{principal_id}`.

## List

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/users?page=1&limit=50" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq .
```

## Create

Omitted `role` becomes `viewer`. Omitted `permissions` uses the role default.

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/users" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "bruno@example.internal",
    "display_name": "Bruno",
    "password": "correct-horse-battery",
    "role": "operator"
  }' | jq .
```

Success: `201`. The handler registers the principal (Argon2id) and writes role tuples. Audit event: `tenant.user.created`.

Password is still subject to 12..128 characters on the internal registration path.

## Update

```bash
curl -fsS -X PATCH \
  "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "display_name": "Bruno Operations",
    "role": "viewer",
    "status": "active"
  }' | jq .
```

Optional fields: `display_name`, `password`, `status`, `role`, `permissions`. Status goes through `PrincipalStatus::parse`. `status=offboarded` revokes the principal sessions and refresh tokens.

An admin cannot lock, offboard or downgrade their own active account. That attempt returns `422`.

## Delete

```bash
curl -fsS -X DELETE \
  "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq .
```

The handler marks the principal `offboarded`, revokes sessions and refresh tokens, purges the principal Zanzibar tuples and returns `{"deleted": true, "principal_id": "..."}`. Event: `tenant.user.offboarded`. The authenticated admin cannot delete their own account (`422`). For offboarding from a corporate IdP, prefer SCIM `active=false`.

## Check

```sql
SELECT id, email, status FROM authn.principals
WHERE tenant_id = '<tenant-uuid>'
ORDER BY created_at;
```

```sql
SELECT object_type, object_id, relation, subject_type, subject_id
FROM authz.tuples
WHERE tenant_id = '<tenant-uuid>' AND subject_id = '<principal-uuid>';
```

## Errors

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | Role outside `admin\|operator\|viewer` |
| `401` | `UNAUTHORIZED` | No Bearer/session |
| `403` | `FORBIDDEN` | Missing directory scope |
| `404` | `NOT_FOUND` | Unknown tenant or principal |
| `409` | `CONFLICT` | Email already exists in the tenant |
| `422` | `UNPROCESSABLE` | Authenticated admin self-downgrade or self-delete |

Default roles are in the handler code. Product Zanzibar schema: [Zanzibar: schema, tuples, Check and Zookie](../05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md).
