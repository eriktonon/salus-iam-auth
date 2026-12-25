---
title: "Diretório de usuários admin"
slug: "diretorio-usuarios-admin"
sidebar_position: 4
category: "autenticacao-oauth-e-diretorio"
order: 4
version: "1.0.0"
---

# Diretório de usuários admin

A API de diretório do tenant vive em `/api/v1/tenants/{tenant_id}/users`. Serve para o operador criar, listar, alterar e remover principals sem SCIM. Offboarding corporativo via IdP usa SCIM: [scim-provisioning-e-offboarding](scim-provisioning-e-offboarding.md).

Papéis aceitos: `admin`, `operator`, `viewer`. Permissões default incluem escopos `iam:admin` no admin e escopos `wally:*` usados pelo Wally West. Código: `bins/iam-server/src/handlers/users_admin.rs` e `users_admin_roles.rs`.

## Rotas e escopos

| Método | Path | Escopo |
| :--- | :--- | :--- |
| `GET` | `/api/v1/tenants/{id}/users` | `iam:admin`, `iam:users:read` ou `iam:tenants:read` |
| `POST` | `/api/v1/tenants/{id}/users` | `iam:admin` ou `iam:users:write` |
| `PATCH` | `/api/v1/tenants/{id}/users/{principal_id}` | `iam:admin` ou `iam:users:write` |
| `DELETE` | `/api/v1/tenants/{id}/users/{principal_id}` | `iam:admin` ou `iam:users:write` |

Paginação: query `page` e `limit` (`PaginationQuery`). Resposta: `{ data, total, page, limit }`.

Cada item traz `principal_id`, `email`, `display_name`, `status`, `mfa_totp_enabled`, `role`, `permissions`, `created_at`. Role e permissions saem das tuplas Zanzibar do subject `user:{principal_id}`.

## Listar

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/users?page=1&limit=50" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq .
```

## Criar

`role` omitido vira `viewer`. `permissions` omitido usa o default do papel.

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

Sucesso: `201`. O handler registra o principal (Argon2id) e grava tuplas de papel. Evento de auditoria: `tenant.user.created`.

Senha continua sujeita a 12..128 caracteres no fluxo de registro interno.

## Atualizar

```bash
curl -fsS -X PATCH \
  "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "display_name": "Bruno Operações",
    "role": "viewer",
    "status": "active"
  }' | jq .
```

Campos opcionais: `display_name`, `password`, `status`, `role`, `permissions`. Status passa por `PrincipalStatus::parse`. `status=offboarded` revoga sessões e refresh do principal.

Um admin não pode bloquear, offboardar ou rebaixar a própria conta ativa. Essa tentativa devolve `422`.

## Remover

```bash
curl -fsS -X DELETE \
  "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq .
```

O handler marca o principal `offboarded`, revoga sessões e refresh, apaga tuplas Zanzibar do principal e devolve `{"deleted": true, "principal_id": "..."}`. Evento: `tenant.user.offboarded`. O admin autenticado não pode apagar a própria conta (`422`). Para offboarding vindo de IdP corporativo, prefira SCIM `active=false`.

## Conferir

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

## Erros

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | Role fora de `admin\|operator\|viewer` |
| `401` | `UNAUTHORIZED` | Sem Bearer/sessão |
| `403` | `FORBIDDEN` | Sem escopo de diretório |
| `404` | `NOT_FOUND` | Tenant ou principal inexistente |
| `409` | `CONFLICT` | E-mail já existe no tenant |
| `422` | `UNPROCESSABLE` | Auto-rebaixamento do admin autenticado |

Papéis default estão no código do handler. Schema Zanzibar do produto: [zanzibar-schema-tuples-check-e-zookie](../05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md).
