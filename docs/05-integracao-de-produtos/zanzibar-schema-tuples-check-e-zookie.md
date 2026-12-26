---
title: "Zanzibar: schema, tuplas, Check e Zookie"
slug: "zanzibar-schema-tuples-check-e-zookie"
sidebar_position: 4
category: "integracao-de-produtos"
order: 4
version: "1.1.0"
---

# Zanzibar: schema, tuplas, Check e Zookie

`bc-authz-zanzibar` publica schema DSL por tenant, grava tuplas e avalia Check. Ciclo no schema: `422 AUTHZ_SCHEMA_CYCLE`. Cada mutação devolve Zookie monotônico. Persistência: `authz.authorization_schemas`, `authz.tuples`, `authz.tuple_changelog`.

Teste de referência: `crates/bc-authz-zanzibar/tests/zanzibar_dag_and_zookie_tests.rs`. Protobuf gRPC: [docs/contracts/authz-v1.proto](../contracts/authz-v1.proto).

## Rotas REST

| Método | Path | Escopo |
| :--- | :--- | :--- |
| `PUT` | `/api/v1/tenants/{id}/authz/schema` | `iam:admin` ou `iam:authz:write` |
| `POST` | `/api/v1/tenants/{id}/authz/tuples:write` | `iam:admin` ou `iam:authz:write` |
| `POST` | `/api/v1/tenants/{id}/authz/check` | `iam:admin`, `iam:authz:write` ou `iam:authz:check` |
| `POST` | `/api/v1/tenants/{id}/authz/batch-check` | idem Check |
| `POST` | `/api/v1/tenants/{id}/authz/expand` | idem Check |
| `POST` | `/api/v1/tenants/{id}/authz/list-objects` | idem Check |

gRPC `:8461` acrescenta `LookupSubjects` e `IntrospectToken`. REST não expõe `LookupSubjects`.

## 1. Publicar schema

DSL de exemplo (4 namespaces), a mesma do teste:

```text
definition user {}

definition group {
  relation member: user | group#member
}

definition tenant {
  relation admin: user
}

definition folder {
  relation parent: folder
  relation owner: user
  relation blocked: user
  relation direct_viewer: user | group#member
  permission viewer = direct_viewer + owner + parent->viewer
  permission strict_editor = owner & direct_viewer
  permission safe_viewer = viewer - blocked
}
```

```bash
curl -fsS -X PUT "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/schema" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"schema_dsl\": $(jq -Rs . <<'DSL'
definition user {}

definition group {
  relation member: user | group#member
}

definition tenant {
  relation admin: user
}

definition folder {
  relation parent: folder
  relation owner: user
  relation blocked: user
  relation direct_viewer: user | group#member
  permission viewer = direct_viewer + owner + parent->viewer
  permission strict_editor = owner & direct_viewer
  permission safe_viewer = viewer - blocked
}
DSL
)}" | jq .
```

Resposta: `tenant_id`, `schema_version`, `namespaces_count`, `published_at`. Schema cíclico (`a#viewer -> b#viewer -> a#viewer`) devolve `422 AUTHZ_SCHEMA_CYCLE`.

## 2. Escrever tuplas

Formato: `object` = `<namespace>:<id>`, `relation`, `subject` = `<type>:<id>` ou `<type>:<id>#<relation>`.

```bash
WRITE="$(curl -fsS -D /tmp/zookie.hdr -X POST \
  "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/tuples:write" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "writes": [
      {"object": "folder:eng-specs", "relation": "owner", "subject": "user:<principal-uuid>"},
      {"object": "folder:eng-specs", "relation": "direct_viewer", "subject": "user:<principal-uuid>"}
    ],
    "deletes": []
  }')"
printf '%s\n' "${WRITE}" | jq .
ZOOKIE="$(printf '%s' "${WRITE}" | jq -r '.zookie')"
```

Resposta: `zookie`, `written_count`, `deleted_count`, `committed_at`. Header `x-authz-zookie` repete o valor.

Caveat opcional na tupla: `{"name": "lan_or_passkey", "params": {"cidrs": ["10.20.30.0/24"], "amr": "passkey"}}`. Outros caveats tipados no motor: `ip_cidr`, `time_window`, `amr_level`.

## 3. Check, batch, expand, list-objects

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"subject\": \"user:<principal-uuid>\",
    \"relation\": \"viewer\",
    \"object\": \"folder:eng-specs\",
    \"consistency\": {\"mode\": \"at_least_as_fresh\", \"zookie\": \"${ZOOKIE}\"},
    \"context\": {\"client_ip\": \"203.0.113.10\", \"amr\": [\"pwd\"]}
  }" | jq .
```

Check devolve `allowed`, `evaluated_zookie`, `resolution_path`, `visited_hops`, `latency_micros`.

Modos de consistência: `minimize_latency` (default se omitido), `fully_consistent`, `at_least_as_fresh` (exige `zookie`).

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/batch-check" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "consistency": {"mode": "fully_consistent"},
    "checks": [
      {"subject": "user:<uuid>", "relation": "viewer", "object": "folder:eng-specs"}
    ]
  }' | jq .

curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/expand" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"relation": "viewer", "object": "folder:eng-specs"}' | jq .

curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/authz/list-objects" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "subject": "user:<uuid>",
    "relation": "viewer",
    "object_type": "folder"
  }' | jq .
```

`list-objects` limita a 200 IDs no handler. `expand` ignora o campo `consistency` no handler atual.

## 4. gRPC

Serviço `sovereign.iam.authz.v1.AuthzService` em `:8461`. Contrato em `authz-v1.proto`. Com TLS desligado, o listener sobe sem TLS, igual ao REST.

## Limites do motor

- `max_depth = 10`
- `max_fanout_visited = 2048`
- Fast-path RBAC direto e ReBAC Bounded-BFS
- Zookie evita leitura obsoleta depois de mutação (New Enemy Problem)

## Conferir no banco

```sql
SELECT schema_version, namespaces_count, is_active
FROM authz.authorization_schemas
WHERE tenant_id = '<tenant-uuid>'
ORDER BY schema_version DESC;

SELECT object_type, object_id, relation, subject_type, subject_id, created_zookie
FROM authz.tuples
WHERE tenant_id = '<tenant-uuid>'
ORDER BY created_zookie DESC
LIMIT 20;
```

## Erros

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | subject/object malformado; `at_least_as_fresh` sem zookie |
| `401` | `UNAUTHORIZED` | sem auth |
| `403` | `FORBIDDEN` | sem escopo AuthZ |
| `422` | `AUTHZ_SCHEMA_CYCLE` | DSL cíclica |
