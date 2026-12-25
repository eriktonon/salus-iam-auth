---
title: "Zanzibar: schema, tuples, Check and Zookie"
slug: "zanzibar-schema-tuples-check-e-zookie"
sidebar_position: 4
category: "integracao-de-produtos"
order: 4
version: "1.0.0"
---

# Zanzibar: schema, tuples, Check and Zookie

`bc-authz-zanzibar` publishes a per-tenant schema DSL, writes tuples and evaluates Check. A cycle in the schema returns `422 AUTHZ_SCHEMA_CYCLE`. Each mutation returns a monotonic Zookie. Persistence: `authz.authorization_schemas`, `authz.tuples`, `authz.tuple_changelog`.

Reference test: `crates/bc-authz-zanzibar/tests/zanzibar_dag_and_zookie_tests.rs`. gRPC Protobuf: [docs/contracts/authz-v1.proto](../../contracts/authz-v1.proto).

## REST routes

| Method | Path | Scope |
| :--- | :--- | :--- |
| `PUT` | `/api/v1/tenants/{id}/authz/schema` | `iam:admin` or `iam:authz:write` |
| `POST` | `/api/v1/tenants/{id}/authz/tuples:write` | `iam:admin` or `iam:authz:write` |
| `POST` | `/api/v1/tenants/{id}/authz/check` | `iam:admin`, `iam:authz:write` or `iam:authz:check` |
| `POST` | `/api/v1/tenants/{id}/authz/batch-check` | same as Check |
| `POST` | `/api/v1/tenants/{id}/authz/expand` | same as Check |
| `POST` | `/api/v1/tenants/{id}/authz/list-objects` | same as Check |

gRPC `:8461` adds `LookupSubjects` and `IntrospectToken`. REST does not expose `LookupSubjects`.

## 1. Publish schema

Example DSL (4 namespaces), the same as the test:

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

Response: `tenant_id`, `schema_version`, `namespaces_count`, `published_at`. A cyclic schema (`a#viewer -> b#viewer -> a#viewer`) returns `422 AUTHZ_SCHEMA_CYCLE`.

## 2. Write tuples

Format: `object` = `<namespace>:<id>`, `relation`, `subject` = `<type>:<id>` or `<type>:<id>#<relation>`.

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

Response: `zookie`, `written_count`, `deleted_count`, `committed_at`. Header `x-authz-zookie` repeats the value.

Optional tuple caveat: `{"name": "lan_or_passkey", "params": {"cidrs": ["10.20.30.0/24"], "amr": "passkey"}}`. Other typed caveats in the engine: `ip_cidr`, `time_window`, `amr_level`.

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

Check returns `allowed`, `evaluated_zookie`, `resolution_path`, `visited_hops`, `latency_micros`.

Consistency modes: `minimize_latency` (default if omitted), `fully_consistent`, `at_least_as_fresh` (requires `zookie`).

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

`list-objects` caps at 200 IDs in the handler. `expand` ignores the `consistency` field in the current handler.

## 4. gRPC

Service `sovereign.iam.authz.v1.AuthzService` on `:8461`. Contract in `authz-v1.proto`. With TLS off, the listener starts without TLS, same as REST.

## Engine limits

- `max_depth = 10`
- `max_fanout_visited = 2048`
- Direct RBAC fast-path and Bounded-BFS ReBAC
- Zookie avoids a stale read after mutation (New Enemy Problem)

## Check the database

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

## Errors

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | malformed subject/object; `at_least_as_fresh` without zookie |
| `401` | `UNAUTHORIZED` | no auth |
| `403` | `FORBIDDEN` | missing AuthZ scope |
| `422` | `AUTHZ_SCHEMA_CYCLE` | cyclic DSL |
