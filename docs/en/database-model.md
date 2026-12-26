# Data Model, ER Diagram & PostgreSQL 16 Tuning Guide: Salus IAM Auth v1

> **Last updated:** 2026-12-26  
> **Status:** `v1.1.0` (Aligned with [SPEC.md](../../SPEC.md), [ARCHITECTURE-SPINE.md](../../ARCHITECTURE-SPINE.md) `AD-02`..`AD-14` and [sovereign-iam-api-contract.md](contracts/sovereign-iam-api-contract.md))  
> **Engine & Transport:** Dedicated PostgreSQL 16 on port **`:8469`**, `scram-sha-256` over **TLS 1.3 `X25519MLKEM768`** (`rustls >= 0.23.46` + `aws-lc-rs`)

---

## 1. Multi-Schema Isolation Architecture (`AD-03`) and Connection Budget

The **Salus IAM Auth** database (runtime `sovereign-iam`) adopts physical-logical isolation across **7 PostgreSQL 16 schemas** mapped `1:1` to the Cargo Workspace modules, containing **27 tables** in total (`V1..V9`) + least-privilege roles (`V8`):

| Migration | SQL Schema | Owning Crate | Tables (`27` total) | Isolation Rule (`AD-03`) |
|---|---|---|---|---|
| `V1__kernel_outbox_and_inbox.sql` | `kernel` | `crates/kernel-outbox` | `outbox_events`, `dlq_events`, `inbox_dedup` | Zero external FK; `FOR UPDATE SKIP LOCKED` queue. |
| `V2__tenants_and_signing_keys.sql` | `tenants` | `crates/bc-tenants` | `tenants`, `client_apps`, `signing_keys` | Private keys sealed via PQC Envelope + per-tenant AAD. |
| `V3__defense_nonces_and_attestations.sql` | `defense` | `crates/bc-bot-defense` | `consumed_nonces`, `client_device_keys`, `risk_policies` | `O(1)` single-use JTI replay ledger; zero pool hold on Tier 2 I/O. |
| `V4__authn_principals_passkeys_oauth2.sql` | `authn` | `crates/bc-authn-oidc` | `principals`, `passkey_credentials`, `sessions`, `par_requests`, `authorization_codes`, `refresh_tokens`, `revoked_hybrid_jtis` | Composite FKs `(tenant_id, id)` intra-schema; zero tokens in cleartext. |
| `V5__federation_idps_and_scim.sql` | `federation` | `crates/bc-federation-scim` | `identity_providers`, `linked_identities`, `scim_tokens`, `scim_groups`, `scim_group_members` | Mandatory `CHECK (auto_merge_by_email = FALSE)`; Vault refs only. |
| `V6__authz_zanzibar_schemas_and_tuples.sql` | `authz` | `crates/bc-authz-zanzibar` | `authorization_schemas`, `tuples`, `tuple_changelog` | Covering `INCLUDE` indexes for `< 2 ms` ReBAC + `zookie BIGSERIAL`. |
| `V7__audit_worm_hash_chain.sql` | `audit` | `crates/bc-audit-worm` | `events`, `worm_anchors` | WORM triggers `audit.prevent_worm_mutation()` blocking `UPDATE`/`DELETE`/`TRUNCATE`. |
| `V8__least_privilege_db_roles.sql` | *(global roles)* | *(PG16 infra)* | `sovereign_iam_server_role`, `sovereign_iam_worker_role`, `sovereign_iam_auditor_ro_role` | `NOLOGIN NOSUPERUSER` roles with deterministic timeouts and append-only WORM permission. |
| `V9__auth2027_dpop_xwing_and_consent.sql` | `authn` / `tenants` | `crates/bc-authn-oidc` + `bc-tenants` | `oidc_consents` (+ `require_dpop`, `first_party_skip_consent`, `dpop_jkt`, `totp_last_used_step`, Auth 2027 suites) | Zero cross-schema FK (`AD-03`, `AD-11..AD-14`). |

### Applied Structural Invariants
1. **Zero Cross-Schema Foreign Keys or JOINs (`AD-03`):** References across distinct Bounded Contexts (`tenant_id`, `principal_id` in `federation`/`defense`/`authz`/`audit`) use `UUID NOT NULL` validated at the application/composition layer, guaranteeing full evolution independence and absence of cross-lock contention.
2. **Intra-Schema Multi-Tenant Integrity via Composite FK:** Within schemas with internal hierarchies (`authn`, `federation`, `audit`), parent tables expose `UNIQUE (tenant_id, id)` (or `(tenant_id, chain_seq)`) and every child FK references `(tenant_id, parent_id)`, making it impossible for a `Tenant B` record to point at a `Tenant A` entity.
3. **Deterministic Connection Budget:** `sovereign-iam-db` operates with `max_connections = 60`, consumed by `iam-server` (`max_connections = 20`), `iam-worker` (`max_connections = 8`) and a reserved margin of `32` connections for maintenance and backups (`scripts/db-backup.sh`). No transaction remains open during external HTTP, LDAPS or Vault calls.

---

## 2. Entity-Relationship Diagram (Mermaid ER: 7 Schemas / 26 Tables)

> **Notation:** Solid lines represent **physical intra-schema Foreign Keys**. Cross-references between Bounded Contexts (`tenant_id`, `principal_id`) operate by `UUID` contract without a cross-schema FK per `AD-03`.

```mermaid
erDiagram
    %% Schema 1: kernel
    kernel__outbox_events ||--o| kernel__dlq_events : "quarantined_as"

    %% Schema 2: tenants
    tenants__tenants ||--o{ tenants__client_apps : "registers"
    tenants__tenants ||--o{ tenants__signing_keys : "rotates"

    %% Schema 4: authn
    authn__principals ||--o{ authn__passkey_credentials : "enrolls"
    authn__principals ||--o{ authn__sessions : "authenticates"
    authn__principals ||--o{ authn__authorization_codes : "authorizes"
    authn__sessions ||--o{ authn__authorization_codes : "binds_session"
    authn__principals ||--o{ authn__refresh_tokens : "owns_family"
    authn__sessions ||--o{ authn__refresh_tokens : "ties_phantom"
    authn__refresh_tokens ||--o| authn__refresh_tokens : "rotates_from"

    %% Schema 5: federation
    federation__identity_providers ||--o{ federation__linked_identities : "asserts_subject"
    federation__identity_providers ||--o{ federation__scim_tokens : "scopes_scim"
    federation__identity_providers ||--o{ federation__scim_groups : "syncs_groups"
    federation__scim_groups ||--o{ federation__scim_group_members : "contains_member"
    federation__linked_identities ||--o{ federation__scim_group_members : "maps_identity"

    %% Schema 7: audit
    audit__events ||--o| audit__worm_anchors : "anchors_range"

    kernel__outbox_events {
        uuid id PK
        uuid tenant_id
        text spec_version
        text event_type
        text event_source
        jsonb payload
        uuid correlation_id
        bigint zookie
        text status
        integer attempt_count
        timestamptz next_attempt_at
        timestamptz created_at
        timestamptz updated_at
    }

    kernel__dlq_events {
        uuid id PK
        uuid outbox_event_id FK
        uuid tenant_id
        text event_type
        jsonb payload
        text failure_reason
        integer total_attempts
        text resolution_status
        timestamptz created_at
        timestamptz updated_at
    }

    kernel__inbox_dedup {
        uuid id PK
        uuid tenant_id
        text consumer_name UK
        text idempotency_key UK
        text request_payload_sha256
        smallint response_status_code
        timestamptz expires_at
        timestamptz created_at
        timestamptz updated_at
    }

    tenants__tenants {
        uuid id PK
        text slug UK
        text org_name
        text display_name
        text status
        boolean is_root_tenant
        integer session_ttl_seconds
        text mfa_policy
        text bot_defense_mode
        timestamptz created_at
        timestamptz updated_at
    }

    tenants__client_apps {
        uuid id PK
        uuid tenant_id FK
        text client_id UK
        text name
        text app_kind
        boolean pkce_required
        text pkce_challenge_method
        text_array allowed_grant_types
        text_array allowed_scopes
        timestamptz created_at
        timestamptz updated_at
    }

    tenants__signing_keys {
        uuid id PK
        uuid tenant_id FK
        text kid UK
        text key_purpose
        text suite_id
        text status
        jsonb public_jwk_pqc
        text vault_kek_ref
        bytea kem_encapsulated_key
        bytea encrypted_private_material
        timestamptz not_before
        timestamptz expires_at
    }

    defense__consumed_nonces {
        uuid id PK
        uuid tenant_id
        text nonce_jti_sha256 UK
        text nonce_kind
        text protected_action
        boolean tls_pqc_negotiated
        timestamptz consumed_at
        timestamptz expires_at
    }

    defense__client_device_keys {
        uuid id PK
        uuid tenant_id
        uuid principal_id
        text key_id UK
        text attestation_kind
        text suite_id
        text public_key_thumbprint_sha256 UK
        text status
        timestamptz created_at
        timestamptz updated_at
    }

    defense__risk_policies {
        uuid id PK
        uuid tenant_id UK
        text defense_mode
        integer tier0_ip_rps_limit
        smallint tier1_elevation_score
        smallint tier2_elevation_score
        smallint attestation_ttl_seconds
        text external_verifier_kind
        text wan_outage_fallback
        timestamptz updated_at
    }

    authn__principals {
        uuid id PK
        uuid tenant_id
        text principal_kind
        text email_normalized UK
        text display_name
        text password_argon2id_hash
        boolean mfa_totp_enabled
        text status
        timestamptz tokens_valid_after
        timestamptz created_at
        timestamptz updated_at
    }

    authn__passkey_credentials {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        bytea credential_id UK
        bytea public_key_cose
        bigint sign_count
        text rp_id
        text status
        timestamptz created_at
        timestamptz updated_at
    }

    authn__sessions {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        text token_sha256 UK
        text_array amr
        text transport_pqc_suite
        timestamptz expires_at
        timestamptz revoked_at
    }

    authn__par_requests {
        uuid id PK
        uuid tenant_id
        text client_id
        text request_uri UK
        text code_challenge_s256
        text code_challenge_method
        timestamptz consumed_at
        timestamptz expires_at
    }

    authn__authorization_codes {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        uuid session_id FK
        text code_sha256 UK
        text code_challenge_s256
        timestamptz consumed_at
        timestamptz expires_at
    }

    authn__refresh_tokens {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        uuid session_id FK
        uuid family_id
        uuid parent_token_id FK
        text token_sha256 UK
        timestamptz consumed_at
        timestamptz revoked_at
        timestamptz expires_at
    }

    authn__revoked_hybrid_jtis {
        uuid id PK
        uuid tenant_id
        uuid jti UK
        uuid principal_id
        text token_format
        timestamptz revoked_at
        timestamptz expires_at
    }

    federation__identity_providers {
        uuid id PK
        uuid tenant_id
        text provider_kind
        text name UK
        boolean enabled
        text immutable_subject_claim
        boolean auto_merge_by_email
        text secret_vault_ref
        timestamptz created_at
        timestamptz updated_at
    }

    federation__linked_identities {
        uuid id PK
        uuid tenant_id FK
        uuid idp_id FK
        uuid principal_id
        text issuer UK
        text immutable_sub UK
        text scim_external_id
        boolean active
        timestamptz updated_at
    }

    federation__scim_tokens {
        uuid id PK
        uuid tenant_id FK
        uuid idp_id FK
        text token_sha256 UK
        text status
        timestamptz expires_at
    }

    federation__scim_groups {
        uuid id PK
        uuid tenant_id FK
        uuid idp_id FK
        text external_id
        text display_name UK
        boolean active
    }

    federation__scim_group_members {
        uuid id PK
        uuid tenant_id FK
        uuid scim_group_id FK
        uuid principal_id
        uuid linked_identity_id FK
    }

    authz__authorization_schemas {
        uuid id PK
        uuid tenant_id
        integer schema_version UK
        text dsl_source
        jsonb compiled_ir
        boolean is_active
        timestamptz created_at
    }

    authz__tuples {
        uuid id PK
        uuid tenant_id
        text object_type
        text object_id
        text relation
        text subject_type
        text subject_id
        text subject_relation
        text caveat_name
        jsonb caveat_context
        bigint created_zookie
    }

    authz__tuple_changelog {
        bigserial zookie PK
        uuid tenant_id
        text operation
        text object_type
        text object_id
        text relation
        text subject_type
        text subject_id
        timestamptz committed_at
    }

    audit__events {
        uuid id PK
        uuid tenant_id
        bigint chain_seq UK
        text event_category
        text event_action
        text outcome
        text prev_event_hash
        text event_sha3_256 UK
        timestamptz occurred_at
    }

    audit__worm_anchors {
        uuid id PK
        uuid tenant_id FK
        bigint first_seq FK
        bigint last_seq FK
        integer event_count
        text merkle_root_sha3_256
        bytea ed25519_sig
        bytea mldsa65_sig
        bytea slh_dsa_shake_128f_sig
        timestamptz anchored_at
    }
```

---

## 3. Entity Description by Bounded Context

### 3.1. Schema `kernel` ([V1__kernel_outbox_and_inbox.sql](../../migrations/V1__kernel_outbox_and_inbox.sql))
- **`kernel.outbox_events`**: `CloudEvents v1.0` envelope written in the same ACID transaction as the domain mutation (`iam.principal.offboarded.v1`, `iam.authz.tuples_mutated.v1`, `iam.keys.rotated.v1`). Drained concurrently by `iam-worker` via `FOR UPDATE SKIP LOCKED`.
- **`kernel.dlq_events`**: Auditable quarantine with FK `fk_dlq_events_outbox_event` (`ON DELETE RESTRICT`) for deliveries that exhausted `max_attempts`.
- **`kernel.inbox_dedup`**: Idempotent deduplication table by `(tenant_id, consumer_name, idempotency_key)` for event consumers and REST mutations with the `Idempotency-Key` header.

### 3.2. Schema `tenants` ([V2__tenants_and_signing_keys.sql](../../migrations/V2__tenants_and_signing_keys.sql))
- **`tenants.tenants`**: Isolated realm configuration, MFA/lockout policies, session/token TTLs and `BotDefensePort` mode. Partial unique index `uq_tenants_single_root` guarantees atomic idempotency on `POST /api/v1/bootstrap`.
- **`tenants.client_apps`**: OIDC Relying Parties, public SPAs and S2S PQC clients. Blocks `Implicit` and `ROPC` at the database (`chk_client_apps_grant_types_oauth21_strict`) and requires `pkce_required = TRUE` + `S256`.
- **`tenants.signing_keys`**: Lifecycle `next -> active -> retiring -> revoked` of composite keys `Ed25519 + ML-DSA-65` and `SLH-DSA-SHAKE-128f`. Stores precomputed public JWKs and private material encrypted by hybrid envelope `X25519 + ML-KEM-768/1024 + AES-256-GCM` bound to the canonical AAD `tenant_id || key_purpose || kid`.

### 3.3. Schema `defense` ([V3__defense_nonces_and_attestations.sql](../../migrations/V3__defense_nonces_and_attestations.sql))
- **`defense.consumed_nonces`**: Single-use ledger (`UNIQUE (tenant_id, nonce_jti_sha256)`) with short TTL (`<= 15 min`, tickets `<= 120 s`) preventing replay attacks in `O(1)`.
- **`defense.client_device_keys`**: Public keys of devices/agents (`Ed25519 + ML-DSA-65`) and `RFC 9578 Privacy Pass` issuers for Tier 1 attestation that is 100% offline on the LAN and accessible (WCAG 2.1 AA).
- **`defense.risk_policies`**: Per-tenant risk thresholds, Tier 0 rate-budgets and Circuit Breaker parameters of the external Tier 2 verifier (`external_timeout_ms <= 1500`).

### 3.4. Schema `authn` ([V4__authn_principals_passkeys_oauth2.sql](../../migrations/V4__authn_principals_passkeys_oauth2.sql))
- **`authn.principals`**: Human identities, service accounts and agents with PHC hash `$argon2id$`, MFA/lockout state and `tokens_valid_after` watermark for instant cut on offboarding.
- **`authn.passkey_credentials`**: FIDO2/WebAuthn COSE public keys and `sign_count` counter (`u32` in `BIGINT`) against cloned authenticators.
- **`authn.sessions`**: Opaque **256-bit Phantom** sessions (`~135 B` in cookie `sovereign_iam_sid`), persisting exclusively `token_sha256` (`AD-04`).
- **`authn.par_requests` & `authn.authorization_codes`**: Ephemeral OAuth 2.1 state (`TTL <= 5 min`, default `60 s`) with mandatory `code_challenge_method = 'S256'`.
- **`authn.refresh_tokens`**: Single-use rotation tree tracked by `family_id` and `consumed_at`; any re-presentation of an already consumed token triggers atomic revocation of the entire family and the associated Phantom session (`AD-06`).
- **`authn.revoked_hybrid_jtis`**: Short-TTL denylist (`<= 900 s`) for explicit RFC 7009 revocation and SCIM offboarding of `Ed25519 + ML-DSA-65` and `EdDSA` tokens.

### 3.5. Schema `federation` ([V5__federation_idps_and_scim.sql](../../migrations/V5__federation_idps_and_scim.sql))
- **`federation.identity_providers`**: Entra ID (`oid`), AD LDAPS `:636` (`objectGUID`), GitHub (`id`), Google Workspace (`sub` + mandatory `hosted_domain`) and Generic OIDC connectors. Prevents Account Takeover by email collision via `CHECK (auto_merge_by_email = FALSE)`.
- **`federation.linked_identities`**: Canonical immutable binding `UNIQUE (tenant_id, idp_id, issuer, immutable_sub)`.
- **`federation.scim_tokens`, `scim_groups`, `scim_group_members`**: Corporate SCIM 2.0 provisioning RFC 7643/7644.

### 3.6. Schema `authz` ([V6__authz_zanzibar_schemas_and_tuples.sql](../../migrations/V6__authz_zanzibar_schemas_and_tuples.sql))
- **`authz.authorization_schemas`**: Authorization DSL versions compiled into acyclic JSONB IR (`uq_authorization_schemas_one_active` guarantees 1 active schema per tenant).
- **`authz.tuples`**: Zanzibar tuples `(tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)` with ABAC Caveat support (`caveat_name`, `caveat_context JSONB`) and `subject_relation DEFAULT ''` (eliminating `NULL` ambiguity in B-tree indexes).
- **`authz.tuple_changelog`**: Monotonic log `zookie BIGSERIAL PRIMARY KEY` recording `INSERT`/`DELETE` deltas for causal consistency `at_least_as_fresh` (eliminates the *New Enemy Problem*).

### 3.7. Schema `audit` ([V7__audit_worm_hash_chain.sql](../../migrations/V7__audit_worm_hash_chain.sql)) and Roles ([V8__least_privilege_db_roles.sql](../../migrations/V8__least_privilege_db_roles.sql))
- **`audit.events`**: Append-only WORM ledger cryptographically chained by `(tenant_id, chain_seq)` and `prev_event_hash -> event_sha3_256` (genesis `repeat('0', 64)` at `chain_seq = 1`).
- **`audit.worm_anchors`**: Merkle `SHA3-256` receipts per range `[first_seq, last_seq]` signed with `Ed25519` (`64 B`) + `ML-DSA-65` (`3,309 B`) and anchored asynchronously with **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (`17,088 B`). Both tables have `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers executing `audit.prevent_worm_mutation()`.
- **Least-Privilege Roles (`V8`)**: Provisions `sovereign_iam_server_role`, `sovereign_iam_worker_role` and `sovereign_iam_auditor_ro_role` without destructive write privilege on `audit.*`.

---

## 4. Critical Parameterized DQLs (`sqlx`) & `EXPLAIN (ANALYZE, BUFFERS)` Plans

### 4.1. Concurrent Outbox Dequeue (`FOR UPDATE SKIP LOCKED` — `AD-09`)
```sql
-- Executed by iam-worker (pool <= 8) without blocking iam-server
EXPLAIN (ANALYZE, BUFFERS)
WITH claimed AS (
    SELECT id
    FROM kernel.outbox_events
    WHERE status = 'pending'
      AND next_attempt_at <= NOW()
    ORDER BY next_attempt_at ASC, created_at ASC
    LIMIT 32
    FOR UPDATE SKIP LOCKED
)
UPDATE kernel.outbox_events o
SET status = 'processing',
    locked_by = $1,
    locked_at = NOW(),
    attempt_count = o.attempt_count + 1
FROM claimed c
WHERE o.id = c.id
RETURNING o.id, o.tenant_id, o.event_type, o.event_source, o.payload, o.correlation_id, o.traceparent, o.zookie;

-- Expected PostgreSQL 16 Plan:
-- Update on outbox_events o  (cost=1.58..42.10 rows=32 width=...) (actual time=0.19..0.34 ms rows=32 loops=1)
--   Buffers: shared hit=98 dirtied=12
--   CTE claimed
--     -> Limit  (cost=0.28..1.58 rows=32 width=22) (actual time=0.05..0.09 ms rows=32 loops=1)
--          -> LockRows  (actual time=0.05..0.08 ms rows=32 loops=1)
--               -> Index Scan using idx_outbox_events_pending_dispatch on outbox_events
--                     Index Cond: (next_attempt_at <= now())
```
- **Rationale:** Because `published` events represent >99.9% of history, the partial index `WHERE status = 'pending'` keeps the active B-tree to only dozens of pages in RAM (`shared hit`, zero `Seq Scan` over history).

### 4.2. Atomic `O(1)` Prevention of Nonce/JTI Replay (`BotDefensePort` — `AD-05`)
```sql
-- 1 atomic round-trip: if 0 rows are returned, the JTI was already consumed (409 NONCE_REPLAY_DETECTED)
EXPLAIN (ANALYZE, BUFFERS)
INSERT INTO defense.consumed_nonces (
    tenant_id, nonce_jti_sha256, nonce_kind, protected_action, client_ip_hash, tls_pqc_negotiated, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, NOW() + ($7::smallint * INTERVAL '1 second'))
ON CONFLICT ON CONSTRAINT uq_consumed_nonces_tenant_jti DO NOTHING
RETURNING id;

-- Expected PostgreSQL 16 Plan:
-- Insert on consumed_nonces  (cost=0.00..0.02 rows=1 width=16) (actual time=0.06..0.06 ms rows=1 loops=1)
--   Conflict Resolution: NOTHING
--   Conflict Arbiter Indexes: uq_consumed_nonces_tenant_jti
--   Buffers: shared hit=4 dirtied=2
```

### 4.3. `O(1)` Introspection of Phantom `256-bit` Session (`Index Only Scan` — `AD-04`)
```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT s.id, s.tenant_id, s.principal_id, s.amr, s.scopes, s.transport_pqc_suite, s.expires_at
FROM authn.sessions s
WHERE s.token_sha256 = $1
  AND s.revoked_at IS NULL
  AND s.expires_at > NOW();

-- Expected PostgreSQL 16 Plan:
-- Index Only Scan using idx_sessions_active_token_covering on sessions s
--   (cost=0.29..1.41 rows=1 width=148) (actual time=0.04..0.04 ms rows=1 loops=1)
--   Index Cond: (token_sha256 = $1)
--   Filter: (expires_at > now())
--   Heap Fetches: 0
--   Buffers: shared hit=3
```

### 4.4. Zanzibar `Check` Fast-Path RBAC `O(1)` & Bounded-BFS Hop (`< 2 ms p95` — `AD-08`)
```sql
-- A) Direct RBAC Fast-Path (< 0.25 ms): tenant:<id>#role_<name>@user:<uid>
EXPLAIN (ANALYZE, BUFFERS)
SELECT caveat_name, caveat_context, created_zookie
FROM authz.tuples
WHERE tenant_id = $1
  AND object_type = 'tenant'
  AND subject_type = 'user'
  AND subject_relation = ''
  AND subject_id = $2
  AND relation = $3
  AND (expires_at IS NULL OR expires_at > NOW());

-- Expected Plan: Index Only Scan using idx_tuples_rbac_direct_fast_path (Heap Fetches: 0, ~0.03 ms)

-- B) ReBAC Bounded-BFS Hop (Object -> Relation -> Direct & Userset Subjects)
EXPLAIN (ANALYZE, BUFFERS)
SELECT subject_type, subject_id, subject_relation, caveat_name, caveat_context, created_zookie
FROM authz.tuples
WHERE tenant_id = $1
  AND object_type = $2
  AND object_id = $3
  AND relation = $4
  AND (expires_at IS NULL OR expires_at > NOW());

-- Expected Plan: Index Only Scan using idx_tuples_forward_check_covering (Heap Fetches: 0, ~0.08 ms/hop)
```

### 4.5. Zero-UPDATE Discovery of Unanchored Events for `SLH-DSA` (`AD-10`)
```sql
-- Zero UPDATE on audit.events (compatible with WORM trigger audit.prevent_worm_mutation)
EXPLAIN (ANALYZE, BUFFERS)
WITH watermark AS (
    SELECT COALESCE(MAX(last_seq), 0) AS anchored_seq
    FROM audit.worm_anchors
    WHERE tenant_id = $1
)
SELECT e.id, e.chain_seq, e.prev_event_hash, e.event_sha3_256, e.occurred_at
FROM audit.events e
CROSS JOIN watermark w
WHERE e.tenant_id = $1
  AND e.chain_seq > w.anchored_seq
ORDER BY e.chain_seq ASC
LIMIT 1000;

-- Expected PostgreSQL 16 Plan:
-- Limit  (cost=0.85..34.20 rows=1000 width=160) (actual time=0.07..0.41 ms rows=1000 loops=1)
--   -> Nested Loop  (actual time=0.07..0.33 ms rows=1000 loops=1)
--        -> Aggregate (InitPlan / Index Only Scan Backward on uq_worm_anchors_tenant_last_seq)
--        -> Index Scan using uq_audit_events_tenant_seq on events e
--              Index Cond: ((tenant_id = $1) AND (chain_seq > w.anchored_seq))
```

---

## 5. Dialectical Analysis of Indexes, Concurrency, Locks and PostgreSQL 16 Tuning

### 5.1. Dialectical Counterpoint: Covering Indexes (`INCLUDE`) vs. Write Amplification (HOT Updates)
- **Thesis:** `INCLUDE` indexes on `authz.tuples` and `authn.sessions` eliminate random heap reads (`Index Only Scan`), guaranteeing `p95 < 2.0 ms` on cold 4-hop ReBAC traversals.
- **Antithesis (Write Cost & HOT):** In PostgreSQL, including columns in the `INCLUDE` payload prevents *Heap-Only Tuple (HOT)* updates if any included column is changed, and also increases B-tree leaf size.
- **Applied Synthesis:**
  1. On `authz.tuples`, mutations follow Zanzibar semantics (`INSERT` / atomic `DELETE` with increment on `tuple_changelog`), where in-place `UPDATE` is rare; therefore the `Index Only Scan` gain on `99% Read / 1% Write` workloads dominates by a wide margin.
  2. On `authn.sessions`, `last_seen_at` was **not** added to the `INCLUDE` clause of `idx_sessions_active_token_covering`, allowing periodic `last_seen_at` updates to execute **HOT Updates** on the same 8 KB page without rewriting index entries.
  3. On `V1..V9` migrations applied against newly initialized volumes, `CREATE INDEX IF NOT EXISTS` runs inside an ACID transactional block in `< 1 ms`. For `V10+` migrations adding indexes on hot production tables, it is **mandatory** to run `CREATE INDEX CONCURRENTLY IF NOT EXISTS` outside a transaction block to avoid a `SHARE` lock blocking writes.

### 5.2. Recommended `postgresql.conf` Parameters (`sovereign-iam-db` on `:8469`)
```ini
# Connections & PQC Transport Security (Pool Protection)
listen_addresses = '*'
port = 5432
max_connections = 60                     # iam-server(20) + iam-worker(8) + admin/backup reserve(32)
password_encryption = 'scram-sha-256'
ssl = on
ssl_min_protocol_version = 'TLSv1.3'

# Memory & NVMe Planner (Aligned to the 1024M ceiling in docker-compose.yml; scale to 1GB/3GB on dedicated hosts >= 4GB)
shared_buffers = '256MB'
effective_cache_size = '768MB'
work_mem = '8MB'
maintenance_work_mem = '128MB'
random_page_cost = 1.1                   # Local SSD/NVMe favors Index Only Scans
effective_io_concurrency = 200

# Aggressive Autovacuum for High-Churn Tables (outbox_events, consumed_nonces, sessions)
autovacuum_vacuum_scale_factor = 0.02
autovacuum_analyze_scale_factor = 0.01
autovacuum_naptime = '10s'

# Observability & Protection against Zombie Transactions
shared_preload_libraries = 'pg_stat_statements'
idle_in_transaction_session_timeout = '3000ms'
lock_timeout = '1500ms'
statement_timeout = '5000ms'
```

---

## 6. Backup, Rollback and Safe Development Seed Procedure

### 6.1. Pre-Migration Snapshot (`scripts/db-backup.sh`) and Deterministic Rollback
```bash
# 1. Run full snapshot + SHA-256 validation before any DDL
DATABASE_URL="postgresql://${PGUSER}@127.0.0.1:8469/sovereign_iam?sslmode=prefer" \
  ./scripts/db-backup.sh --tag pre-release-v1

# 2. In case of controlled reversal, apply rollbacks in reverse order (V8 -> V1)
for v in 8 7 6 5 4 3 2 1; do
  psql "${DATABASE_URL}" --single-transaction -v ON_ERROR_STOP=1 \
    -f "migrations/rollback/V${v}__rollback.sql"
done
```

### 6.2. Minimal Idempotent Local Development Seed (Zero Real Secrets)
> In real environments, use `POST /api/v1/bootstrap` so that `kernel-pqc` generates real NIST FIPS 203/204/205 keys sealed via `HttpKvVaultAdapter` (HTTP KV v2 Vault: HashiCorp Vault / OpenBao) or `IAM_PQC_MASTER_SEED_HEX`. For isolated local DQL/index tests on the database:

```sql
-- Dev-only synthetic fixture (RFC 2606 example.invalid, zero real secrets/keys)
INSERT INTO tenants.tenants (id, slug, org_name, display_name, is_root_tenant, bot_defense_mode)
VALUES (
    '0193cf80-0000-7000-8000-000000000001',
    'sovereign-dev',
    'Salus Lab Dev',
    'Salus Dev Realm',
    TRUE,
    'sovereign_lan_offline'
)
ON CONFLICT (slug) DO NOTHING;

INSERT INTO defense.risk_policies (tenant_id, defense_mode, attestation_ttl_seconds)
VALUES ('0193cf80-0000-7000-8000-000000000001', 'sovereign_lan_offline', 120)
ON CONFLICT (tenant_id) DO NOTHING;

WITH next_rev AS (
    INSERT INTO authz.tuple_changelog (
        tenant_id, operation, object_type, object_id, relation,
        subject_type, subject_id, subject_relation, correlation_id
    )
    VALUES (
        '0193cf80-0000-7000-8000-000000000001', 'INSERT', 'tenant', 'sovereign-dev', 'role_admin',
        'user', '0193cf80-0001-7000-8000-000000000001', '', '0193cf90-0000-7000-8000-000000000001'
    )
    RETURNING zookie
)
INSERT INTO authz.tuples (
    tenant_id, object_type, object_id, relation,
    subject_type, subject_id, subject_relation, created_zookie
)
SELECT
    '0193cf80-0000-7000-8000-000000000001', 'tenant', 'sovereign-dev', 'role_admin',
    'user', '0193cf80-0001-7000-8000-000000000001', '', zookie
FROM next_rev
ON CONFLICT ON CONSTRAINT uq_tuples_canonical_relationship DO NOTHING;
```
