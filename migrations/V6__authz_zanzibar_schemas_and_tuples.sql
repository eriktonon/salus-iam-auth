-- =============================================================================
-- Migration: V6__authz_zanzibar_schemas_and_tuples.sql
-- Bounded Context: crates/bc-authz-zanzibar (schema: authz)
-- Architecture Refs: AD-03 (7-Schema Isolation),
--                    AD-08 (Hybrid RBAC O(1) + Zanzibar ReBAC Bounded-BFS <= 10
--                    + ABAC Caveats + Monotonic Zookie Consistency)
-- Performance SLOs:  Check p95 < 0.5 ms (cached Zookie / RBAC fast-path) and
--                    p95 < 2.0 ms (cold 4-hop PG16 Index-Only Scan).
-- Note on PKs:       All tables use UUID PK DEFAULT gen_random_uuid() EXCEPT
--                    authz.tuple_changelog which uses zookie BIGSERIAL PRIMARY
--                    KEY as the monotonic revision counter per AD-08.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE SCHEMA IF NOT EXISTS authz;

COMMENT ON SCHEMA authz IS
    'Hybrid RBAC O(1) + Google Zanzibar ReBAC + ABAC Caveat authorization engine with monotonic Zookie causal consistency preventing the New Enemy Problem (AD-08).';

CREATE OR REPLACE FUNCTION authz.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 1. authz.authorization_schemas — Cycle-Free Compiled Tenant AuthZ Schemas
-- -----------------------------------------------------------------------------
CREATE TABLE authz.authorization_schemas (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID        NOT NULL,
    schema_version      INTEGER     NOT NULL,
    dsl_source          TEXT        NOT NULL,
    dsl_sha256          TEXT        NOT NULL,
    compiled_ir         JSONB       NOT NULL,
    namespaces_count    INTEGER     NOT NULL,
    is_active           BOOLEAN     NOT NULL DEFAULT TRUE,
    published_by        UUID,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_authorization_schemas_tenant_version
        UNIQUE (tenant_id, schema_version),
    CONSTRAINT chk_authorization_schemas_version_pos
        CHECK (schema_version >= 1),
    CONSTRAINT chk_authorization_schemas_dsl_len
        CHECK (char_length(dsl_source) BETWEEN 10 AND 65536),
    CONSTRAINT chk_authorization_schemas_dsl_sha256
        CHECK (dsl_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_authorization_schemas_namespaces_pos
        CHECK (namespaces_count >= 1)
);

-- Enforces at most one active schema version per tenant at any point in time
CREATE UNIQUE INDEX IF NOT EXISTS uq_authorization_schemas_one_active
    ON authz.authorization_schemas (tenant_id)
    WHERE is_active = TRUE;

CREATE TRIGGER trg_authorization_schemas_updated_at
BEFORE UPDATE ON authz.authorization_schemas
FOR EACH ROW EXECUTE FUNCTION authz.update_updated_at();

COMMENT ON TABLE authz.authorization_schemas IS
    'Versioned tenant authorization DSL definitions statically validated as DAG-acyclic before activation (AD-08).';

-- -----------------------------------------------------------------------------
-- 2. authz.tuples — Relationship Tuples (object#relation@subject[caveat])
-- -----------------------------------------------------------------------------
-- Note: subject_relation uses '' (empty string) for direct subjects (e.g.
-- user:uuid) and '<rel>' for userset subjects (e.g. group:eng#member), avoiding
-- SQL three-valued NULL ambiguity in B-tree unique constraints and equality scans.
CREATE TABLE authz.tuples (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID        NOT NULL,
    object_type         TEXT        NOT NULL,
    object_id           TEXT        NOT NULL,
    relation            TEXT        NOT NULL,
    subject_type        TEXT        NOT NULL,
    subject_id          TEXT        NOT NULL,
    subject_relation    TEXT        NOT NULL DEFAULT '',
    caveat_name         TEXT,
    caveat_context      JSONB,
    created_zookie      BIGINT      NOT NULL,
    expires_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_tuples_canonical_relationship
        UNIQUE (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation),
    CONSTRAINT chk_tuples_identifiers_format
        CHECK (
            object_type ~ '^[a-z][a-z0-9_]{1,63}$'
            AND char_length(btrim(object_id)) BETWEEN 1 AND 255
            AND relation ~ '^[a-z][a-z0-9_]{1,63}$'
            AND subject_type ~ '^[a-z][a-z0-9_]{1,63}$'
            AND char_length(btrim(subject_id)) BETWEEN 1 AND 255
            AND (subject_relation = '' OR subject_relation ~ '^[a-z][a-z0-9_]{1,63}$')
        ),
    CONSTRAINT chk_tuples_caveat_pair
        CHECK (
            (caveat_name IS NULL AND caveat_context IS NULL)
            OR (caveat_name IS NOT NULL AND caveat_name ~ '^[a-z][a-z0-9_]{1,63}$' AND caveat_context IS NOT NULL)
        ),
    CONSTRAINT chk_tuples_zookie_positive
        CHECK (created_zookie >= 1)
);

-- Forward Graph Covering Index (Check, Expand, LookupSubjects: Object -> Relation -> Subjects)
-- Enables PostgreSQL 16 Index-Only Scan across 4-hop Bounded-BFS in < 2.0 ms p95
CREATE INDEX IF NOT EXISTS idx_tuples_forward_check_covering
    ON authz.tuples (tenant_id, object_type, object_id, relation)
    INCLUDE (subject_type, subject_id, subject_relation, caveat_name, caveat_context, created_zookie, expires_at);

-- Reverse Graph Covering Index (ListObjects & Principal Offboarding: Subject -> Object)
CREATE INDEX IF NOT EXISTS idx_tuples_reverse_subject_covering
    ON authz.tuples (tenant_id, subject_type, subject_id, subject_relation, object_type, relation)
    INCLUDE (object_id, caveat_name, caveat_context, created_zookie, expires_at);

-- RBAC O(1) Fast-Path Partial Covering Index (tenant:<id>#role_<name>@user:<uid> in < 0.25 ms)
CREATE INDEX IF NOT EXISTS idx_tuples_rbac_direct_fast_path
    ON authz.tuples (tenant_id, subject_id, relation)
    INCLUDE (object_id, caveat_name, caveat_context, created_zookie, expires_at)
    WHERE object_type = 'tenant' AND subject_type = 'user' AND subject_relation = '';

-- Ephemeral / delegated tuple TTL reaper partial index
CREATE INDEX IF NOT EXISTS idx_tuples_ephemeral_expires_at
    ON authz.tuples (expires_at ASC)
    WHERE expires_at IS NOT NULL;

CREATE TRIGGER trg_tuples_updated_at
BEFORE UPDATE ON authz.tuples
FOR EACH ROW EXECUTE FUNCTION authz.update_updated_at();

COMMENT ON TABLE authz.tuples IS
    'Zanzibar ReBAC & RBAC relationship tuples covered by forward/reverse INCLUDE indexes for sub-2ms Index-Only Scans (AD-08).';

-- -----------------------------------------------------------------------------
-- 3. authz.tuple_changelog — Monotonic Zookie Revision Stream (INSERT / DELETE)
-- -----------------------------------------------------------------------------
CREATE TABLE authz.tuple_changelog (
    zookie              BIGSERIAL   PRIMARY KEY,
    tenant_id           UUID        NOT NULL,
    operation           TEXT        NOT NULL,
    tuple_id            UUID,
    object_type         TEXT        NOT NULL,
    object_id           TEXT        NOT NULL,
    relation            TEXT        NOT NULL,
    subject_type        TEXT        NOT NULL,
    subject_id          TEXT        NOT NULL,
    subject_relation    TEXT        NOT NULL DEFAULT '',
    caveat_name         TEXT,
    caveat_context      JSONB,
    actor_principal_id  UUID,
    idempotency_key     TEXT,
    correlation_id      UUID        NOT NULL,
    committed_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_tuple_changelog_operation
        CHECK (operation IN ('INSERT', 'DELETE'))
);

-- Supports O(1) MAX(zookie) per tenant and incremental cache catch-up tailing
CREATE INDEX IF NOT EXISTS idx_tuple_changelog_tenant_zookie
    ON authz.tuple_changelog (tenant_id, zookie DESC);

COMMENT ON TABLE authz.tuple_changelog IS
    'Append-only monotonic Zookie (BIGSERIAL) mutation log tracking INSERT/DELETE tuple deltas to eliminate the Zanzibar New Enemy Problem (AD-08).';
