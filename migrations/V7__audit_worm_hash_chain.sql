-- =============================================================================
-- Migration: V7__audit_worm_hash_chain.sql
-- Bounded Context: crates/bc-audit-worm (schema: audit)
-- Architecture Refs: AD-02 (NIST FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA-SHAKE-128f),
--                    AD-03 (7-Schema Isolation),
--                    AD-10 (Append-Only SHA3-256 Hash-Chained Ledger & Async
--                    SLH-DSA WORM Anchors)
-- Immutability:      Both audit.events and audit.worm_anchors enforce strict
--                    Write-Once-Read-Many (WORM) semantics via BEFORE UPDATE OR
--                    DELETE OR TRUNCATE triggers (audit.prevent_worm_mutation()).
--                    Unanchored batch discovery uses monotonic chain_seq watermark
--                    comparison so audit.events is NEVER updated after INSERT.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE SCHEMA IF NOT EXISTS audit;

COMMENT ON SCHEMA audit IS
    'Immutable Write-Once-Read-Many (WORM) SHA3-256 hash-chained security audit ledger and NIST FIPS 205 SLH-DSA-SHAKE-128f Merkle anchor receipts (AD-10).';

-- -----------------------------------------------------------------------------
-- 1. audit.prevent_worm_mutation() — Fail-Closed WORM Immutability Trigger
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION audit.prevent_worm_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'WORM_IMMUTABILITY_VIOLATION: % on %.% is strictly prohibited (AD-10)',
        TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION audit.prevent_worm_mutation() IS
    'Fail-closed trigger blocking UPDATE, DELETE, and TRUNCATE on WORM audit tables (AD-10).';

-- -----------------------------------------------------------------------------
-- 2. audit.events — Append-Only SHA3-256 Hash-Chained Security Ledger
-- -----------------------------------------------------------------------------
CREATE TABLE audit.events (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    chain_seq               BIGINT      NOT NULL,
    event_category          TEXT        NOT NULL,
    event_action            TEXT        NOT NULL,
    outcome                 TEXT        NOT NULL,
    actor_principal_id      UUID,
    actor_client_id         TEXT,
    target_type             TEXT,
    target_id               TEXT,
    client_ip               TEXT,
    transport_pqc_suite     TEXT,
    correlation_id          UUID        NOT NULL,
    traceparent             TEXT,
    event_payload           JSONB       NOT NULL DEFAULT '{}'::JSONB,
    prev_event_hash         TEXT        NOT NULL,
    event_sha3_256          TEXT        NOT NULL,
    occurred_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_audit_events_tenant_seq
        UNIQUE (tenant_id, chain_seq),
    CONSTRAINT uq_audit_events_tenant_sha3
        UNIQUE (tenant_id, event_sha3_256),
    CONSTRAINT chk_audit_events_seq_positive
        CHECK (chain_seq >= 1),
    CONSTRAINT chk_audit_events_category
        CHECK (
            event_category IN (
                'authn',
                'oauth2_token',
                'bot_defense',
                'federation_scim',
                'authz_tuple',
                'authz_schema',
                'key_rotation',
                'tenant_admin'
            )
        ),
    CONSTRAINT chk_audit_events_action_len
        CHECK (char_length(btrim(event_action)) BETWEEN 3 AND 120),
    CONSTRAINT chk_audit_events_outcome
        CHECK (outcome IN ('allow', 'deny', 'error', 'alert')),
    CONSTRAINT chk_audit_events_prev_hash_hex
        CHECK (prev_event_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_audit_events_sha3_256_hex
        CHECK (event_sha3_256 ~ '^[0-9a-f]{64}$' AND event_sha3_256 <> prev_event_hash),
    CONSTRAINT chk_audit_events_genesis_link
        CHECK (
            (chain_seq = 1 AND prev_event_hash = repeat('0', 64))
            OR (chain_seq > 1 AND prev_event_hash <> repeat('0', 64))
        )
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_occurred
    ON audit.events (tenant_id, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_correlation
    ON audit.events (correlation_id);

CREATE TRIGGER trg_audit_events_prevent_worm_mutation
BEFORE UPDATE OR DELETE ON audit.events
FOR EACH ROW EXECUTE FUNCTION audit.prevent_worm_mutation();

CREATE TRIGGER trg_audit_events_prevent_worm_truncate
BEFORE TRUNCATE ON audit.events
FOR EACH STATEMENT EXECUTE FUNCTION audit.prevent_worm_mutation();

COMMENT ON TABLE audit.events IS
    'Append-only WORM audit trail chaining prev_event_hash -> event_sha3_256 per tenant with zero UPDATE/DELETE allowed (AD-10).';

-- -----------------------------------------------------------------------------
-- 3. audit.worm_anchors — Async SHA3-256 Merkle & FIPS 205 SLH-DSA Receipts
-- -----------------------------------------------------------------------------
CREATE TABLE audit.worm_anchors (
    id                          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID        NOT NULL,
    first_seq                   BIGINT      NOT NULL,
    last_seq                    BIGINT      NOT NULL,
    event_count                 INTEGER     NOT NULL,
    first_event_sha3_256        TEXT        NOT NULL,
    last_event_sha3_256         TEXT        NOT NULL,
    prev_anchor_merkle_root     TEXT        NOT NULL,
    merkle_root_sha3_256        TEXT        NOT NULL,
    hybrid_sig_key_id           TEXT        NOT NULL,
    hybrid_sig_suite            TEXT        NOT NULL DEFAULT 'Ed25519+ML-DSA-65',
    ed25519_sig                 BYTEA       NOT NULL,
    mldsa65_sig                 BYTEA       NOT NULL,
    slh_dsa_key_id              TEXT        NOT NULL,
    slh_dsa_suite               TEXT        NOT NULL DEFAULT 'SLH-DSA-SHAKE-128f',
    slh_dsa_shake_128f_sig      BYTEA       NOT NULL,
    external_worm_object_uri    TEXT,
    anchored_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_worm_anchors_tenant_first_seq
        UNIQUE (tenant_id, first_seq),
    CONSTRAINT uq_worm_anchors_tenant_last_seq
        UNIQUE (tenant_id, last_seq),
    CONSTRAINT fk_worm_anchors_first_event
        FOREIGN KEY (tenant_id, first_seq) REFERENCES audit.events(tenant_id, chain_seq) ON DELETE RESTRICT,
    CONSTRAINT fk_worm_anchors_last_event
        FOREIGN KEY (tenant_id, last_seq) REFERENCES audit.events(tenant_id, chain_seq) ON DELETE RESTRICT,
    CONSTRAINT chk_worm_anchors_seq_range
        CHECK (first_seq >= 1 AND last_seq >= first_seq),
    CONSTRAINT chk_worm_anchors_event_count
        CHECK (event_count >= 1 AND event_count = (last_seq - first_seq + 1)),
    CONSTRAINT chk_worm_anchors_hashes_hex
        CHECK (
            first_event_sha3_256 ~ '^[0-9a-f]{64}$'
            AND last_event_sha3_256 ~ '^[0-9a-f]{64}$'
            AND prev_anchor_merkle_root ~ '^[0-9a-f]{64}$'
            AND merkle_root_sha3_256 ~ '^[0-9a-f]{64}$'
        ),
    CONSTRAINT chk_worm_anchors_hybrid_suite
        CHECK (hybrid_sig_suite = 'Ed25519+ML-DSA-65'),
    CONSTRAINT chk_worm_anchors_ed25519_sig_len
        CHECK (octet_length(ed25519_sig) = 64),
    CONSTRAINT chk_worm_anchors_mldsa65_sig_len
        CHECK (octet_length(mldsa65_sig) = 3309),
    CONSTRAINT chk_worm_anchors_slh_suite
        CHECK (slh_dsa_suite IN ('SLH-DSA-SHAKE-128f', 'SLH-DSA-SHAKE-192f', 'SLH-DSA-SHAKE-256f')),
    CONSTRAINT chk_worm_anchors_slh_dsa_sig_len
        CHECK (octet_length(slh_dsa_shake_128f_sig) >= 7856)
);

CREATE INDEX IF NOT EXISTS idx_worm_anchors_tenant_anchored
    ON audit.worm_anchors (tenant_id, anchored_at DESC);

CREATE TRIGGER trg_worm_anchors_prevent_worm_mutation
BEFORE UPDATE OR DELETE ON audit.worm_anchors
FOR EACH ROW EXECUTE FUNCTION audit.prevent_worm_mutation();

CREATE TRIGGER trg_worm_anchors_prevent_worm_truncate
BEFORE TRUNCATE ON audit.worm_anchors
FOR EACH STATEMENT EXECUTE FUNCTION audit.prevent_worm_mutation();

COMMENT ON TABLE audit.worm_anchors IS
    'Immutable Merkle batch receipts dual-signed with Ed25519 (64B) + ML-DSA-65 (3309B) and anchored with NIST FIPS 205 SLH-DSA-SHAKE-128f (17088B) (AD-10).';

-- =============================================================================
-- LEAST-PRIVILEGE RUNTIME ROLE TEMPLATE (PROVISIONED VIA VAULT / ANSIBLE — ZERO
-- HARDCODED PASSWORDS IN VERSIONED MIGRATIONS)
-- =============================================================================
-- Execute during database bootstrap with credentials injected from your
-- secret manager (HashiCorp Vault / OpenBao) over TLS 1.3 X25519MLKEM768 (:8469):
--
--   -- 1. Create non-superuser, no-DDL runtime roles (scram-sha-256):
--   CREATE ROLE sovereign_iam_server LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 24;
--   CREATE ROLE sovereign_iam_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 12;
--   CREATE ROLE sovereign_iam_auditor_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 4;
--
--   -- 2. Enforce statement & idle transaction timeouts:
--   ALTER ROLE sovereign_iam_server SET statement_timeout = '3s';
--   ALTER ROLE sovereign_iam_server SET idle_in_transaction_session_timeout = '2s';
--   ALTER ROLE sovereign_iam_worker SET statement_timeout = '15s';
--   ALTER ROLE sovereign_iam_worker SET idle_in_transaction_session_timeout = '5s';
--
--   -- 3. Grant schema usage & DML on operational schemas:
--   GRANT USAGE ON SCHEMA kernel, tenants, defense, authn, federation, authz, audit
--       TO sovereign_iam_server, sovereign_iam_worker;
--   GRANT SELECT, INSERT, UPDATE, DELETE
--       ON ALL TABLES IN SCHEMA kernel, tenants, defense, authn, federation, authz
--       TO sovereign_iam_server, sovereign_iam_worker;
--   GRANT USAGE, SELECT ON SEQUENCE authz.tuple_changelog_zookie_seq
--       TO sovereign_iam_server, sovereign_iam_worker;
--
--   -- 4. Strictly enforce INSERT + SELECT ONLY (zero UPDATE/DELETE/TRUNCATE) on WORM audit:
--   REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM PUBLIC, sovereign_iam_server, sovereign_iam_worker;
--   GRANT SELECT, INSERT ON audit.events TO sovereign_iam_server, sovereign_iam_worker;
--   GRANT SELECT ON audit.worm_anchors TO sovereign_iam_server;
--   GRANT SELECT, INSERT ON audit.worm_anchors TO sovereign_iam_worker;
--
--   -- 5. Read-only SIEM / compliance verifier role:
--   GRANT USAGE ON SCHEMA audit, tenants TO sovereign_iam_auditor_ro;
--   GRANT SELECT ON audit.events, audit.worm_anchors, tenants.signing_keys TO sovereign_iam_auditor_ro;
-- =============================================================================
