-- =============================================================================
-- Migration: V11__distributed_rate_limits_and_worm_replication.sql
-- Bounded Contexts: crates/bc-bot-defense (schema: defense),
--                   crates/bc-audit-worm (schema: audit)
-- Architecture Refs: AD-03 (7-Schema Isolation & PgBouncer Transaction Pooling),
--                    AD-05 (Multi-Replica Distributed Tier 0 Rate Limiting),
--                    AD-10 (External WORM Replication Checkpoints)
-- Performance:       defense.distributed_rate_buckets is UNLOGGED (zero WAL I/O
--                    overhead, < 1 ms atomic UPSERT under PgBouncer transaction
--                    mode) with an index on window_started_ms for O(log N) GC.
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS defense;
CREATE SCHEMA IF NOT EXISTS audit;

-- -----------------------------------------------------------------------------
-- 1. defense.distributed_rate_buckets — Multi-Replica Atomic Token Buckets
-- -----------------------------------------------------------------------------
CREATE UNLOGGED TABLE IF NOT EXISTS defense.distributed_rate_buckets (
    bucket_key          TEXT                PRIMARY KEY,
    window_started_ms   BIGINT              NOT NULL,
    window_hits         INTEGER             NOT NULL,
    tokens              DOUBLE PRECISION    NOT NULL,
    last_refill_ms      BIGINT              NOT NULL,

    CONSTRAINT chk_distributed_rate_buckets_key_len
        CHECK (char_length(bucket_key) BETWEEN 1 AND 256),
    CONSTRAINT chk_distributed_rate_buckets_hits_nonneg
        CHECK (window_hits >= 0),
    CONSTRAINT chk_distributed_rate_buckets_tokens_nonneg
        CHECK (tokens >= 0.0)
);

CREATE INDEX IF NOT EXISTS idx_distributed_rate_buckets_window_started
    ON defense.distributed_rate_buckets (window_started_ms ASC);

COMMENT ON TABLE defense.distributed_rate_buckets IS
    'UNLOGGED multi-replica sliding-window token-bucket state for deterministic Tier 0 IP and identifier rate limiting across iam-server pods with zero WAL amplification (AD-05).';

-- -----------------------------------------------------------------------------
-- 2. audit.worm_replication_checkpoints — External WORM Sink Watermarks
--    Note: Intentionally mutable watermark state (no prevent_worm_mutation
--    trigger) while audit.events and audit.worm_anchors remain strictly WORM.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit.worm_replication_checkpoints (
    sink_kind           TEXT        NOT NULL,
    tenant_id           UUID        NOT NULL,
    last_sequence_num   BIGINT      NOT NULL DEFAULT 0,
    last_anchor_id      UUID,
    last_payload_sha256 TEXT,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retry_count         INTEGER     NOT NULL DEFAULT 0,
    last_error          TEXT,
    PRIMARY KEY (sink_kind, tenant_id),

    CONSTRAINT chk_worm_rep_checkpoints_seq_nonneg
        CHECK (last_sequence_num >= 0),
    CONSTRAINT chk_worm_rep_checkpoints_retry_nonneg
        CHECK (retry_count >= 0)
);

CREATE INDEX IF NOT EXISTS idx_worm_replication_checkpoints_updated_at
    ON audit.worm_replication_checkpoints (updated_at DESC);

COMMENT ON TABLE audit.worm_replication_checkpoints IS
    'Per-sink, per-tenant external WORM replication delivery watermarks and retry telemetry maintained by iam-worker (AD-10).';

-- -----------------------------------------------------------------------------
-- 3. Least-Privilege Runtime Role Grants (aligned with V8__least_privilege_db_roles.sql)
-- -----------------------------------------------------------------------------
REVOKE ALL ON TABLE audit.worm_replication_checkpoints FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_server_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE defense.distributed_rate_buckets
            TO sovereign_iam_server_role;
        GRANT SELECT
            ON TABLE audit.worm_replication_checkpoints
            TO sovereign_iam_server_role;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_worker_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE defense.distributed_rate_buckets
            TO sovereign_iam_worker_role;
        GRANT SELECT, INSERT, UPDATE
            ON TABLE audit.worm_replication_checkpoints
            TO sovereign_iam_worker_role;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_auditor_ro_role') THEN
        GRANT SELECT
            ON TABLE audit.worm_replication_checkpoints
            TO sovereign_iam_auditor_ro_role;
    END IF;
END
$$;
