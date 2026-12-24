-- =============================================================================
-- Migration: V1__kernel_outbox_and_inbox.sql
-- Bounded Context: crates/kernel-outbox (schema: kernel)
-- Architecture Refs: AD-03 (7-Schema Isolation), AD-09 (Transactional Outbox
--                    CloudEvents v1.0 + FOR UPDATE SKIP LOCKED + DLQ + Inbox)
-- Security: Zero cross-schema FKs; zero hardcoded credentials or secrets.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE SCHEMA IF NOT EXISTS kernel;

COMMENT ON SCHEMA kernel IS
    'Shared Kernel persistence for CloudEvents v1.0 Transactional Outbox, SKIP LOCKED worker dispatch, Dead-Letter Queue, and idempotent Inbox deduplication (AD-03, AD-09).';

-- Schema-scoped updated_at trigger function (zero cross-schema coupling)
CREATE OR REPLACE FUNCTION kernel.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 1. kernel.outbox_events — Transactional Outbox (CloudEvents v1.0)
-- -----------------------------------------------------------------------------
CREATE TABLE kernel.outbox_events (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID        NOT NULL,
    spec_version        TEXT        NOT NULL DEFAULT '1.0',
    event_type          TEXT        NOT NULL,
    event_source        TEXT        NOT NULL,
    subject             TEXT,
    data_content_type   TEXT        NOT NULL DEFAULT 'application/json',
    payload             JSONB       NOT NULL,
    correlation_id      UUID        NOT NULL,
    traceparent         TEXT,
    zookie              BIGINT,
    status              TEXT        NOT NULL DEFAULT 'pending',
    attempt_count       INTEGER     NOT NULL DEFAULT 0,
    max_attempts        INTEGER     NOT NULL DEFAULT 8,
    next_attempt_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_by           TEXT,
    locked_at           TIMESTAMPTZ,
    published_at        TIMESTAMPTZ,
    last_error          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_outbox_events_spec_version
        CHECK (spec_version = '1.0'),
    CONSTRAINT chk_outbox_events_event_type_non_empty
        CHECK (char_length(btrim(event_type)) BETWEEN 3 AND 160),
    CONSTRAINT chk_outbox_events_event_source_non_empty
        CHECK (char_length(btrim(event_source)) BETWEEN 3 AND 255),
    CONSTRAINT chk_outbox_events_status
        CHECK (status IN ('pending', 'processing', 'published', 'dead_letter')),
    CONSTRAINT chk_outbox_events_attempt_count
        CHECK (attempt_count >= 0),
    CONSTRAINT chk_outbox_events_max_attempts
        CHECK (max_attempts BETWEEN 1 AND 32),
    CONSTRAINT chk_outbox_events_zookie_non_negative
        CHECK (zookie IS NULL OR zookie >= 0)
);

-- Hot worker polling index for SELECT ... FOR UPDATE SKIP LOCKED (AD-09)
CREATE INDEX IF NOT EXISTS idx_outbox_events_pending_dispatch
    ON kernel.outbox_events (next_attempt_at ASC, created_at ASC)
    WHERE status = 'pending';

-- Stale worker lease recovery partial index
CREATE INDEX IF NOT EXISTS idx_outbox_events_processing_lease
    ON kernel.outbox_events (locked_at ASC)
    WHERE status = 'processing';

-- Operational observability & per-tenant audit trail lookup
CREATE INDEX IF NOT EXISTS idx_outbox_events_tenant_created
    ON kernel.outbox_events (tenant_id, created_at DESC);

CREATE TRIGGER trg_outbox_events_updated_at
BEFORE UPDATE ON kernel.outbox_events
FOR EACH ROW EXECUTE FUNCTION kernel.update_updated_at();

COMMENT ON TABLE kernel.outbox_events IS
    'Transactional Outbox storing CloudEvents v1.0 envelopes committed in the same ACID TX as domain mutations and drained via FOR UPDATE SKIP LOCKED by iam-worker.';

-- -----------------------------------------------------------------------------
-- 2. kernel.dlq_events — Dead-Letter Queue for Exhausted Outbox Deliveries
-- -----------------------------------------------------------------------------
CREATE TABLE kernel.dlq_events (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    outbox_event_id     UUID        NOT NULL,
    tenant_id           UUID        NOT NULL,
    event_type          TEXT        NOT NULL,
    event_source        TEXT        NOT NULL,
    payload             JSONB       NOT NULL,
    correlation_id      UUID        NOT NULL,
    traceparent         TEXT,
    failure_reason      TEXT        NOT NULL,
    total_attempts      INTEGER     NOT NULL,
    resolution_status   TEXT        NOT NULL DEFAULT 'quarantined',
    requeued_at         TIMESTAMPTZ,
    resolved_by         UUID,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_dlq_events_outbox_event
        UNIQUE (outbox_event_id),
    CONSTRAINT fk_dlq_events_outbox_event
        FOREIGN KEY (outbox_event_id) REFERENCES kernel.outbox_events(id) ON DELETE RESTRICT,
    CONSTRAINT chk_dlq_events_total_attempts
        CHECK (total_attempts >= 1),
    CONSTRAINT chk_dlq_events_resolution_status
        CHECK (resolution_status IN ('quarantined', 'requeued', 'discarded'))
);

CREATE INDEX IF NOT EXISTS idx_dlq_events_quarantined
    ON kernel.dlq_events (tenant_id, created_at DESC)
    WHERE resolution_status = 'quarantined';

CREATE TRIGGER trg_dlq_events_updated_at
BEFORE UPDATE ON kernel.dlq_events
FOR EACH ROW EXECUTE FUNCTION kernel.update_updated_at();

COMMENT ON TABLE kernel.dlq_events IS
    'Quarantine ledger for outbound webhook/SCIM/Outbox events exceeding max_attempts with exponential backoff (AD-09).';

-- -----------------------------------------------------------------------------
-- 3. kernel.inbox_dedup — Idempotent Consumer & HTTP Idempotency-Key Ledger
-- -----------------------------------------------------------------------------
CREATE TABLE kernel.inbox_dedup (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    consumer_name           TEXT        NOT NULL,
    idempotency_key         TEXT        NOT NULL,
    request_payload_sha256  TEXT,
    response_status_code    SMALLINT,
    response_snapshot       JSONB,
    correlation_id          UUID        NOT NULL,
    processed_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_inbox_dedup_consumer_key
        UNIQUE (tenant_id, consumer_name, idempotency_key),
    CONSTRAINT chk_inbox_dedup_consumer_non_empty
        CHECK (char_length(btrim(consumer_name)) BETWEEN 2 AND 120),
    CONSTRAINT chk_inbox_dedup_key_non_empty
        CHECK (char_length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    CONSTRAINT chk_inbox_dedup_payload_sha256
        CHECK (request_payload_sha256 IS NULL OR request_payload_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_inbox_dedup_http_status
        CHECK (response_status_code IS NULL OR response_status_code BETWEEN 100 AND 599),
    CONSTRAINT chk_inbox_dedup_expiry
        CHECK (expires_at > processed_at)
);

-- Garbage collection TTL sweep index for iam-worker
CREATE INDEX IF NOT EXISTS idx_inbox_dedup_expires_at
    ON kernel.inbox_dedup (expires_at ASC);

CREATE TRIGGER trg_inbox_dedup_updated_at
BEFORE UPDATE ON kernel.inbox_dedup
FOR EACH ROW EXECUTE FUNCTION kernel.update_updated_at();

COMMENT ON TABLE kernel.inbox_dedup IS
    'Idempotency ledger deduplicating at-least-once CloudEvents consumers and critical REST Idempotency-Key mutations (AD-09).';
