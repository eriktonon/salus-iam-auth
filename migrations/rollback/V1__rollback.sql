-- =============================================================================
-- Rollback: V1__rollback.sql (Reverts V1__kernel_outbox_and_inbox.sql)
-- DB_SAFEGUARD: Execute scripts/db-backup.sh BEFORE applying rollback.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_inbox_dedup_updated_at ON kernel.inbox_dedup;
DROP TRIGGER IF EXISTS trg_dlq_events_updated_at ON kernel.dlq_events;
DROP TRIGGER IF EXISTS trg_outbox_events_updated_at ON kernel.outbox_events;

DROP TABLE IF EXISTS kernel.inbox_dedup;
DROP TABLE IF EXISTS kernel.dlq_events;
DROP TABLE IF EXISTS kernel.outbox_events;

DROP FUNCTION IF EXISTS kernel.update_updated_at();

DROP SCHEMA IF EXISTS kernel;
