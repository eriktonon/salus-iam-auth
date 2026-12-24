-- =============================================================================
-- Rollback: V7__rollback.sql (Reverts V7__audit_worm_hash_chain.sql)
-- DB_SAFEGUARD: Execute scripts/db-backup.sh AND verify remote S3 Object Lock
--               WORM / SIEM anchor export BEFORE break-glass teardown.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_worm_anchors_prevent_worm_truncate ON audit.worm_anchors;
DROP TRIGGER IF EXISTS trg_worm_anchors_prevent_worm_mutation ON audit.worm_anchors;
DROP TRIGGER IF EXISTS trg_audit_events_prevent_worm_truncate ON audit.events;
DROP TRIGGER IF EXISTS trg_audit_events_prevent_worm_mutation ON audit.events;

DROP TABLE IF EXISTS audit.worm_anchors;
DROP TABLE IF EXISTS audit.events;

DROP FUNCTION IF EXISTS audit.prevent_worm_mutation();

DROP SCHEMA IF EXISTS audit;
