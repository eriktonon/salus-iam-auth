-- =============================================================================
-- Rollback: V3__rollback.sql (Reverts V3__defense_nonces_and_attestations.sql)
-- DB_SAFEGUARD: Execute scripts/db-backup.sh BEFORE applying rollback.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_risk_policies_updated_at ON defense.risk_policies;
DROP TRIGGER IF EXISTS trg_client_device_keys_updated_at ON defense.client_device_keys;

DROP TABLE IF EXISTS defense.risk_policies;
DROP TABLE IF EXISTS defense.client_device_keys;
DROP TABLE IF EXISTS defense.consumed_nonces;

DROP FUNCTION IF EXISTS defense.update_updated_at();

DROP SCHEMA IF EXISTS defense;
