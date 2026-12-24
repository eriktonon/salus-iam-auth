-- =============================================================================
-- Rollback: V2__rollback.sql (Reverts V2__tenants_and_signing_keys.sql)
-- DB_SAFEGUARD: Execute scripts/db-backup.sh BEFORE applying rollback.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_signing_keys_updated_at ON tenants.signing_keys;
DROP TRIGGER IF EXISTS trg_client_apps_updated_at ON tenants.client_apps;
DROP TRIGGER IF EXISTS trg_tenants_updated_at ON tenants.tenants;

DROP TABLE IF EXISTS tenants.signing_keys;
DROP TABLE IF EXISTS tenants.client_apps;
DROP TABLE IF EXISTS tenants.tenants;

DROP FUNCTION IF EXISTS tenants.update_updated_at();

DROP SCHEMA IF EXISTS tenants;
