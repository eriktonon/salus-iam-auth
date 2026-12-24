-- =============================================================================
-- Rollback: V6__rollback.sql (Reverts V6__authz_zanzibar_schemas_and_tuples.sql)
-- DB_SAFEGUARD: Execute scripts/db-backup.sh BEFORE applying rollback.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_tuples_updated_at ON authz.tuples;
DROP TRIGGER IF EXISTS trg_authorization_schemas_updated_at ON authz.authorization_schemas;

DROP TABLE IF EXISTS authz.tuple_changelog;
DROP TABLE IF EXISTS authz.tuples;
DROP TABLE IF EXISTS authz.authorization_schemas;

DROP FUNCTION IF EXISTS authz.update_updated_at();

DROP SCHEMA IF EXISTS authz;
