-- =============================================================================
-- Rollback: V5__rollback.sql (Reverts V5__federation_idps_and_scim.sql)
-- DB_SAFEGUARD: Execute scripts/db-backup.sh BEFORE applying rollback.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_scim_group_members_updated_at ON federation.scim_group_members;
DROP TRIGGER IF EXISTS trg_scim_groups_updated_at ON federation.scim_groups;
DROP TRIGGER IF EXISTS trg_scim_tokens_updated_at ON federation.scim_tokens;
DROP TRIGGER IF EXISTS trg_linked_identities_updated_at ON federation.linked_identities;
DROP TRIGGER IF EXISTS trg_identity_providers_updated_at ON federation.identity_providers;

DROP TABLE IF EXISTS federation.scim_group_members;
DROP TABLE IF EXISTS federation.scim_groups;
DROP TABLE IF EXISTS federation.scim_tokens;
DROP TABLE IF EXISTS federation.linked_identities;
DROP TABLE IF EXISTS federation.identity_providers;

DROP FUNCTION IF EXISTS federation.update_updated_at();

DROP SCHEMA IF EXISTS federation;
