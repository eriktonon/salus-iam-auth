-- =============================================================================
-- Rollback: V4__rollback.sql (Reverts V4__authn_principals_passkeys_oauth2.sql)
-- DB_SAFEGUARD: Execute scripts/db-backup.sh BEFORE applying rollback.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_refresh_tokens_updated_at ON authn.refresh_tokens;
DROP TRIGGER IF EXISTS trg_authorization_codes_updated_at ON authn.authorization_codes;
DROP TRIGGER IF EXISTS trg_par_requests_updated_at ON authn.par_requests;
DROP TRIGGER IF EXISTS trg_sessions_updated_at ON authn.sessions;
DROP TRIGGER IF EXISTS trg_passkey_credentials_updated_at ON authn.passkey_credentials;
DROP TRIGGER IF EXISTS trg_principals_updated_at ON authn.principals;

DROP TABLE IF EXISTS authn.revoked_hybrid_jtis;
DROP TABLE IF EXISTS authn.refresh_tokens;
DROP TABLE IF EXISTS authn.authorization_codes;
DROP TABLE IF EXISTS authn.par_requests;
DROP TABLE IF EXISTS authn.sessions;
DROP TABLE IF EXISTS authn.passkey_credentials;
DROP TABLE IF EXISTS authn.principals;

DROP FUNCTION IF EXISTS authn.update_updated_at();

DROP SCHEMA IF EXISTS authn;
