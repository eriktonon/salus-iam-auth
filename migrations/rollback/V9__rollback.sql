-- =============================================================================
-- Rollback: V9__rollback.sql (Reverts V9__auth2027_dpop_xwing_and_consent.sql)
-- DB_SAFEGUARD: Execute ./scripts/db-backup.sh --tag pre-v9-rollback BEFORE
--               applying this rollback in staging/production environments.
-- Note:         If tenants.signing_keys contains rows using Auth 2027 suite IDs,
--               rotate/decommission those keys to v1.0.0 suites before restoring
--               strict v1.0.0 CHECK constraints.
-- =============================================================================

-- 1. Revoke V8 runtime role grants and drop authn.oidc_consents
DO $$
BEGIN
    IF to_regclass('authn.oidc_consents') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_worker_role') THEN
            EXECUTE 'REVOKE ALL PRIVILEGES ON TABLE authn.oidc_consents FROM sovereign_iam_worker_role';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_server_role') THEN
            EXECUTE 'REVOKE ALL PRIVILEGES ON TABLE authn.oidc_consents FROM sovereign_iam_server_role';
        END IF;
    END IF;
END
$$;

DROP TRIGGER IF EXISTS trg_oidc_consents_updated_at ON authn.oidc_consents;
DROP INDEX IF EXISTS authn.idx_oidc_consents_principal_id;
DROP TABLE IF EXISTS authn.oidc_consents;

-- 2. Revert atomic TOTP anti-replay step column on authn.principals
ALTER TABLE authn.principals
    DROP CONSTRAINT IF EXISTS chk_principals_totp_last_used_step_non_negative,
    DROP COLUMN IF EXISTS totp_last_used_step;

-- 3. Revert DPoP JWK thumbprint columns and partial indexes on authn.*
DROP INDEX IF EXISTS authn.idx_refresh_tokens_dpop_jkt;
ALTER TABLE authn.refresh_tokens
    DROP CONSTRAINT IF EXISTS chk_refresh_tokens_dpop_jkt_non_empty,
    DROP COLUMN IF EXISTS dpop_jkt;

DROP INDEX IF EXISTS authn.idx_authorization_codes_dpop_jkt;
ALTER TABLE authn.authorization_codes
    DROP CONSTRAINT IF EXISTS chk_authorization_codes_dpop_jkt_non_empty,
    DROP COLUMN IF EXISTS dpop_jkt;

DROP INDEX IF EXISTS authn.idx_par_requests_dpop_jkt;
ALTER TABLE authn.par_requests
    DROP CONSTRAINT IF EXISTS chk_par_requests_dpop_jkt_non_empty,
    DROP COLUMN IF EXISTS dpop_jkt;

-- 4. Revert DPoP and first-party consent policy columns on tenants.client_apps
ALTER TABLE tenants.client_apps
    DROP COLUMN IF EXISTS first_party_skip_consent,
    DROP COLUMN IF EXISTS require_dpop;

-- 5. Restore v1.0.0 suite CHECK constraints on tenants.signing_keys
ALTER TABLE tenants.signing_keys
    DROP CONSTRAINT IF EXISTS chk_signing_keys_pub_by_suite,
    DROP CONSTRAINT IF EXISTS chk_signing_keys_kem_suite,
    DROP CONSTRAINT IF EXISTS chk_signing_keys_suite_id;

ALTER TABLE tenants.signing_keys
    ADD CONSTRAINT chk_signing_keys_suite_id
        CHECK (suite_id IN ('Ed25519+ML-DSA-65', 'SLH-DSA-SHAKE-128f', 'EdDSA-Ed25519')),
    ADD CONSTRAINT chk_signing_keys_kem_suite
        CHECK (kem_envelope_suite IN ('X25519+ML-KEM-768+AES-256-GCM', 'X25519+ML-KEM-1024+AES-256-GCM')),
    ADD CONSTRAINT chk_signing_keys_pub_by_suite
        CHECK (
            (suite_id = 'Ed25519+ML-DSA-65' AND ed25519_pub_b64u IS NOT NULL AND mldsa65_pub_b64u IS NOT NULL)
            OR (suite_id = 'SLH-DSA-SHAKE-128f' AND slh_dsa_pub_b64u IS NOT NULL)
            OR (suite_id = 'EdDSA-Ed25519' AND ed25519_pub_b64u IS NOT NULL)
        );
