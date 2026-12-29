-- =============================================================================
-- Rollback: V10__rollback.sql
-- Inverse of V10__fix_pqc_device_keys_btree_overflow.sql
-- =============================================================================

DO $$
BEGIN
    IF to_regclass('defense.client_device_keys') IS NOT NULL THEN
        DROP INDEX IF EXISTS defense.idx_client_device_keys_active_lookup;

        CREATE INDEX idx_client_device_keys_active_lookup
            ON defense.client_device_keys (tenant_id, public_key_thumbprint_sha256)
            INCLUDE (key_id, attestation_kind, suite_id, ed25519_pub_b64u, expires_at)
            WHERE status = 'active';
    END IF;
END
$$;
