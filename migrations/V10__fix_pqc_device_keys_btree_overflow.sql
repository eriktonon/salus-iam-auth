-- =============================================================================
-- Migration: V10__fix_pqc_device_keys_btree_overflow.sql
-- Bounded Context: crates/bc-bot-defense (schema: defense)
-- Architecture Refs: AD-05 (WCAG 2.1 AA Offline Tier 1 PQC Device Attestation)
-- Root Cause:        ML-DSA-65 public keys are 1,952 B raw (2,603 B Base64URL).
--                    Including mldsa65_pub_b64u in a PostgreSQL B-Tree INCLUDE
--                    payload produces 2,800 B index tuples (> 2,704 B BTMaxItemSize).
--                    Dropping mldsa65_pub_b64u & privacy_pass_pub_b64u from INCLUDE
--                    keeps index tuples < 200 B while preserving O(log N) lookup.
-- DB_SAFEGUARD:      Idempotent online index rebuild; zero table data rewrite.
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
