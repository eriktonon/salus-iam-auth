-- =============================================================================
-- Migration: V3__defense_nonces_and_attestations.sql
-- Bounded Context: crates/bc-bot-defense (schema: defense)
-- Architecture Refs: AD-03 (7-Schema Isolation, Connection Pool Protection),
--                    AD-05 (3-Tier BotDefensePort: Zero PoW, Zero Visual Puzzle,
--                    WCAG 2.1 AA, Zero WAN-SPOF)
-- Security: Single-use JTI replay ledger (O(1) atomic insert), Tier 1 offline
--           Ed25519+ML-DSA-65 / RFC 9578 Privacy Pass device keys, and Vault-
--           referenced risk policies. Zero cross-schema FKs.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE SCHEMA IF NOT EXISTS defense;

COMMENT ON SCHEMA defense IS
    'Hexagonal 3-Tier BotDefensePort persistence: single-use nonce/JTI replay ledger, Tier 1 offline PQC/Privacy Pass keys, and per-tenant risk policies (AD-05).';

CREATE OR REPLACE FUNCTION defense.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 1. defense.consumed_nonces — Single-Use JTI & Challenge Replay Ledger
-- -----------------------------------------------------------------------------
CREATE TABLE defense.consumed_nonces (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    nonce_jti_sha256        TEXT        NOT NULL,
    nonce_kind              TEXT        NOT NULL,
    protected_action        TEXT        NOT NULL,
    client_ip_hash          TEXT,
    tls_pqc_negotiated      BOOLEAN     NOT NULL DEFAULT TRUE,
    consumed_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_consumed_nonces_tenant_jti
        UNIQUE (tenant_id, nonce_jti_sha256),
    CONSTRAINT chk_consumed_nonces_jti_sha256
        CHECK (nonce_jti_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_consumed_nonces_kind
        CHECK (
            nonce_kind IN (
                'tier0_hmac_nonce',
                'tier1_pqc_device_attest',
                'tier1_passkey_assertion',
                'tier1_privacy_pass',
                'tier2_external_ticket',
                'bot_attestation_jti'
            )
        ),
    CONSTRAINT chk_consumed_nonces_action
        CHECK (protected_action IN ('authn_login', 'authn_register', 'federation_exchange', 'password_recovery')),
    CONSTRAINT chk_consumed_nonces_ip_hash
        CHECK (client_ip_hash IS NULL OR client_ip_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_consumed_nonces_ttl_window
        CHECK (expires_at > consumed_at AND expires_at <= consumed_at + INTERVAL '15 minutes')
);

-- TTL index enabling sub-millisecond batch GC purge of expired nonces by iam-worker
CREATE INDEX IF NOT EXISTS idx_consumed_nonces_expires_at
    ON defense.consumed_nonces (expires_at ASC);

COMMENT ON TABLE defense.consumed_nonces IS
    'Append-only short-TTL single-use JTI ledger preventing replay of Tier 0 HMAC nonces and X-Bot-Attestation tickets in O(1) (AD-05).';

-- -----------------------------------------------------------------------------
-- 2. defense.client_device_keys — Tier 1 Offline PQC & Privacy Pass Keys
-- -----------------------------------------------------------------------------
CREATE TABLE defense.client_device_keys (
    id                              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                       UUID        NOT NULL,
    principal_id                    UUID,
    key_id                          TEXT        NOT NULL,
    attestation_kind                TEXT        NOT NULL,
    suite_id                        TEXT        NOT NULL DEFAULT 'Ed25519+ML-DSA-65',
    device_label                    TEXT        NOT NULL,
    ed25519_pub_b64u                TEXT,
    mldsa65_pub_b64u                TEXT,
    privacy_pass_pub_b64u           TEXT,
    public_key_thumbprint_sha256    TEXT        NOT NULL,
    status                          TEXT        NOT NULL DEFAULT 'active',
    last_attested_at                TIMESTAMPTZ,
    expires_at                      TIMESTAMPTZ,
    created_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_client_device_keys_tenant_kid
        UNIQUE (tenant_id, key_id),
    CONSTRAINT uq_client_device_keys_thumbprint
        UNIQUE (tenant_id, public_key_thumbprint_sha256),
    CONSTRAINT chk_client_device_keys_kind
        CHECK (attestation_kind IN ('pqc_device_ed25519_mldsa65', 'privacy_pass_rfc9578_issuer')),
    CONSTRAINT chk_client_device_keys_suite
        CHECK (suite_id IN ('Ed25519+ML-DSA-65', 'PrivacyPass-Blind-RSA-2048', 'PrivacyPass-OPRF-P384')),
    CONSTRAINT chk_client_device_keys_label_len
        CHECK (char_length(btrim(device_label)) BETWEEN 1 AND 120),
    CONSTRAINT chk_client_device_keys_thumbprint_hex
        CHECK (public_key_thumbprint_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_client_device_keys_status
        CHECK (status IN ('active', 'suspended', 'revoked')),
    CONSTRAINT chk_client_device_keys_pub_material
        CHECK (
            (
                attestation_kind = 'pqc_device_ed25519_mldsa65'
                AND ed25519_pub_b64u IS NOT NULL
                AND mldsa65_pub_b64u IS NOT NULL
            )
            OR (
                attestation_kind = 'privacy_pass_rfc9578_issuer'
                AND privacy_pass_pub_b64u IS NOT NULL
            )
        )
);

CREATE INDEX IF NOT EXISTS idx_client_device_keys_active_lookup
    ON defense.client_device_keys (tenant_id, public_key_thumbprint_sha256)
    INCLUDE (attestation_kind, suite_id, ed25519_pub_b64u, mldsa65_pub_b64u, privacy_pass_pub_b64u, expires_at)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_client_device_keys_principal
    ON defense.client_device_keys (tenant_id, principal_id)
    WHERE principal_id IS NOT NULL;

CREATE TRIGGER trg_client_device_keys_updated_at
BEFORE UPDATE ON defense.client_device_keys
FOR EACH ROW EXECUTE FUNCTION defense.update_updated_at();

COMMENT ON TABLE defense.client_device_keys IS
    'Enrolled client/workstation Ed25519+ML-DSA-65 composite public keys and RFC 9578 Privacy Pass issuers for WCAG 2.1 AA offline Tier 1 attestation (AD-05).';

-- -----------------------------------------------------------------------------
-- 3. defense.risk_policies — Per-Tenant 3-Tier Thresholds & Circuit Breaker
-- -----------------------------------------------------------------------------
CREATE TABLE defense.risk_policies (
    id                                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                           UUID        NOT NULL,
    defense_mode                        TEXT        NOT NULL DEFAULT 'sovereign_lan_offline',
    tier0_ip_rps_limit                  INTEGER     NOT NULL DEFAULT 20,
    tier0_identifier_burst_limit        INTEGER     NOT NULL DEFAULT 5,
    tier0_window_seconds                INTEGER     NOT NULL DEFAULT 60,
    tier1_elevation_score               SMALLINT    NOT NULL DEFAULT 30,
    tier2_elevation_score               SMALLINT    NOT NULL DEFAULT 75,
    require_pqc_tls_signal              BOOLEAN     NOT NULL DEFAULT TRUE,
    attestation_ttl_seconds             SMALLINT    NOT NULL DEFAULT 120,
    external_verifier_kind              TEXT        NOT NULL DEFAULT 'none',
    external_secret_vault_ref           TEXT,
    external_timeout_ms                 SMALLINT    NOT NULL DEFAULT 1500,
    circuit_breaker_failure_threshold   SMALLINT    NOT NULL DEFAULT 3,
    wan_outage_fallback                 TEXT        NOT NULL DEFAULT 'fallback_to_tier1',
    created_at                          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_risk_policies_tenant
        UNIQUE (tenant_id),
    CONSTRAINT chk_risk_policies_mode
        CHECK (defense_mode IN ('sovereign_lan_offline', 'adaptive_wan_tier2_fallback', 'strict_wan_fail_closed')),
    CONSTRAINT chk_risk_policies_ip_rps
        CHECK (tier0_ip_rps_limit BETWEEN 1 AND 10000),
    CONSTRAINT chk_risk_policies_id_burst
        CHECK (tier0_identifier_burst_limit BETWEEN 1 AND 500),
    CONSTRAINT chk_risk_policies_window
        CHECK (tier0_window_seconds BETWEEN 5 AND 3600),
    CONSTRAINT chk_risk_policies_tier_scores
        CHECK (
            tier1_elevation_score BETWEEN 1 AND 99
            AND tier2_elevation_score BETWEEN 2 AND 100
            AND tier2_elevation_score > tier1_elevation_score
        ),
    CONSTRAINT chk_risk_policies_attest_ttl_cap
        CHECK (attestation_ttl_seconds BETWEEN 15 AND 120),
    CONSTRAINT chk_risk_policies_external_kind
        CHECK (external_verifier_kind IN ('none', 'cloudflare_turnstile', 'hcaptcha_enterprise', 'custom_http_verifier')),
    CONSTRAINT chk_risk_policies_external_timeout_cap
        CHECK (external_timeout_ms BETWEEN 200 AND 1500),
    CONSTRAINT chk_risk_policies_cb_threshold
        CHECK (circuit_breaker_failure_threshold BETWEEN 1 AND 10),
    CONSTRAINT chk_risk_policies_wan_fallback
        CHECK (wan_outage_fallback IN ('fallback_to_tier1', 'fail_closed')),
    CONSTRAINT chk_risk_policies_external_vault_ref
        CHECK (
            external_verifier_kind = 'none'
            OR (external_secret_vault_ref IS NOT NULL AND char_length(btrim(external_secret_vault_ref)) >= 8)
        )
);

CREATE TRIGGER trg_risk_policies_updated_at
BEFORE UPDATE ON defense.risk_policies
FOR EACH ROW EXECUTE FUNCTION defense.update_updated_at();

COMMENT ON TABLE defense.risk_policies IS
    'Per-tenant BotDefensePort rate budgets, risk elevation thresholds, <= 120s ticket TTL cap, and Tier 2 Circuit Breaker fallback configuration (AD-05).';
