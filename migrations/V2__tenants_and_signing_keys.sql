-- =============================================================================
-- Migration: V2__tenants_and_signing_keys.sql
-- Bounded Context: crates/bc-tenants (schema: tenants)
-- Architecture Refs: AD-02 (NIST FIPS 203/204/205 + dalek 3.0.0 Envelope AAD),
--                    AD-03 (7-Schema Isolation), AD-04 (Standard + PQC JWKS),
--                    AD-06 (OAuth 2.1 Mandatory PKCE S256)
-- Security: Private key material is sealed via X25519 + ML-KEM-768/1024 ->
--           HKDF-SHA3-256 -> AES-256-GCM bound to Tenant AAD + Vault KEK.
--           Zero plaintext secrets or cross-schema FKs.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE SCHEMA IF NOT EXISTS tenants;

COMMENT ON SCHEMA tenants IS
    'Multi-tenant realm configuration, OAuth 2.1 / OIDC / S2S client applications, and PQC envelope-encrypted composite signing key lifecycle (AD-02, AD-03).';

CREATE OR REPLACE FUNCTION tenants.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 1. tenants.tenants — Multi-Tenant Realms & Security Policies
-- -----------------------------------------------------------------------------
CREATE TABLE tenants.tenants (
    id                          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    slug                        TEXT        NOT NULL,
    org_name                    TEXT        NOT NULL,
    display_name                TEXT        NOT NULL,
    status                      TEXT        NOT NULL DEFAULT 'active',
    is_root_tenant              BOOLEAN     NOT NULL DEFAULT FALSE,
    allow_self_registration     BOOLEAN     NOT NULL DEFAULT FALSE,
    session_ttl_seconds         INTEGER     NOT NULL DEFAULT 28800,
    access_token_ttl_seconds    INTEGER     NOT NULL DEFAULT 300,
    refresh_token_ttl_seconds   INTEGER     NOT NULL DEFAULT 604800,
    mfa_policy                  TEXT        NOT NULL DEFAULT 'optional',
    lockout_max_attempts        SMALLINT    NOT NULL DEFAULT 5,
    lockout_window_seconds      INTEGER     NOT NULL DEFAULT 900,
    bot_defense_mode            TEXT        NOT NULL DEFAULT 'sovereign_lan_offline',
    key_grace_window_seconds    INTEGER     NOT NULL DEFAULT 3600,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_tenants_slug
        UNIQUE (slug),
    CONSTRAINT chk_tenants_slug_format
        CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    CONSTRAINT chk_tenants_org_name_len
        CHECK (char_length(btrim(org_name)) BETWEEN 2 AND 120),
    CONSTRAINT chk_tenants_display_name_len
        CHECK (char_length(btrim(display_name)) BETWEEN 2 AND 120),
    CONSTRAINT chk_tenants_status
        CHECK (status IN ('active', 'suspended', 'decommissioned')),
    CONSTRAINT chk_tenants_session_ttl
        CHECK (session_ttl_seconds BETWEEN 300 AND 86400),
    CONSTRAINT chk_tenants_access_ttl
        CHECK (access_token_ttl_seconds BETWEEN 60 AND 900),
    CONSTRAINT chk_tenants_refresh_ttl
        CHECK (refresh_token_ttl_seconds BETWEEN 3600 AND 2592000),
    CONSTRAINT chk_tenants_mfa_policy
        CHECK (mfa_policy IN ('optional', 'required_admins', 'required_all', 'passkey_only')),
    CONSTRAINT chk_tenants_lockout_attempts
        CHECK (lockout_max_attempts BETWEEN 3 AND 20),
    CONSTRAINT chk_tenants_lockout_window
        CHECK (lockout_window_seconds BETWEEN 60 AND 86400),
    CONSTRAINT chk_tenants_bot_defense_mode
        CHECK (bot_defense_mode IN ('sovereign_lan_offline', 'adaptive_wan_tier2_fallback', 'strict_wan_fail_closed')),
    CONSTRAINT chk_tenants_key_grace_window
        CHECK (key_grace_window_seconds BETWEEN 300 AND 604800)
);

-- Guarantees idempotent Day-0 /api/v1/bootstrap of at most one master root tenant
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenants_single_root
    ON tenants.tenants (is_root_tenant)
    WHERE is_root_tenant = TRUE;

CREATE INDEX IF NOT EXISTS idx_tenants_active_created
    ON tenants.tenants (created_at DESC)
    WHERE status = 'active';

CREATE TRIGGER trg_tenants_updated_at
BEFORE UPDATE ON tenants.tenants
FOR EACH ROW EXECUTE FUNCTION tenants.update_updated_at();

COMMENT ON TABLE tenants.tenants IS
    'Isolated Sovereign IAM tenant realms defining session TTLs, MFA/lockout rules, and BotDefensePort operating mode.';

-- -----------------------------------------------------------------------------
-- 2. tenants.client_apps — OAuth 2.1 / OIDC Relying Parties & PQC S2S Services
-- -----------------------------------------------------------------------------
CREATE TABLE tenants.client_apps (
    id                              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                       UUID        NOT NULL,
    client_id                       TEXT        NOT NULL,
    name                            TEXT        NOT NULL,
    app_kind                        TEXT        NOT NULL,
    status                          TEXT        NOT NULL DEFAULT 'active',
    client_secret_hash              TEXT,
    client_secret_vault_ref         TEXT,
    pkce_required                   BOOLEAN     NOT NULL DEFAULT TRUE,
    pkce_challenge_method           TEXT        NOT NULL DEFAULT 'S256',
    redirect_uris                   TEXT[]      NOT NULL DEFAULT '{}',
    allowed_grant_types             TEXT[]      NOT NULL,
    allowed_scopes                  TEXT[]      NOT NULL DEFAULT '{}',
    allowed_audiences               TEXT[]      NOT NULL DEFAULT '{}',
    access_token_ttl_seconds        INTEGER     NOT NULL DEFAULT 300,
    require_pqc_token_exchange      BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_client_apps_tenant_client_id
        UNIQUE (tenant_id, client_id),
    CONSTRAINT fk_client_apps_tenant
        FOREIGN KEY (tenant_id) REFERENCES tenants.tenants(id) ON DELETE CASCADE,
    CONSTRAINT chk_client_apps_client_id_len
        CHECK (char_length(btrim(client_id)) BETWEEN 3 AND 128),
    CONSTRAINT chk_client_apps_name_len
        CHECK (char_length(btrim(name)) BETWEEN 2 AND 80),
    CONSTRAINT chk_client_apps_kind
        CHECK (app_kind IN ('public_spa_mobile', 'confidential_web', 's2s_pqc_service')),
    CONSTRAINT chk_client_apps_status
        CHECK (status IN ('active', 'disabled', 'revoked')),
    CONSTRAINT chk_client_apps_pkce_mandatory
        CHECK (pkce_required = TRUE AND pkce_challenge_method = 'S256'),
    CONSTRAINT chk_client_apps_grant_types_non_empty
        CHECK (cardinality(allowed_grant_types) >= 1),
    CONSTRAINT chk_client_apps_grant_types_oauth21_strict
        CHECK (
            allowed_grant_types <@ ARRAY[
                'authorization_code',
                'refresh_token',
                'client_credentials',
                'urn:ietf:params:oauth:grant-type:token-exchange'
            ]::TEXT[]
        ),
    CONSTRAINT chk_client_apps_access_ttl
        CHECK (access_token_ttl_seconds BETWEEN 60 AND 900),
    CONSTRAINT chk_client_apps_secret_by_kind
        CHECK (
            (app_kind = 'public_spa_mobile' AND client_secret_hash IS NULL)
            OR (
                app_kind IN ('confidential_web', 's2s_pqc_service')
                AND (client_secret_hash IS NOT NULL OR client_secret_vault_ref IS NOT NULL)
            )
        )
);

CREATE INDEX IF NOT EXISTS idx_client_apps_tenant_active
    ON tenants.client_apps (tenant_id, created_at DESC)
    WHERE status = 'active';

CREATE TRIGGER trg_client_apps_updated_at
BEFORE UPDATE ON tenants.client_apps
FOR EACH ROW EXECUTE FUNCTION tenants.update_updated_at();

COMMENT ON TABLE tenants.client_apps IS
    'Registered OAuth 2.1 / OIDC / S2S applications strictly enforcing PKCE S256 and blocking legacy implicit/password grants (AD-06).';

-- -----------------------------------------------------------------------------
-- 3. tenants.signing_keys — Composite Public JWKs & PQC-Envelope Private Keys
-- -----------------------------------------------------------------------------
CREATE TABLE tenants.signing_keys (
    id                          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID        NOT NULL,
    kid                         TEXT        NOT NULL,
    key_purpose                 TEXT        NOT NULL DEFAULT 'token_signing',
    suite_id                    TEXT        NOT NULL,
    kem_envelope_suite          TEXT        NOT NULL DEFAULT 'X25519+ML-KEM-768+AES-256-GCM',
    status                      TEXT        NOT NULL DEFAULT 'next',
    ed25519_pub_b64u            TEXT,
    mldsa65_pub_b64u            TEXT,
    slh_dsa_pub_b64u            TEXT,
    public_jwk_classical        JSONB,
    public_jwk_pqc              JSONB       NOT NULL,
    vault_kek_ref               TEXT        NOT NULL,
    kem_encapsulated_key        BYTEA       NOT NULL,
    aes_gcm_nonce               BYTEA       NOT NULL,
    encrypted_private_material  BYTEA       NOT NULL,
    aad_fingerprint_sha256      TEXT        NOT NULL,
    not_before                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at                  TIMESTAMPTZ NOT NULL,
    rotated_at                  TIMESTAMPTZ,
    revoked_at                  TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_signing_keys_tenant_kid
        UNIQUE (tenant_id, kid),
    CONSTRAINT fk_signing_keys_tenant
        FOREIGN KEY (tenant_id) REFERENCES tenants.tenants(id) ON DELETE CASCADE,
    CONSTRAINT chk_signing_keys_kid_len
        CHECK (char_length(btrim(kid)) BETWEEN 3 AND 128),
    CONSTRAINT chk_signing_keys_purpose
        CHECK (key_purpose IN ('token_signing', 'worm_anchor', 'bot_attestation')),
    CONSTRAINT chk_signing_keys_suite_id
        CHECK (suite_id IN ('Ed25519+ML-DSA-65', 'SLH-DSA-SHAKE-128f', 'EdDSA-Ed25519')),
    CONSTRAINT chk_signing_keys_kem_suite
        CHECK (kem_envelope_suite IN ('X25519+ML-KEM-768+AES-256-GCM', 'X25519+ML-KEM-1024+AES-256-GCM')),
    CONSTRAINT chk_signing_keys_status
        CHECK (status IN ('next', 'active', 'retiring', 'revoked')),
    CONSTRAINT chk_signing_keys_nonce_len
        CHECK (octet_length(aes_gcm_nonce) = 12),
    CONSTRAINT chk_signing_keys_ciphertext_non_empty
        CHECK (octet_length(kem_encapsulated_key) >= 32 AND octet_length(encrypted_private_material) >= 48),
    CONSTRAINT chk_signing_keys_aad_sha256
        CHECK (aad_fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_signing_keys_validity_window
        CHECK (expires_at > not_before),
    CONSTRAINT chk_signing_keys_pub_by_suite
        CHECK (
            (suite_id = 'Ed25519+ML-DSA-65' AND ed25519_pub_b64u IS NOT NULL AND mldsa65_pub_b64u IS NOT NULL)
            OR (suite_id = 'SLH-DSA-SHAKE-128f' AND slh_dsa_pub_b64u IS NOT NULL)
            OR (suite_id = 'EdDSA-Ed25519' AND ed25519_pub_b64u IS NOT NULL)
        )
);

-- At most one active signing key per (tenant_id, key_purpose) during zero-downtime rotation
CREATE UNIQUE INDEX IF NOT EXISTS uq_signing_keys_one_active_per_purpose
    ON tenants.signing_keys (tenant_id, key_purpose)
    WHERE status = 'active';

-- Fast-path JWKS & PQC-JWKS serving index (active + retiring keys inside grace window)
CREATE INDEX IF NOT EXISTS idx_signing_keys_verifiable_jwks
    ON tenants.signing_keys (tenant_id, key_purpose, status, expires_at DESC)
    WHERE status IN ('active', 'retiring');

-- CycloneDX 1.6 CBOM proactive key expiry monitor
CREATE INDEX IF NOT EXISTS idx_signing_keys_cbom_expiry
    ON tenants.signing_keys (expires_at ASC)
    WHERE status IN ('active', 'next', 'retiring');

CREATE TRIGGER trg_signing_keys_updated_at
BEFORE UPDATE ON tenants.signing_keys
FOR EACH ROW EXECUTE FUNCTION tenants.update_updated_at();

COMMENT ON TABLE tenants.signing_keys IS
    'Per-tenant composite public JWKs (Ed25519 + ML-DSA-65 / SLH-DSA) and PQC-envelope encrypted private key material bound to canonical Tenant AAD (AD-02, CAP-02).';
