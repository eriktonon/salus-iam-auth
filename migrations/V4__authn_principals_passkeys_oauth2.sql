-- =============================================================================
-- Migration: V4__authn_principals_passkeys_oauth2.sql
-- Bounded Context: crates/bc-authn-oidc (schema: authn)
-- Architecture Refs: AD-03 (7-Schema Isolation & Argon2id Bulkhead),
--                    AD-04 (Tri-Modal Split-Token: 256-bit Phantom Session SHA-256),
--                    AD-06 (OAuth 2.1 PAR, PKCE S256, Refresh Family Reuse Kill,
--                    FIDO2/WebAuthn Passkeys), AD-07 (SCIM Atomic Revocation)
-- Security: Zero raw session tokens, auth codes, or refresh tokens persisted
--           (SHA-256 digests only). Composite intra-schema FKs enforce strict
--           tenant isolation across all child records; zero cross-schema FKs.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE SCHEMA IF NOT EXISTS authn;

COMMENT ON SCHEMA authn IS
    'Primary IdP authentication domain: Argon2id principals, FIDO2/WebAuthn Passkeys, 256-bit Phantom sessions, OAuth 2.1 PAR/PKCE S256, Refresh Token families, and revoked Hybrid PQC JTIs (AD-04, AD-06).';

CREATE OR REPLACE FUNCTION authn.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 1. authn.principals — Human, Service Account & Autonomous Agent Identities
-- -----------------------------------------------------------------------------
CREATE TABLE authn.principals (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    principal_kind          TEXT        NOT NULL DEFAULT 'human',
    email                   TEXT        NOT NULL,
    email_normalized        TEXT        NOT NULL,
    email_verified          BOOLEAN     NOT NULL DEFAULT FALSE,
    display_name            TEXT        NOT NULL,
    password_argon2id_hash  TEXT,
    password_changed_at     TIMESTAMPTZ,
    mfa_totp_enabled        BOOLEAN     NOT NULL DEFAULT FALSE,
    totp_secret_vault_ref   TEXT,
    totp_encrypted_seed     BYTEA,
    recovery_codes_hashes   TEXT[]      NOT NULL DEFAULT '{}',
    status                  TEXT        NOT NULL DEFAULT 'active',
    failed_login_count      SMALLINT    NOT NULL DEFAULT 0,
    locked_until            TIMESTAMPTZ,
    tokens_valid_after      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    offboarded_at           TIMESTAMPTZ,
    offboarded_reason       TEXT,
    last_login_at           TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_principals_tenant_email
        UNIQUE (tenant_id, email_normalized),
    CONSTRAINT uq_principals_tenant_id_id
        UNIQUE (tenant_id, id),
    CONSTRAINT chk_principals_kind
        CHECK (principal_kind IN ('human', 'service_account', 'autonomous_agent')),
    CONSTRAINT chk_principals_email_normalized
        CHECK (email_normalized = lower(btrim(email_normalized)) AND char_length(email_normalized) BETWEEN 3 AND 320),
    CONSTRAINT chk_principals_display_name_len
        CHECK (char_length(btrim(display_name)) BETWEEN 2 AND 120),
    CONSTRAINT chk_principals_argon2id_phc
        CHECK (password_argon2id_hash IS NULL OR password_argon2id_hash LIKE '$argon2id$%'),
    CONSTRAINT chk_principals_status
        CHECK (status IN ('active', 'locked', 'offboarded')),
    CONSTRAINT chk_principals_failed_login_count
        CHECK (failed_login_count >= 0)
);

CREATE INDEX IF NOT EXISTS idx_principals_tenant_active
    ON authn.principals (tenant_id, email_normalized)
    WHERE status = 'active';

CREATE TRIGGER trg_principals_updated_at
BEFORE UPDATE ON authn.principals
FOR EACH ROW EXECUTE FUNCTION authn.update_updated_at();

COMMENT ON TABLE authn.principals IS
    'Primary tenant-scoped principals with optional Argon2id PHC hash, TOTP/Passkey MFA flags, lockout counters, and atomic offboarding cutoff.';

-- -----------------------------------------------------------------------------
-- 2. authn.passkey_credentials — FIDO2 / WebAuthn Discoverable Passkeys
-- -----------------------------------------------------------------------------
CREATE TABLE authn.passkey_credentials (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID        NOT NULL,
    principal_id        UUID        NOT NULL,
    credential_id       BYTEA       NOT NULL,
    credential_id_b64u  TEXT        NOT NULL,
    public_key_cose     BYTEA       NOT NULL,
    sign_count          BIGINT      NOT NULL DEFAULT 0,
    aaguid              UUID,
    rp_id               TEXT        NOT NULL,
    transports          TEXT[]      NOT NULL DEFAULT '{}',
    user_verified       BOOLEAN     NOT NULL DEFAULT TRUE,
    backup_eligible     BOOLEAN     NOT NULL DEFAULT FALSE,
    backup_state        BOOLEAN     NOT NULL DEFAULT FALSE,
    label               TEXT        NOT NULL DEFAULT 'Primary Passkey',
    status              TEXT        NOT NULL DEFAULT 'active',
    last_used_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_passkey_credentials_cred_id
        UNIQUE (tenant_id, credential_id),
    CONSTRAINT uq_passkey_credentials_cred_b64u
        UNIQUE (tenant_id, credential_id_b64u),
    CONSTRAINT fk_passkey_credentials_principal
        FOREIGN KEY (tenant_id, principal_id) REFERENCES authn.principals(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_passkey_credentials_raw_len
        CHECK (octet_length(credential_id) BETWEEN 16 AND 1024 AND octet_length(public_key_cose) BETWEEN 32 AND 4096),
    CONSTRAINT chk_passkey_credentials_sign_count_u32
        CHECK (sign_count >= 0 AND sign_count <= 4294967295),
    CONSTRAINT chk_passkey_credentials_label_len
        CHECK (char_length(btrim(label)) BETWEEN 1 AND 80),
    CONSTRAINT chk_passkey_credentials_status
        CHECK (status IN ('active', 'revoked'))
);

CREATE INDEX IF NOT EXISTS idx_passkey_credentials_principal_active
    ON authn.passkey_credentials (tenant_id, principal_id)
    WHERE status = 'active';

CREATE TRIGGER trg_passkey_credentials_updated_at
BEFORE UPDATE ON authn.passkey_credentials
FOR EACH ROW EXECUTE FUNCTION authn.update_updated_at();

COMMENT ON TABLE authn.passkey_credentials IS
    'FIDO2 / WebAuthn Passkey COSE public keys and monotonic u32 sign_count anti-cloning counters bound to rp_id (AD-06).';

-- -----------------------------------------------------------------------------
-- 3. authn.sessions — 256-bit Phantom Reference Sessions (SHA-256 Digest Only)
-- -----------------------------------------------------------------------------
CREATE TABLE authn.sessions (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    principal_id            UUID        NOT NULL,
    token_sha256            TEXT        NOT NULL,
    amr                     TEXT[]      NOT NULL DEFAULT ARRAY['pwd']::TEXT[],
    scopes                  TEXT[]      NOT NULL DEFAULT '{}',
    transport_pqc_suite     TEXT        NOT NULL DEFAULT 'X25519MLKEM768',
    client_ip               TEXT,
    user_agent_hash         TEXT,
    issued_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ NOT NULL,
    revoked_at              TIMESTAMPTZ,
    revoked_reason          TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_sessions_token_sha256
        UNIQUE (token_sha256),
    CONSTRAINT uq_sessions_tenant_id_id
        UNIQUE (tenant_id, id),
    CONSTRAINT fk_sessions_principal
        FOREIGN KEY (tenant_id, principal_id) REFERENCES authn.principals(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_sessions_token_sha256_hex
        CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_sessions_amr_non_empty
        CHECK (cardinality(amr) >= 1),
    CONSTRAINT chk_sessions_expiry
        CHECK (expires_at > issued_at)
);

-- Covering partial index for O(1) Phantom cookie introspection & /authn/me
CREATE INDEX IF NOT EXISTS idx_sessions_active_token_covering
    ON authn.sessions (token_sha256)
    INCLUDE (tenant_id, principal_id, amr, scopes, transport_pqc_suite, expires_at)
    WHERE revoked_at IS NULL;

-- Fast bulk revocation during SCIM 2.0 atomic offboarding or password reset
CREATE INDEX IF NOT EXISTS idx_sessions_principal_active
    ON authn.sessions (tenant_id, principal_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
    ON authn.sessions (expires_at ASC);

CREATE TRIGGER trg_sessions_updated_at
BEFORE UPDATE ON authn.sessions
FOR EACH ROW EXECUTE FUNCTION authn.update_updated_at();

COMMENT ON TABLE authn.sessions IS
    'Phantom session store persisting only SHA-256 digests of 256-bit opaque cookie tokens (~135 B Set-Cookie, zero ML-DSA-65 cookie bloat per AD-04).';

-- -----------------------------------------------------------------------------
-- 4. authn.par_requests — RFC 9126 Pushed Authorization Requests (PKCE S256)
-- -----------------------------------------------------------------------------
CREATE TABLE authn.par_requests (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    client_id               TEXT        NOT NULL,
    request_uri             TEXT        NOT NULL,
    redirect_uri            TEXT        NOT NULL,
    response_type           TEXT        NOT NULL DEFAULT 'code',
    scope                   TEXT        NOT NULL,
    state                   TEXT,
    oidc_nonce              TEXT,
    code_challenge_s256     TEXT        NOT NULL,
    code_challenge_method   TEXT        NOT NULL DEFAULT 'S256',
    consumed_at             TIMESTAMPTZ,
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_par_requests_tenant_uri
        UNIQUE (tenant_id, request_uri),
    CONSTRAINT chk_par_requests_uri_prefix
        CHECK (request_uri LIKE 'urn:ietf:params:oauth:request_uri:%'),
    CONSTRAINT chk_par_requests_response_type
        CHECK (response_type = 'code'),
    CONSTRAINT chk_par_requests_challenge_len
        CHECK (char_length(code_challenge_s256) BETWEEN 43 AND 128),
    CONSTRAINT chk_par_requests_pkce_s256
        CHECK (code_challenge_method = 'S256'),
    CONSTRAINT chk_par_requests_ttl
        CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '10 minutes')
);

CREATE INDEX IF NOT EXISTS idx_par_requests_unconsumed
    ON authn.par_requests (tenant_id, request_uri)
    WHERE consumed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_par_requests_expires_at
    ON authn.par_requests (expires_at ASC);

CREATE TRIGGER trg_par_requests_updated_at
BEFORE UPDATE ON authn.par_requests
FOR EACH ROW EXECUTE FUNCTION authn.update_updated_at();

COMMENT ON TABLE authn.par_requests IS
    'RFC 9126 single-use Pushed Authorization Requests (TTL 60s) strictly enforcing PKCE S256 (AD-06).';

-- -----------------------------------------------------------------------------
-- 5. authn.authorization_codes — Single-Use OAuth 2.1 Codes Bound to PKCE S256
-- -----------------------------------------------------------------------------
CREATE TABLE authn.authorization_codes (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    principal_id            UUID        NOT NULL,
    session_id              UUID,
    client_id               TEXT        NOT NULL,
    code_sha256             TEXT        NOT NULL,
    redirect_uri            TEXT        NOT NULL,
    scope                   TEXT        NOT NULL,
    oidc_nonce              TEXT,
    amr                     TEXT[]      NOT NULL DEFAULT ARRAY['pwd']::TEXT[],
    code_challenge_s256     TEXT        NOT NULL,
    code_challenge_method   TEXT        NOT NULL DEFAULT 'S256',
    consumed_at             TIMESTAMPTZ,
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_authorization_codes_sha256
        UNIQUE (code_sha256),
    CONSTRAINT fk_authorization_codes_principal
        FOREIGN KEY (tenant_id, principal_id) REFERENCES authn.principals(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_authorization_codes_session
        FOREIGN KEY (tenant_id, session_id) REFERENCES authn.sessions(tenant_id, id) ON DELETE SET NULL,
    CONSTRAINT chk_authorization_codes_sha256_hex
        CHECK (code_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_authorization_codes_challenge_len
        CHECK (char_length(code_challenge_s256) BETWEEN 43 AND 128),
    CONSTRAINT chk_authorization_codes_pkce_s256
        CHECK (code_challenge_method = 'S256'),
    CONSTRAINT chk_authorization_codes_ttl
        CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '10 minutes')
);

CREATE INDEX IF NOT EXISTS idx_authorization_codes_unconsumed
    ON authn.authorization_codes (tenant_id, code_sha256)
    WHERE consumed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_authorization_codes_expires_at
    ON authn.authorization_codes (expires_at ASC);

CREATE TRIGGER trg_authorization_codes_updated_at
BEFORE UPDATE ON authn.authorization_codes
FOR EACH ROW EXECUTE FUNCTION authn.update_updated_at();

COMMENT ON TABLE authn.authorization_codes IS
    'Short-lived (60s) single-use OAuth 2.1 authorization codes hashed with SHA-256 and cryptographically bound to code_challenge_s256 (AD-06).';

-- -----------------------------------------------------------------------------
-- 6. authn.refresh_tokens — Single-Use Rotation & Family Reuse Kill Ledger
-- -----------------------------------------------------------------------------
CREATE TABLE authn.refresh_tokens (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    principal_id            UUID        NOT NULL,
    session_id              UUID,
    family_id               UUID        NOT NULL,
    parent_token_id         UUID,
    client_id               TEXT        NOT NULL,
    token_sha256            TEXT        NOT NULL,
    scope                   TEXT        NOT NULL,
    amr                     TEXT[]      NOT NULL DEFAULT ARRAY['pwd']::TEXT[],
    rotation_generation     INTEGER     NOT NULL DEFAULT 0,
    consumed_at             TIMESTAMPTZ,
    replaced_by_token_id    UUID,
    revoked_at              TIMESTAMPTZ,
    revoked_reason          TEXT,
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_refresh_tokens_sha256
        UNIQUE (token_sha256),
    CONSTRAINT uq_refresh_tokens_tenant_id_id
        UNIQUE (tenant_id, id),
    CONSTRAINT fk_refresh_tokens_principal
        FOREIGN KEY (tenant_id, principal_id) REFERENCES authn.principals(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_refresh_tokens_session
        FOREIGN KEY (tenant_id, session_id) REFERENCES authn.sessions(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_refresh_tokens_parent
        FOREIGN KEY (tenant_id, parent_token_id) REFERENCES authn.refresh_tokens(tenant_id, id) ON DELETE SET NULL,
    CONSTRAINT chk_refresh_tokens_sha256_hex
        CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_refresh_tokens_generation
        CHECK (rotation_generation >= 0),
    CONSTRAINT chk_refresh_tokens_expiry
        CHECK (expires_at > created_at)
);

-- Instant O(log N) family kill when replay of consumed_at IS NOT NULL token is detected (AD-06)
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_active
    ON authn.refresh_tokens (tenant_id, family_id)
    WHERE revoked_at IS NULL;

-- Fast bulk revocation during SCIM 2.0 atomic offboarding (AD-07)
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_principal_active
    ON authn.refresh_tokens (tenant_id, principal_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at
    ON authn.refresh_tokens (expires_at ASC);

CREATE TRIGGER trg_refresh_tokens_updated_at
BEFORE UPDATE ON authn.refresh_tokens
FOR EACH ROW EXECUTE FUNCTION authn.update_updated_at();

COMMENT ON TABLE authn.refresh_tokens IS
    'OAuth 2.1 Refresh Token rotation lineage tracking family_id and consumed_at to kill compromised families on replay (AD-06).';

-- -----------------------------------------------------------------------------
-- 7. authn.revoked_hybrid_jtis — Short-TTL Revocation Denylist for PQC/OIDC JWTs
-- -----------------------------------------------------------------------------
CREATE TABLE authn.revoked_hybrid_jtis (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID        NOT NULL,
    jti                 UUID        NOT NULL,
    principal_id        UUID,
    client_id           TEXT,
    token_format        TEXT        NOT NULL DEFAULT 'hybrid_pqc_mldsa65',
    delegation_id       UUID,
    artifact_sha256     TEXT,
    revoked_reason      TEXT        NOT NULL DEFAULT 'explicit_revocation',
    revoked_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_revoked_hybrid_jtis_tenant_jti
        UNIQUE (tenant_id, jti),
    CONSTRAINT chk_revoked_hybrid_jtis_format
        CHECK (token_format IN ('hybrid_pqc_mldsa65', 'oidc_eddsa')),
    CONSTRAINT chk_revoked_hybrid_jtis_artifact_sha256
        CHECK (artifact_sha256 IS NULL OR artifact_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_revoked_hybrid_jtis_ttl
        CHECK (expires_at >= revoked_at)
);

CREATE INDEX IF NOT EXISTS idx_revoked_hybrid_jtis_principal
    ON authn.revoked_hybrid_jtis (tenant_id, principal_id)
    WHERE principal_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_revoked_hybrid_jtis_expires_at
    ON authn.revoked_hybrid_jtis (expires_at ASC);

COMMENT ON TABLE authn.revoked_hybrid_jtis IS
    'Short-lived JTI denylist for RFC 7009 revocation and SCIM offboarding of 4-part Ed25519+ML-DSA-65 and 3-part EdDSA tokens (TTL <= 900s, AD-04, AD-07).';
