-- =============================================================================
-- Migration: V9__auth2027_dpop_xwing_and_consent.sql
-- Bounded Contexts: crates/bc-tenants (schema: tenants),
--                   crates/bc-authn-oidc (schema: authn)
-- Architecture Refs: AD-03 (7-Schema Isolation — Zero Cross-Schema FKs),
--                    AD-11 (Post-Quantum DPoP RFC 9449 + RFC 9700 < 8 KB Budget),
--                    AD-12 (RFC 10073 id-MLDSA65-Ed25519-SHA512 + RFC 9964 AKP +
--                           RFC 9864 Ed25519 + RFC 6238 §5.2 Atomic TOTP Anti-Replay),
--                    AD-13 (CFRG X-Wing Hybrid KEM + NIST SP 800-227 MAL-BIND),
--                    AD-14 (Zero-CDN WCAG 2.1 AA Hosted Login & OIDC Consent UI)
-- DB_SAFEGUARD:      Execute ./scripts/db-backup.sh --tag pre-v9 BEFORE applying
--                    this migration in staging/production environments.
--                    Inverse rollback: migrations/rollback/V9__rollback.sql.
-- Security:          Zero cross-schema FKs; zero hardcoded credentials or secrets;
--                    least-privilege DML grants restricted to V8 capability roles.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. tenants.signing_keys — Extend Suite CHECK Constraints for Auth 2027 Suites
--    Preserves all v1.0.0 suite IDs while enabling RFC 10073 non-separable
--    composite signatures, RFC 9964 pure ML-DSA-65 AKP, RFC 9864 Ed25519, and
--    CFRG X-Wing + NIST SP 800-227 MAL-BIND envelope encryption.
-- -----------------------------------------------------------------------------
ALTER TABLE tenants.signing_keys
    DROP CONSTRAINT IF EXISTS chk_signing_keys_pub_by_suite,
    DROP CONSTRAINT IF EXISTS chk_signing_keys_kem_suite,
    DROP CONSTRAINT IF EXISTS chk_signing_keys_suite_id;

ALTER TABLE tenants.signing_keys
    ADD CONSTRAINT chk_signing_keys_suite_id
        CHECK (
            suite_id IN (
                -- v1.0.0 foundational suites
                'Ed25519+ML-DSA-65',
                'SLH-DSA-SHAKE-128f',
                'EdDSA-Ed25519',
                -- v1.1.0 Auth 2027 suites (AD-12, AD-13)
                'MLDSA65-Ed25519-SHA512',
                'IdMldsa65Ed25519-SHA512',
                'id-MLDSA65-Ed25519-SHA512',
                'ML-DSA-65',
                'Ed25519',
                'X-Wing-Draft06+AES-256-GCM',
                'X-Wing-Draft11+AES-256-GCM',
                'X-Wing+AES-256-GCM',
                'X-Wing'
            )
        ),
    ADD CONSTRAINT chk_signing_keys_kem_suite
        CHECK (
            kem_envelope_suite IN (
                -- v1.0.0 ML-KEM hybrid envelope suites
                'X25519+ML-KEM-768+AES-256-GCM',
                'X25519+ML-KEM-1024+AES-256-GCM',
                -- v1.1.0 CFRG X-Wing + NIST SP 800-227 MAL-BIND suites (AD-13)
                'X-Wing-Draft06+AES-256-GCM',
                'X-Wing-Draft11+AES-256-GCM',
                'X-Wing+AES-256-GCM',
                'X-Wing'
            )
        ),
    ADD CONSTRAINT chk_signing_keys_pub_by_suite
        CHECK (
            (suite_id = 'Ed25519+ML-DSA-65' AND ed25519_pub_b64u IS NOT NULL AND mldsa65_pub_b64u IS NOT NULL)
            OR (suite_id = 'SLH-DSA-SHAKE-128f' AND slh_dsa_pub_b64u IS NOT NULL)
            OR (suite_id = 'EdDSA-Ed25519' AND ed25519_pub_b64u IS NOT NULL)
            OR (
                suite_id IN (
                    'MLDSA65-Ed25519-SHA512',
                    'IdMldsa65Ed25519-SHA512',
                    'id-MLDSA65-Ed25519-SHA512',
                    'ML-DSA-65',
                    'Ed25519',
                    'X-Wing-Draft06+AES-256-GCM',
                    'X-Wing-Draft11+AES-256-GCM',
                    'X-Wing+AES-256-GCM',
                    'X-Wing'
                )
                AND public_jwk_pqc IS NOT NULL
            )
        );

COMMENT ON COLUMN tenants.signing_keys.suite_id IS
    'Active signature/key algorithm suite identifier supporting v1.0.0 suites and Auth 2027 RFC 10073 / RFC 9964 / RFC 9864 / X-Wing suites (AD-02, AD-12, AD-13).';

COMMENT ON COLUMN tenants.signing_keys.kem_envelope_suite IS
    'Hybrid KEM + AEAD envelope suite sealing private key material (X25519+ML-KEM-768/1024 or X-Wing MAL-BIND + AES-256-GCM per AD-02, AD-13).';

-- -----------------------------------------------------------------------------
-- 2. tenants.client_apps — Per-Client DPoP & First-Party Consent Policies
--    Uses PostgreSQL 16 fast metadata-only attmissingval catalog addition (O(1),
--    zero full-table rewrite).
-- -----------------------------------------------------------------------------
ALTER TABLE tenants.client_apps
    ADD COLUMN IF NOT EXISTS require_dpop BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS first_party_skip_consent BOOLEAN NOT NULL DEFAULT TRUE;

COMMENT ON COLUMN tenants.client_apps.require_dpop IS
    'When TRUE, strictly enforces RFC 9449 DPoP sender-constrained proofs across PAR, authorization code exchange, and refresh token rotation (AD-11).';

COMMENT ON COLUMN tenants.client_apps.first_party_skip_consent IS
    'When TRUE (default for trusted first-party apps), Hosted Login UI skips interactive OIDC scope consent prompts; set FALSE for third-party RPs (AD-14).';

-- -----------------------------------------------------------------------------
-- 3. authn.{par_requests, authorization_codes, refresh_tokens} — RFC 9449 DPoP
--    JWK Thumbprint Binding (dpop_jkt) + Selective Partial B-Tree Indexes
--    Note: For high-traffic zero-downtime live hot-patching outside a TX block,
--    operators may pre-build these indexes with CREATE INDEX CONCURRENTLY.
-- -----------------------------------------------------------------------------
ALTER TABLE authn.par_requests
    ADD COLUMN IF NOT EXISTS dpop_jkt VARCHAR(128);

ALTER TABLE authn.par_requests
    DROP CONSTRAINT IF EXISTS chk_par_requests_dpop_jkt_non_empty,
    ADD CONSTRAINT chk_par_requests_dpop_jkt_non_empty
        CHECK (dpop_jkt IS NULL OR char_length(btrim(dpop_jkt)) >= 1);

CREATE INDEX IF NOT EXISTS idx_par_requests_dpop_jkt
    ON authn.par_requests (dpop_jkt)
    WHERE dpop_jkt IS NOT NULL;

COMMENT ON COLUMN authn.par_requests.dpop_jkt IS
    'Optional RFC 9449 / RFC 7638 Base64URL JWK SHA-256 thumbprint binding the Pushed Authorization Request to the presenter DPoP keypair (AD-11).';

ALTER TABLE authn.authorization_codes
    ADD COLUMN IF NOT EXISTS dpop_jkt VARCHAR(128);

ALTER TABLE authn.authorization_codes
    DROP CONSTRAINT IF EXISTS chk_authorization_codes_dpop_jkt_non_empty,
    ADD CONSTRAINT chk_authorization_codes_dpop_jkt_non_empty
        CHECK (dpop_jkt IS NULL OR char_length(btrim(dpop_jkt)) >= 1);

CREATE INDEX IF NOT EXISTS idx_authorization_codes_dpop_jkt
    ON authn.authorization_codes (dpop_jkt)
    WHERE dpop_jkt IS NOT NULL;

COMMENT ON COLUMN authn.authorization_codes.dpop_jkt IS
    'RFC 9449 §10 JWK thumbprint carried from PAR/authorize into the single-use authorization code to prevent code-injection across DPoP keys (AD-11).';

ALTER TABLE authn.refresh_tokens
    ADD COLUMN IF NOT EXISTS dpop_jkt VARCHAR(128);

ALTER TABLE authn.refresh_tokens
    DROP CONSTRAINT IF EXISTS chk_refresh_tokens_dpop_jkt_non_empty,
    ADD CONSTRAINT chk_refresh_tokens_dpop_jkt_non_empty
        CHECK (dpop_jkt IS NULL OR char_length(btrim(dpop_jkt)) >= 1);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_dpop_jkt
    ON authn.refresh_tokens (dpop_jkt)
    WHERE dpop_jkt IS NOT NULL;

COMMENT ON COLUMN authn.refresh_tokens.dpop_jkt IS
    'RFC 9449 sender-constrained JWK thumbprint binding refresh token rotation lineage for public and DPoP-enforced confidential clients (AD-11).';

-- -----------------------------------------------------------------------------
-- 4. authn.oidc_consents — Per-Principal OIDC Scope Approval Ledger (AD-14)
--    Zero cross-schema FK to tenants.* (AD-03 strict schema boundary).
--    Critical DQL / UPSERT pattern (validated for Index Scan via uq constraint):
--      EXPLAIN (ANALYZE, BUFFERS)
--      INSERT INTO authn.oidc_consents (id, tenant_id, principal_id, client_id, granted_scopes)
--      VALUES ($1, $2, $3, $4, $5)
--      ON CONFLICT (tenant_id, principal_id, client_id)
--      DO UPDATE SET granted_scopes = EXCLUDED.granted_scopes, updated_at = NOW()
--      RETURNING id, granted_scopes, updated_at;
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS authn.oidc_consents (
    id              UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID            NOT NULL,
    principal_id    UUID            NOT NULL,
    client_id       VARCHAR(128)    NOT NULL,
    granted_scopes  TEXT            NOT NULL,
    created_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_oidc_consents_tenant_principal_client
        UNIQUE (tenant_id, principal_id, client_id),
    CONSTRAINT fk_oidc_consents_principal
        FOREIGN KEY (principal_id) REFERENCES authn.principals(id) ON DELETE CASCADE,
    CONSTRAINT chk_oidc_consents_client_id_non_empty
        CHECK (char_length(btrim(client_id)) BETWEEN 1 AND 128),
    CONSTRAINT chk_oidc_consents_granted_scopes_non_empty
        CHECK (char_length(btrim(granted_scopes)) >= 1)
);

-- Eliminates Seq Scan on authn.oidc_consents during ON DELETE CASCADE from authn.principals(id)
CREATE INDEX IF NOT EXISTS idx_oidc_consents_principal_id
    ON authn.oidc_consents (principal_id);

DROP TRIGGER IF EXISTS trg_oidc_consents_updated_at ON authn.oidc_consents;
CREATE TRIGGER trg_oidc_consents_updated_at
BEFORE UPDATE ON authn.oidc_consents
FOR EACH ROW EXECUTE FUNCTION authn.update_updated_at();

COMMENT ON TABLE authn.oidc_consents IS
    'Remembered OIDC user consent grants keyed by (tenant_id, principal_id, client_id) for the Zero-CDN WCAG 2.1 AA Hosted Consent UI, with zero cross-schema FKs (AD-03, AD-14).';

-- -----------------------------------------------------------------------------
-- 5. authn.principals.totp_last_used_step — Atomic RFC 6238 §5.2 Anti-Replay
--    Critical atomic anti-replay DQL across stateless horizontal replicas:
--      EXPLAIN (ANALYZE, BUFFERS)
--      UPDATE authn.principals
--      SET totp_last_used_step = $3, last_login_at = NOW()
--      WHERE tenant_id = $1 AND id = $2
--        AND (totp_last_used_step IS NULL OR totp_last_used_step < $3)
--      RETURNING id;
--    -> Index Scan using uq_principals_tenant_id_id (1 row lock, 0 replay window).
-- -----------------------------------------------------------------------------
ALTER TABLE authn.principals
    ADD COLUMN IF NOT EXISTS totp_last_used_step BIGINT;

ALTER TABLE authn.principals
    DROP CONSTRAINT IF EXISTS chk_principals_totp_last_used_step_non_negative,
    ADD CONSTRAINT chk_principals_totp_last_used_step_non_negative
        CHECK (totp_last_used_step IS NULL OR totp_last_used_step >= 0);

COMMENT ON COLUMN authn.principals.totp_last_used_step IS
    'Monotonic last accepted RFC 6238 TOTP time-step counter enforcing atomic single-use OTP anti-replay across horizontal PostgreSQL client replicas (AD-12).';

-- -----------------------------------------------------------------------------
-- 6. Least-Privilege Runtime Role Grants on authn.oidc_consents (V8 Roles)
-- -----------------------------------------------------------------------------
REVOKE ALL ON TABLE authn.oidc_consents FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_server_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE authn.oidc_consents
            TO sovereign_iam_server_role;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_worker_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE authn.oidc_consents
            TO sovereign_iam_worker_role;
    END IF;
END
$$;
