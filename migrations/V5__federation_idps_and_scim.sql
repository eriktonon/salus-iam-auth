-- =============================================================================
-- Migration: V5__federation_idps_and_scim.sql
-- Bounded Context: crates/bc-federation-scim (schema: federation)
-- Architecture Refs: AD-03 (7-Schema Isolation, Zero Pool Hold on I/O),
--                    AD-07 (Anti-Auto-Merge Immutable Subject Key & SCIM 2.0
--                    Atomic Offboarding)
-- Security: auto_merge_by_email is strictly forbidden at DB constraint level
--           (CHECK (auto_merge_by_email = FALSE)). All upstream secrets are
--           stored exclusively as Vault URI references; SCIM tokens are
--           SHA-256 hashed. Zero cross-schema FKs.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE SCHEMA IF NOT EXISTS federation;

COMMENT ON SCHEMA federation IS
    'Upstream Federation Broker (Entra ID, AD LDAPS :636, GitHub, Google Workspace, Generic OIDC) with strict anti-auto-merge invariants and SCIM 2.0 provisioning (AD-07).';

CREATE OR REPLACE FUNCTION federation.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 1. federation.identity_providers — Upstream OIDC / LDAPS / SCIM Connectors
-- -----------------------------------------------------------------------------
CREATE TABLE federation.identity_providers (
    id                              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                       UUID        NOT NULL,
    provider_kind                   TEXT        NOT NULL,
    name                            TEXT        NOT NULL,
    enabled                         BOOLEAN     NOT NULL DEFAULT TRUE,
    issuer_or_ldaps_url             TEXT        NOT NULL,
    client_id_or_bind_dn            TEXT        NOT NULL,
    base_dn                         TEXT,
    ldap_user_filter_template       TEXT,
    hosted_domain                   TEXT,
    require_email_verified          BOOLEAN     NOT NULL DEFAULT TRUE,
    allowed_github_orgs             TEXT[]      NOT NULL DEFAULT '{}',
    scopes                          TEXT[]      NOT NULL DEFAULT ARRAY['openid', 'profile', 'email']::TEXT[],
    pkce_s256_required              BOOLEAN     NOT NULL DEFAULT TRUE,
    immutable_subject_claim         TEXT        NOT NULL,
    auto_merge_by_email             BOOLEAN     NOT NULL DEFAULT FALSE,
    secret_vault_ref                TEXT        NOT NULL,
    scim_bearer_vault_ref           TEXT,
    tls_ca_bundle_vault_ref         TEXT,
    created_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_identity_providers_tenant_name
        UNIQUE (tenant_id, name),
    CONSTRAINT uq_identity_providers_tenant_id_id
        UNIQUE (tenant_id, id),
    CONSTRAINT chk_identity_providers_kind
        CHECK (provider_kind IN ('entra_oidc_scim', 'ad_ldaps', 'github_oidc', 'google_oidc', 'generic_oidc')),
    CONSTRAINT chk_identity_providers_name_len
        CHECK (char_length(btrim(name)) BETWEEN 2 AND 80),
    CONSTRAINT chk_identity_providers_immutable_claim
        CHECK (immutable_subject_claim IN ('oid', 'objectGUID', 'id', 'sub')),
    CONSTRAINT chk_identity_providers_auto_merge_forbidden
        CHECK (auto_merge_by_email = FALSE),
    CONSTRAINT chk_identity_providers_pkce_s256
        CHECK (provider_kind = 'ad_ldaps' OR pkce_s256_required = TRUE),
    CONSTRAINT chk_identity_providers_google_hd_required
        CHECK (
            provider_kind <> 'google_oidc'
            OR (hosted_domain IS NOT NULL AND char_length(btrim(hosted_domain)) >= 3 AND require_email_verified = TRUE)
        ),
    CONSTRAINT chk_identity_providers_ad_ldaps_dn
        CHECK (
            provider_kind <> 'ad_ldaps'
            OR (
                base_dn IS NOT NULL
                AND char_length(btrim(base_dn)) >= 3
                AND issuer_or_ldaps_url LIKE 'ldaps://%'
            )
        ),
    CONSTRAINT chk_identity_providers_vault_ref_non_empty
        CHECK (char_length(btrim(secret_vault_ref)) >= 8)
);

CREATE INDEX IF NOT EXISTS idx_identity_providers_tenant_enabled
    ON federation.identity_providers (tenant_id, created_at DESC)
    WHERE enabled = TRUE;

CREATE TRIGGER trg_identity_providers_updated_at
BEFORE UPDATE ON federation.identity_providers
FOR EACH ROW EXECUTE FUNCTION federation.update_updated_at();

COMMENT ON TABLE federation.identity_providers IS
    'Upstream OIDC / LDAPS :636 / SCIM connectors referencing Vault secrets and forbidding auto_merge_by_email (AD-07).';

-- -----------------------------------------------------------------------------
-- 2. federation.linked_identities — Canonical Immutable Federated Subject Links
-- -----------------------------------------------------------------------------
CREATE TABLE federation.linked_identities (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    idp_id                  UUID        NOT NULL,
    principal_id            UUID        NOT NULL,
    issuer                  TEXT        NOT NULL,
    immutable_sub           TEXT        NOT NULL,
    scim_external_id        TEXT,
    external_username       TEXT,
    external_email          TEXT,
    external_display_name   TEXT,
    raw_claims_metadata     JSONB       NOT NULL DEFAULT '{}'::JSONB,
    provisioning_source     TEXT        NOT NULL DEFAULT 'federation_jit',
    active                  BOOLEAN     NOT NULL DEFAULT TRUE,
    last_authenticated_at   TIMESTAMPTZ,
    deprovisioned_at        TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_linked_identities_canonical_subject
        UNIQUE (tenant_id, idp_id, issuer, immutable_sub),
    CONSTRAINT uq_linked_identities_tenant_id_id
        UNIQUE (tenant_id, id),
    CONSTRAINT fk_linked_identities_idp
        FOREIGN KEY (tenant_id, idp_id) REFERENCES federation.identity_providers(tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT chk_linked_identities_issuer_non_empty
        CHECK (char_length(btrim(issuer)) >= 3),
    CONSTRAINT chk_linked_identities_sub_non_empty
        CHECK (char_length(btrim(immutable_sub)) >= 1),
    CONSTRAINT chk_linked_identities_source
        CHECK (provisioning_source IN ('federation_jit', 'scim_v2', 'explicit_link'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_linked_identities_scim_external_id
    ON federation.linked_identities (tenant_id, idp_id, scim_external_id)
    WHERE scim_external_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_linked_identities_principal
    ON federation.linked_identities (tenant_id, principal_id);

CREATE TRIGGER trg_linked_identities_updated_at
BEFORE UPDATE ON federation.linked_identities
FOR EACH ROW EXECUTE FUNCTION federation.update_updated_at();

COMMENT ON TABLE federation.linked_identities IS
    'Immutable federated subject bindings keyed strictly by (tenant_id, idp_id, issuer, immutable_sub) preventing email-collision Account Takeover (AD-07).';

-- -----------------------------------------------------------------------------
-- 3. federation.scim_tokens — Scoped SCIM 2.0 Provisioning Bearer Tokens
-- -----------------------------------------------------------------------------
CREATE TABLE federation.scim_tokens (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID        NOT NULL,
    idp_id              UUID,
    name                TEXT        NOT NULL,
    token_sha256        TEXT        NOT NULL,
    vault_seal_ref      TEXT,
    scopes              TEXT[]      NOT NULL DEFAULT ARRAY['scim:users:write', 'scim:groups:write']::TEXT[],
    status              TEXT        NOT NULL DEFAULT 'active',
    last_used_at        TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_scim_tokens_sha256
        UNIQUE (token_sha256),
    CONSTRAINT fk_scim_tokens_idp
        FOREIGN KEY (tenant_id, idp_id) REFERENCES federation.identity_providers(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_scim_tokens_name_len
        CHECK (char_length(btrim(name)) BETWEEN 2 AND 80),
    CONSTRAINT chk_scim_tokens_sha256_hex
        CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_scim_tokens_scopes_non_empty
        CHECK (cardinality(scopes) >= 1),
    CONSTRAINT chk_scim_tokens_status
        CHECK (status IN ('active', 'revoked', 'expired')),
    CONSTRAINT chk_scim_tokens_expiry
        CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_scim_tokens_active_covering
    ON federation.scim_tokens (token_sha256)
    INCLUDE (tenant_id, idp_id, scopes, expires_at)
    WHERE status = 'active';

CREATE TRIGGER trg_scim_tokens_updated_at
BEFORE UPDATE ON federation.scim_tokens
FOR EACH ROW EXECUTE FUNCTION federation.update_updated_at();

COMMENT ON TABLE federation.scim_tokens IS
    'Dedicated SCIM 2.0 bearer tokens persisted as SHA-256 digests with Vault seal metadata (AD-07).';

-- -----------------------------------------------------------------------------
-- 4. federation.scim_groups — Provisioned SCIM 2.0 Directory Groups
-- -----------------------------------------------------------------------------
CREATE TABLE federation.scim_groups (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID        NOT NULL,
    idp_id              UUID,
    external_id         TEXT,
    display_name        TEXT        NOT NULL,
    active              BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_scim_groups_tenant_display_name
        UNIQUE (tenant_id, display_name),
    CONSTRAINT uq_scim_groups_tenant_id_id
        UNIQUE (tenant_id, id),
    CONSTRAINT fk_scim_groups_idp
        FOREIGN KEY (tenant_id, idp_id) REFERENCES federation.identity_providers(tenant_id, id) ON DELETE SET NULL,
    CONSTRAINT chk_scim_groups_display_name_len
        CHECK (char_length(btrim(display_name)) BETWEEN 1 AND 120)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_scim_groups_external_id
    ON federation.scim_groups (tenant_id, external_id)
    WHERE external_id IS NOT NULL;

CREATE TRIGGER trg_scim_groups_updated_at
BEFORE UPDATE ON federation.scim_groups
FOR EACH ROW EXECUTE FUNCTION federation.update_updated_at();

COMMENT ON TABLE federation.scim_groups IS
    'SCIM 2.0 RFC 7643 Group resources synchronized from corporate identity directories.';

-- -----------------------------------------------------------------------------
-- 5. federation.scim_group_members — SCIM 2.0 Group Membership Mappings
-- -----------------------------------------------------------------------------
CREATE TABLE federation.scim_group_members (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID        NOT NULL,
    scim_group_id           UUID        NOT NULL,
    principal_id            UUID        NOT NULL,
    linked_identity_id      UUID,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_scim_group_members_membership
        UNIQUE (tenant_id, scim_group_id, principal_id),
    CONSTRAINT fk_scim_group_members_group
        FOREIGN KEY (tenant_id, scim_group_id) REFERENCES federation.scim_groups(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_scim_group_members_linked_identity
        FOREIGN KEY (tenant_id, linked_identity_id) REFERENCES federation.linked_identities(tenant_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_scim_group_members_principal
    ON federation.scim_group_members (tenant_id, principal_id);

CREATE TRIGGER trg_scim_group_members_updated_at
BEFORE UPDATE ON federation.scim_group_members
FOR EACH ROW EXECUTE FUNCTION federation.update_updated_at();

COMMENT ON TABLE federation.scim_group_members IS
    'Many-to-many SCIM 2.0 group memberships bridging corporate directories to Zanzibar group#member tuples.';
