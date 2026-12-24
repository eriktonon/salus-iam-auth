-- V8__least_privilege_db_roles.sql
-- Purpose: Provision executable least-privilege capability group roles (NOLOGIN,
-- zero hardcoded passwords) for iam-server, iam-worker, and read-only SIEM auditor,
-- enforcing statement/idle timeouts and WORM append-only grants on audit.* (remediating F-06).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_server_role') THEN
        CREATE ROLE sovereign_iam_server_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_worker_role') THEN
        CREATE ROLE sovereign_iam_worker_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_auditor_ro_role') THEN
        CREATE ROLE sovereign_iam_auditor_ro_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

ALTER ROLE sovereign_iam_server_role SET statement_timeout = '3s';
ALTER ROLE sovereign_iam_server_role SET idle_in_transaction_session_timeout = '2s';
ALTER ROLE sovereign_iam_worker_role SET statement_timeout = '15s';
ALTER ROLE sovereign_iam_worker_role SET idle_in_transaction_session_timeout = '5s';
ALTER ROLE sovereign_iam_auditor_ro_role SET statement_timeout = '10s';
ALTER ROLE sovereign_iam_auditor_ro_role SET default_transaction_read_only = on;

GRANT USAGE ON SCHEMA kernel, tenants, defense, authn, federation, authz, audit
    TO sovereign_iam_server_role, sovereign_iam_worker_role;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON ALL TABLES IN SCHEMA kernel, tenants, defense, authn, federation, authz
    TO sovereign_iam_server_role, sovereign_iam_worker_role;

GRANT USAGE, SELECT
    ON ALL SEQUENCES IN SCHEMA authz, audit
    TO sovereign_iam_server_role, sovereign_iam_worker_role;

-- Enforce WORM append-only privileges on audit.* (AD-10: zero UPDATE/DELETE/TRUNCATE)
REVOKE ALL ON ALL TABLES IN SCHEMA audit
    FROM PUBLIC, sovereign_iam_server_role, sovereign_iam_worker_role, sovereign_iam_auditor_ro_role;

GRANT SELECT, INSERT ON audit.events TO sovereign_iam_server_role, sovereign_iam_worker_role;
GRANT SELECT ON audit.worm_anchors TO sovereign_iam_server_role;
GRANT SELECT, INSERT ON audit.worm_anchors TO sovereign_iam_worker_role;

GRANT USAGE ON SCHEMA audit, tenants TO sovereign_iam_auditor_ro_role;
GRANT SELECT ON audit.events, audit.worm_anchors, tenants.signing_keys TO sovereign_iam_auditor_ro_role;
