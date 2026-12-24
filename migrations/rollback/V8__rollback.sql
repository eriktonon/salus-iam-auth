-- V8__rollback.sql
-- Rollback for V8__least_privilege_db_roles.sql

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_auditor_ro_role') THEN
        REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA audit, tenants FROM sovereign_iam_auditor_ro_role;
        REVOKE USAGE ON SCHEMA audit, tenants FROM sovereign_iam_auditor_ro_role;
        DROP ROLE sovereign_iam_auditor_ro_role;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_worker_role') THEN
        REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA kernel, tenants, defense, authn, federation, authz, audit FROM sovereign_iam_worker_role;
        REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA authz, audit FROM sovereign_iam_worker_role;
        REVOKE USAGE ON SCHEMA kernel, tenants, defense, authn, federation, authz, audit FROM sovereign_iam_worker_role;
        DROP ROLE sovereign_iam_worker_role;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sovereign_iam_server_role') THEN
        REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA kernel, tenants, defense, authn, federation, authz, audit FROM sovereign_iam_server_role;
        REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA authz, audit FROM sovereign_iam_server_role;
        REVOKE USAGE ON SCHEMA kernel, tenants, defense, authn, federation, authz, audit FROM sovereign_iam_server_role;
        DROP ROLE sovereign_iam_server_role;
    END IF;
END
$$;
