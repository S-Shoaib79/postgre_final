-- ============================================================================
-- The client's Secure-ERMS access rules, loaded into the main flow's "erms":
--
--   psql -U postgres -d erms -f 04_security.sql        (after 03_tenant_data.sql)
--
--   1. table permissions    secure_erms/pack/baseline_01_table_rbac.sql
--   2. column permissions   secure_erms/pack/baseline_02_column_rbac.sql
--   3. row-level security   secure_erms/pack/baseline_01_rls.sql
--
-- The files are loaded unchanged. They create the six erms_* database roles
-- (server-wide, created only if missing) and make every tenant table show
-- only the rows of the tenant (and, for EMPLOYEE, the employee) set in the
-- session context:
--
--   SET ROLE erms_hr_manager;          -- the user's ERMS role
--   SET erms.tenant_id = '1001';       -- their tenant
--   SET erms.employee_id = '3103';     -- their employee row
--
-- Missing context = no rows. The trusted service that signs users in must set
-- these; users must not be able to run their own SQL (see baseline_01_rls.sql).
--
-- The runtime security hooks are not affected: they run as the session user,
-- and the setup and tests connect as postgres, a superuser, which RLS skips.
-- user_asset_map (the AM keys) is granted to no erms_* role.
--
-- Loads only once per database: a second run does nothing.
-- Test: psql -U postgres -d erms -f test_erms_security.sql
-- ============================================================================
\set ON_ERROR_STOP 1

SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'erms_security') AS erms_rules_loaded \gset
\if :erms_rules_loaded
\echo 04_security.sql: the Secure-ERMS rules are already in this database; nothing to do.
\else
\ir ../secure_erms/pack/baseline_01_table_rbac.sql
\ir ../secure_erms/pack/baseline_02_column_rbac.sql
\ir ../secure_erms/pack/baseline_01_rls.sql
REVOKE ALL ON TABLE user_asset_map FROM PUBLIC;
\echo 04_security.sql: table permissions, column permissions and row-level security loaded.
\endif
