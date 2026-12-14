-- Secure-ERMS | PostgreSQL TABLE-LEVEL RBAC baseline | Requirements Rev 2.0 (2026-11-11)
-- Run as trusted schema owner / migration administrator AFTER schema.sql.
-- Scope: public schema and EXACTLY the ten Secure-ERMS tables; NOT RLS, AM, or identity proof.
-- Conservative: SELECT on employees only where BOTH DoB & SSN are eligible; NO full-table
-- INSERT/UPDATE on tenant-bound tables or credentials. Column supplements in 02 are REQUIRED
-- for selected application functions. No DELETE/TRUNCATE/REFERENCES/TRIGGER privileges.
-- Role membership is managed separately by a trusted authenticator; do NOT grant the six
-- roles to the same pooled login with automatic inheritance, or trust client-set role/tenant.
-- Privileges of table owners, superusers, BYPASSRLS roles or inherited grants override this.
-- Preflight: inspect memberships, PUBLIC grants and pre-existing ACLs before use.
BEGIN;
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'erms_tenant_admin') THEN CREATE ROLE erms_tenant_admin NOLOGIN NOINHERIT NOBYPASSRLS; END IF; END $$;
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'erms_hr_admin') THEN CREATE ROLE erms_hr_admin NOLOGIN NOINHERIT NOBYPASSRLS; END IF; END $$;
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'erms_hr_manager') THEN CREATE ROLE erms_hr_manager NOLOGIN NOINHERIT NOBYPASSRLS; END IF; END $$;
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'erms_dept_manager') THEN CREATE ROLE erms_dept_manager NOLOGIN NOINHERIT NOBYPASSRLS; END IF; END $$;
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'erms_payroll_officer') THEN CREATE ROLE erms_payroll_officer NOLOGIN NOINHERIT NOBYPASSRLS; END IF; END $$;
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'erms_employee') THEN CREATE ROLE erms_employee NOLOGIN NOINHERIT NOBYPASSRLS; END IF; END $$;

-- Restrict this application set only; do not touch other schemas or tables.
REVOKE ALL PRIVILEGES ON TABLE public.roles FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.roles FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.roles FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.roles FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.roles FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.roles FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.roles FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.protected_type_catalog FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.protected_type_catalog FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.protected_type_catalog FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.protected_type_catalog FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.protected_type_catalog FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.protected_type_catalog FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.protected_type_catalog FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.role_protected_type_permissions FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.role_protected_type_permissions FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.role_protected_type_permissions FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.role_protected_type_permissions FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.role_protected_type_permissions FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.role_protected_type_permissions FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.role_protected_type_permissions FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.tenants FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.tenants FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.tenants FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.tenants FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.tenants FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.tenants FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.tenants FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.departments FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.departments FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.departments FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.departments FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.departments FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.departments FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.departments FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.employees FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.employees FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.employees FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.employees FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.employees FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.employees FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.employees FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.user_accounts FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.user_accounts FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.user_accounts FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.user_accounts FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.user_accounts FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.user_accounts FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.user_accounts FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.compensation FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.compensation FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.compensation FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.compensation FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.compensation FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.compensation FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.compensation FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.bank_accounts FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.bank_accounts FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.bank_accounts FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.bank_accounts FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.bank_accounts FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.bank_accounts FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.bank_accounts FROM erms_employee;
REVOKE ALL PRIVILEGES ON TABLE public.asset_owner_assignments FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.asset_owner_assignments FROM erms_tenant_admin;
REVOKE ALL PRIVILEGES ON TABLE public.asset_owner_assignments FROM erms_hr_admin;
REVOKE ALL PRIVILEGES ON TABLE public.asset_owner_assignments FROM erms_hr_manager;
REVOKE ALL PRIVILEGES ON TABLE public.asset_owner_assignments FROM erms_dept_manager;
REVOKE ALL PRIVILEGES ON TABLE public.asset_owner_assignments FROM erms_payroll_officer;
REVOKE ALL PRIVILEGES ON TABLE public.asset_owner_assignments FROM erms_employee;

-- Runtime access to objects in public; no CREATE privilege assigned.
GRANT USAGE ON SCHEMA public TO erms_tenant_admin, erms_hr_admin, erms_hr_manager, erms_dept_manager, erms_payroll_officer, erms_employee;

-- TENANT_ADMIN
GRANT SELECT ON TABLE public.roles TO erms_tenant_admin;
-- HR_ADMIN
GRANT SELECT ON TABLE public.roles TO erms_hr_admin;
GRANT SELECT ON TABLE public.protected_type_catalog TO erms_hr_admin;
GRANT SELECT ON TABLE public.role_protected_type_permissions TO erms_hr_admin;
GRANT SELECT ON TABLE public.departments TO erms_hr_admin;
GRANT SELECT ON TABLE public.employees TO erms_hr_admin;
-- HR_MANAGER
GRANT SELECT ON TABLE public.roles TO erms_hr_manager;
GRANT SELECT ON TABLE public.departments TO erms_hr_manager;
GRANT SELECT ON TABLE public.employees TO erms_hr_manager;
GRANT SELECT ON TABLE public.compensation TO erms_hr_manager;
-- DEPT_MANAGER
GRANT SELECT ON TABLE public.roles TO erms_dept_manager;
GRANT SELECT ON TABLE public.departments TO erms_dept_manager;
-- PAYROLL_OFFICER
GRANT SELECT ON TABLE public.roles TO erms_payroll_officer;
GRANT SELECT ON TABLE public.departments TO erms_payroll_officer;
GRANT SELECT ON TABLE public.compensation TO erms_payroll_officer;
GRANT SELECT ON TABLE public.bank_accounts TO erms_payroll_officer;
-- EMPLOYEE
GRANT SELECT ON TABLE public.roles TO erms_employee;
GRANT SELECT ON TABLE public.departments TO erms_employee;
GRANT SELECT ON TABLE public.compensation TO erms_employee;
GRANT SELECT ON TABLE public.bank_accounts TO erms_employee;
COMMIT;
