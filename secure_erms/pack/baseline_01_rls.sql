-- ============================================================================
-- Secure-ERMS | PostgreSQL ROW-LEVEL SECURITY | Requirements Revision 2.0
-- Target: ten-table public schema in secure_erms_schema.sql
-- Install AFTER schema and 01_table_level_rbac.sql + 02_column_level_complement.sql.
-- Run as the owner of the tables / trusted migration administrator.
--
-- SECURITY BOUNDARY - READ BEFORE DEPLOYMENT
-- 1. These policies depend on erms.tenant_id and erms.employee_id set by a
--    TRUSTED service after authenticating the user; PostgreSQL custom GUCs
--    are NOT tamper-proof. A client who can run arbitrary SQL can forge them.
--    Do not expose arbitrary SQL / unrestricted pooled DB sessions to users.
-- 2. Database role identification uses current_user (SET ROLE). Only a trusted
--    connection broker may select an erms_* role. Avoid pooled inheriting
--    privileges from multiple business roles.
-- 3. Missing context fails closed. Identity status, account activation,
--    disabled tenants, authorizations, and Discreet AM are separate gates.
-- 4. Table owners/superusers/BYPASSRLS and SECURITY DEFINER code need separate
--    threat analysis. FORCE RLS is set on tenant tables for owner safety;
--    trusted bootstrap/governance access needs an explicitly reviewed path.
-- 5. The DEPT_MANAGER relationship is DEFERRED by ED-07 / SEC-03: it has NO
--    employee/department visibility policy here (deny-by-default).
-- 6. Asset owner assignment writes are governed externally: ordinary roles
--    have NO RLS policy for that table (deny-by-default).
-- 7. These scripts are RLS, not column GRANTs and not cryptographic AM access.
-- ============================================================================
BEGIN;

CREATE SCHEMA IF NOT EXISTS erms_security;
REVOKE ALL ON SCHEMA erms_security FROM PUBLIC;
GRANT USAGE ON SCHEMA erms_security TO
  erms_tenant_admin, erms_hr_admin, erms_hr_manager,
  erms_dept_manager, erms_payroll_officer, erms_employee;

-- The two helper functions are SECURITY INVOKER. These values are UNTRUSTED
-- unless the calling service establishes and protects the DB session boundary.
-- NULL for missing/empty/non-numeric values makes equality predicates deny.
CREATE OR REPLACE FUNCTION erms_security.context_tenant_id()
RETURNS BIGINT LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog AS $$
  SELECT CASE WHEN current_setting('erms.tenant_id', true) ~ '^[0-9]+$'
              THEN current_setting('erms.tenant_id', true)::BIGINT
              ELSE NULL::BIGINT END
$$;
CREATE OR REPLACE FUNCTION erms_security.context_employee_id()
RETURNS BIGINT LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog AS $$
  SELECT CASE WHEN current_setting('erms.employee_id', true) ~ '^[0-9]+$'
              THEN current_setting('erms.employee_id', true)::BIGINT
              ELSE NULL::BIGINT END
$$;
REVOKE ALL ON FUNCTION erms_security.context_tenant_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION erms_security.context_employee_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION erms_security.context_tenant_id(),
  erms_security.context_employee_id() TO
  erms_tenant_admin, erms_hr_admin, erms_hr_manager,
  erms_dept_manager, erms_payroll_officer, erms_employee;

-- Fail closed for tenant tables; no RLS on three application-wide catalogs:
-- roles, protected_type_catalog and role_protected_type_permissions. The
-- shared metadata catalogs are governed by ordinary GRANTs, not tenant scope.
ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE public.departments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.departments FORCE ROW LEVEL SECURITY;
ALTER TABLE public.employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.employees FORCE ROW LEVEL SECURITY;
ALTER TABLE public.user_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE public.compensation ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.compensation FORCE ROW LEVEL SECURITY;
ALTER TABLE public.bank_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.bank_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE public.asset_owner_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.asset_owner_assignments FORCE ROW LEVEL SECURITY;

-- P01 | tenants | SINGLE TENANT READ, when separately granted by RBAC.
-- Do not grant tenant-table rights merely because this policy exists.
-- TENANT_ADMIN provisioning/disable uses governed services, not an ad-hoc GRANT.
CREATE POLICY erms_p01_tenant_select ON public.tenants FOR SELECT
  USING (tenant_id = erms_security.context_tenant_id()
         AND current_user IN ('erms_tenant_admin','erms_hr_admin',
                              'erms_hr_manager','erms_dept_manager',
                              'erms_payroll_officer','erms_employee'));

-- P02 | departments | tenant SELECT for HR_ADMIN, HR_MANAGER, PAYROLL, EMPLOYEE.
-- DEPT_MANAGER is intentionally excluded: explicit manager scope is deferred.
-- Application privileges on columns remain governed by script 01/02.
CREATE POLICY erms_p02_department_select ON public.departments FOR SELECT
  USING (tenant_id = erms_security.context_tenant_id()
         AND current_user IN ('erms_hr_admin','erms_hr_manager',
                              'erms_payroll_officer','erms_employee'));
-- P03/P04 | departments | HR_ADMIN may insert/update within authenticated tenant.
-- tenant_id and department_id UPDATE remain prohibited by column-level RBAC.
CREATE POLICY erms_p03_department_insert ON public.departments FOR INSERT
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND current_user = 'erms_hr_admin');
CREATE POLICY erms_p04_department_update ON public.departments FOR UPDATE
  USING (tenant_id = erms_security.context_tenant_id()
         AND current_user = 'erms_hr_admin')
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND current_user = 'erms_hr_admin');

-- P05 | employees | HR_ADMIN/HR_MANAGER/PAYROLL view same-tenant employees;
-- EMPLOYEE may view only their own row. DEPT_MANAGER: deny by default pending
-- explicit managed-department model. Column ACL further hides A01/A02.
CREATE POLICY erms_p05_employee_select ON public.employees FOR SELECT
  USING (tenant_id = erms_security.context_tenant_id()
         AND (current_user IN ('erms_hr_admin','erms_hr_manager','erms_payroll_officer')
              OR (current_user = 'erms_employee'
                  AND employee_id = erms_security.context_employee_id())));
-- P06 | employees INSERT | HR_ADMIN and HR_MANAGER may create same-tenant
-- employee rows; TENANT_ADMIN role may only be created by governed bootstrap.
-- New account 1:1 provisioning and other role assignment validation remain
-- trusted service responsibilities; these policies alone cannot enforce them.
CREATE POLICY erms_p06_employee_insert ON public.employees FOR INSERT
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND current_user IN ('erms_hr_admin','erms_hr_manager')
              AND EXISTS (SELECT 1 FROM public.roles AS r
                          WHERE r.role_id = employees.role_id
                            AND r.role_name <> 'TENANT_ADMIN'));
-- P07 | employees UPDATE | target and resulting tenant must be identical;
-- role_id changes are independently denied by column ACL and immutable trigger.
CREATE POLICY erms_p07_employee_update ON public.employees FOR UPDATE
  USING (tenant_id = erms_security.context_tenant_id()
         AND current_user IN ('erms_hr_admin','erms_hr_manager'))
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND current_user IN ('erms_hr_admin','erms_hr_manager'));

-- P08 | user_accounts SELECT | HR_ADMIN can list tenant accounts, subject to
-- column ACL excluding password_hash. Authentication/password/bootstrap
-- actions are carried out by governed identity services; no direct writes.
CREATE POLICY erms_p08_account_select ON public.user_accounts FOR SELECT
  USING (tenant_id = erms_security.context_tenant_id()
         AND current_user = 'erms_hr_admin');

-- P09 | compensation SELECT | HR_MANAGER/PAYROLL: same tenant; EMPLOYEE: self.
-- HR_ADMIN, DEPT_MANAGER, TENANT_ADMIN: NO salary RLS policy.
CREATE POLICY erms_p09_compensation_select ON public.compensation FOR SELECT
  USING (tenant_id = erms_security.context_tenant_id()
         AND (current_user IN ('erms_hr_manager','erms_payroll_officer')
              OR (current_user = 'erms_employee'
                  AND employee_id = erms_security.context_employee_id())));
-- P10/P11 | compensation WRITE | PAYROLL only. No DELETE; only one current
-- record per employee is enforced by uq_compensation_per_employee.
CREATE POLICY erms_p10_compensation_insert ON public.compensation FOR INSERT
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND current_user = 'erms_payroll_officer');
CREATE POLICY erms_p11_compensation_update ON public.compensation FOR UPDATE
  USING (tenant_id = erms_security.context_tenant_id()
         AND current_user = 'erms_payroll_officer')
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND current_user = 'erms_payroll_officer');

-- P12 | bank_accounts SELECT | PAYROLL: tenant rows; EMPLOYEE: own row only.
-- Other roles do not receive bank-account RLS visibility.
CREATE POLICY erms_p12_bank_select ON public.bank_accounts FOR SELECT
  USING (tenant_id = erms_security.context_tenant_id()
         AND (current_user = 'erms_payroll_officer'
              OR (current_user = 'erms_employee'
                  AND employee_id = erms_security.context_employee_id())));
-- P13/P14 | bank INSERT/UPDATE | PAYROLL: tenant; EMPLOYEE: self.
-- Composite tenant-safe FKs, column ACL and unique employee constraint
-- complement RLS. No history and no DELETE permitted in current PoC.
CREATE POLICY erms_p13_bank_insert ON public.bank_accounts FOR INSERT
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND (current_user = 'erms_payroll_officer'
                   OR (current_user = 'erms_employee'
                       AND employee_id = erms_security.context_employee_id())));
CREATE POLICY erms_p14_bank_update ON public.bank_accounts FOR UPDATE
  USING (tenant_id = erms_security.context_tenant_id()
         AND (current_user = 'erms_payroll_officer'
              OR (current_user = 'erms_employee'
                  AND employee_id = erms_security.context_employee_id())))
  WITH CHECK (tenant_id = erms_security.context_tenant_id()
              AND (current_user = 'erms_payroll_officer'
                   OR (current_user = 'erms_employee'
                       AND employee_id = erms_security.context_employee_id())));

-- asset_owner_assignments: NO ordinary-role policies.
-- Table-level RBAC also grants no ordinary access. Owner appointment,
-- revocation, AM synchronization and audit require governed trusted services.
-- DELETE: no policy on any tenant-scoped table, hence denied by default.
COMMIT;
