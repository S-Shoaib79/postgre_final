-- ============================================================================
-- Secure-ERMS access rules on the main flow's "erms": who sees and changes what.
--
--   psql -X -q -U postgres -d erms -f test_erms_security.sql
--
-- Needs: setup (setup_merged_jar.ps1 or setup_merged.bat) and 04_security.sql.
-- Each check acts as one ERMS role with one tenant / employee context, the
-- way the trusted service would, runs one query and compares the number of
-- rows it returned or changed. "denied" = PostgreSQL refused it (42501).
-- Every check is rolled back: the database is left exactly as it was.
-- Ends with ALL PASSED, or an ERROR naming how many failed.
--
-- Test data (03_tenant_data.sql):
--   tenant 1001 ACME:   7 employees, 7 accounts, 6 salaries, 3 bank accounts, 3 departments
--                       3102 Hugo HR_ADMIN, 3103 Hana HR_MANAGER, 3104 Dan DEPT_MANAGER,
--                       3105 Pete PAYROLL_OFFICER, 3106 Alice EMPLOYEE, 3101 Tara TENANT_ADMIN
--   tenant 1002 GLOBEX: 3 employees, 2 salaries, 1 bank account, 2 departments
-- ============================================================================
\set ON_ERROR_STOP 1
SET client_min_messages = warning;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'erms_security') THEN
    RAISE EXCEPTION 'The Secure-ERMS rules are not loaded in this database: run 04_security.sql first.';
  END IF;
END $$;

CREATE TEMP TABLE erms_check (
  seq      serial,
  id       text,
  what     text,
  expected text,
  actual   text,
  result   text
);

-- chk(id, what, role, tenant, employee, query, expected)
--   query returns one number (a count). expected: a number, or 'denied'.
CREATE FUNCTION pg_temp.chk(p_id text, p_what text, p_role text, p_tenant text,
                            p_employee text, p_sql text, p_expected text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
  got text;
BEGIN
  BEGIN
    EXECUTE format('SET LOCAL ROLE %I', p_role);
    PERFORM set_config('erms.tenant_id', coalesce(p_tenant, ''), true);
    PERFORM set_config('erms.employee_id', coalesce(p_employee, ''), true);
    EXECUTE p_sql INTO got;
    RAISE EXCEPTION USING ERRCODE = 'P0099';      -- undo the check, keep "got"
  EXCEPTION
    WHEN SQLSTATE 'P0099' THEN NULL;
    WHEN insufficient_privilege THEN got := 'denied';
    WHEN OTHERS THEN got := 'error: ' || SQLERRM;
  END;
  INSERT INTO erms_check (id, what, expected, actual, result)
  VALUES (p_id, p_what, p_expected, got,
          CASE WHEN got IS NOT DISTINCT FROM p_expected THEN 'PASS' ELSE 'FAIL' END);
END $$;

DO $checks$ BEGIN

-- ---------------------------------------------------------------------------
-- T: tenant isolation. A tenant's rows are visible only with that tenant's context.
-- ---------------------------------------------------------------------------
PERFORM pg_temp.chk('T01', 'HR admin in ACME sees the 7 ACME employees',
  'erms_hr_admin', '1001', NULL, 'SELECT count(*) FROM employees', '7');
PERFORM pg_temp.chk('T02', 'HR admin in GLOBEX sees the 3 GLOBEX employees',
  'erms_hr_admin', '1002', NULL, 'SELECT count(*) FROM employees', '3');
PERFORM pg_temp.chk('T03', 'HR admin in ACME sees no GLOBEX employee, even asking for one',
  'erms_hr_admin', '1001', NULL, 'SELECT count(*) FROM employees WHERE tenant_id = 1002', '0');
PERFORM pg_temp.chk('T04', 'no tenant context: no rows (fails closed)',
  'erms_hr_admin', NULL, NULL, 'SELECT count(*) FROM employees', '0');
PERFORM pg_temp.chk('T05', 'bad tenant context: no rows',
  'erms_hr_admin', 'abc', NULL, 'SELECT count(*) FROM employees', '0');
PERFORM pg_temp.chk('T06', 'HR manager in ACME sees the 6 ACME salaries',
  'erms_hr_manager', '1001', NULL, 'SELECT count(*) FROM compensation', '6');
PERFORM pg_temp.chk('T07', 'HR manager in ACME sees no GLOBEX salary',
  'erms_hr_manager', '1001', NULL, 'SELECT count(*) FROM compensation WHERE tenant_id = 1002', '0');
PERFORM pg_temp.chk('T08', 'payroll in ACME sees the 3 ACME bank accounts',
  'erms_payroll_officer', '1001', NULL, 'SELECT count(*) FROM bank_accounts', '3');
PERFORM pg_temp.chk('T09', 'payroll in GLOBEX sees the 1 GLOBEX bank account',
  'erms_payroll_officer', '1002', NULL, 'SELECT count(*) FROM bank_accounts', '1');
PERFORM pg_temp.chk('T10', 'employee in ACME sees the 3 ACME departments',
  'erms_employee', '1001', '3106', 'SELECT count(*) FROM departments', '3');
PERFORM pg_temp.chk('T11', 'HR admin in ACME sees the 7 ACME user accounts',
  'erms_hr_admin', '1001', NULL, 'SELECT count(user_id) FROM user_accounts', '7');
PERFORM pg_temp.chk('T12', 'HR admin has no access to the tenants table',
  'erms_hr_admin', '1001', NULL, 'SELECT count(*) FROM tenants', 'denied');

-- ---------------------------------------------------------------------------
-- E: an EMPLOYEE sees only their own rows (Alice, employee 3106).
-- ---------------------------------------------------------------------------
PERFORM pg_temp.chk('E01', 'Alice sees only her own employee row',
  'erms_employee', '1001', '3106', 'SELECT count(employee_id) FROM employees', '1');
PERFORM pg_temp.chk('E02', 'Alice sees only her own salary',
  'erms_employee', '1001', '3106', 'SELECT count(*) FROM compensation', '1');
PERFORM pg_temp.chk('E03', 'Alice sees no one else''s salary (Pete''s)',
  'erms_employee', '1001', '3106', 'SELECT count(*) FROM compensation WHERE employee_id = 3105', '0');
PERFORM pg_temp.chk('E04', 'Alice sees only her own bank account',
  'erms_employee', '1001', '3106', 'SELECT count(*) FROM bank_accounts', '1');
PERFORM pg_temp.chk('E05', 'employee without an employee context sees no salary',
  'erms_employee', '1001', NULL, 'SELECT count(*) FROM compensation', '0');
PERFORM pg_temp.chk('E06', 'Alice can change her own bank account',
  'erms_employee', '1001', '3106',
  'WITH w AS (UPDATE bank_accounts SET bank_name = bank_name RETURNING 1) SELECT count(*) FROM w', '1');
PERFORM pg_temp.chk('E07', 'Alice cannot change Pete''s bank account (0 rows)',
  'erms_employee', '1001', '3106',
  'WITH w AS (UPDATE bank_accounts SET bank_name = bank_name WHERE employee_id = 3105 RETURNING 1) SELECT count(*) FROM w', '0');
PERFORM pg_temp.chk('E08', 'Alice cannot change her salary',
  'erms_employee', '1001', '3106',
  'WITH w AS (UPDATE compensation SET base_salary = ''1'' RETURNING 1) SELECT count(*) FROM w', 'denied');

-- ---------------------------------------------------------------------------
-- C: protected columns (A01 date of birth, A02 SSN, A03 salary, A04 account).
-- ---------------------------------------------------------------------------
PERFORM pg_temp.chk('C01', 'HR admin reads SSN (A02: S)',
  'erms_hr_admin', '1001', NULL, 'SELECT count(ssn) FROM employees', '7');
PERFORM pg_temp.chk('C02', 'payroll reads SSN (A02: S)',
  'erms_payroll_officer', '1001', NULL, 'SELECT count(ssn) FROM employees', '7');
PERFORM pg_temp.chk('C03', 'payroll cannot read date of birth (A01: none)',
  'erms_payroll_officer', '1001', NULL, 'SELECT count(date_of_birth) FROM employees', 'denied');
PERFORM pg_temp.chk('C04', 'employee cannot read SSN (A02: none)',
  'erms_employee', '1001', '3106', 'SELECT count(ssn) FROM employees', 'denied');
PERFORM pg_temp.chk('C05', 'employee reads own date of birth (A01: S)',
  'erms_employee', '1001', '3106', 'SELECT count(date_of_birth) FROM employees', '1');
PERFORM pg_temp.chk('C06', 'HR manager cannot change SSN (A02: S only)',
  'erms_hr_manager', '1001', NULL,
  'WITH w AS (UPDATE employees SET ssn = ssn RETURNING 1) SELECT count(*) FROM w', 'denied');
PERFORM pg_temp.chk('C07', 'HR admin can change SSN (A02: S I U)',
  'erms_hr_admin', '1001', NULL,
  'WITH w AS (UPDATE employees SET ssn = ssn WHERE employee_id = 3106 RETURNING 1) SELECT count(*) FROM w', '1');
PERFORM pg_temp.chk('C08', 'payroll can change a salary in its tenant (A03: S I U)',
  'erms_payroll_officer', '1001', NULL,
  'WITH w AS (UPDATE compensation SET base_salary = base_salary WHERE employee_id = 3106 RETURNING 1) SELECT count(*) FROM w', '1');
PERFORM pg_temp.chk('C09', 'payroll in ACME cannot change a GLOBEX salary (0 rows)',
  'erms_payroll_officer', '1001', NULL,
  'WITH w AS (UPDATE compensation SET base_salary = base_salary WHERE tenant_id = 1002 RETURNING 1) SELECT count(*) FROM w', '0');
PERFORM pg_temp.chk('C10', 'HR manager cannot read bank accounts (A04: none)',
  'erms_hr_manager', '1001', NULL, 'SELECT count(*) FROM bank_accounts', 'denied');

-- ---------------------------------------------------------------------------
-- R: other roles and writes.
-- ---------------------------------------------------------------------------
PERFORM pg_temp.chk('R01', 'dept manager sees no employees (relationship deferred, ED-07)',
  'erms_dept_manager', '1001', '3104', 'SELECT count(employee_id) FROM employees', '0');
PERFORM pg_temp.chk('R02', 'tenant admin cannot read employees',
  'erms_tenant_admin', '1001', '3101', 'SELECT count(*) FROM employees', 'denied');
PERFORM pg_temp.chk('R03', 'tenant admin reads the 6 roles (shared metadata, no tenant filter)',
  'erms_tenant_admin', '1001', '3101', 'SELECT count(*) FROM roles', '6');
PERFORM pg_temp.chk('R04', 'HR admin in ACME cannot add a department to GLOBEX',
  'erms_hr_admin', '1001', NULL,
  'WITH w AS (INSERT INTO departments (tenant_id, name) VALUES (1002, ''Spy'') RETURNING 1) SELECT count(*) FROM w', 'denied');
PERFORM pg_temp.chk('R05', 'HR admin in ACME can add a department to ACME',
  'erms_hr_admin', '1001', NULL,
  'WITH w AS (INSERT INTO departments (tenant_id, name) VALUES (1001, ''Legal'') RETURNING 1) SELECT count(*) FROM w', '1');
PERFORM pg_temp.chk('R06', 'only the trusted service logs users in: employee cannot set login_status',
  'erms_employee', '1001', '3106',
  'WITH w AS (UPDATE user_accounts SET login_status = 1 RETURNING 1) SELECT count(*) FROM w', 'denied');
PERFORM pg_temp.chk('R07', 'the AM keys (user_asset_map) are not readable by any ERMS role',
  'erms_hr_admin', '1001', NULL, 'SELECT count(*) FROM user_asset_map', 'denied');
PERFORM pg_temp.chk('R08', '... not even by the employee they belong to',
  'erms_employee', '1001', '3106', 'SELECT count(*) FROM user_asset_map', 'denied');

END $checks$;

-- ---------------------------------------------------------------------------
\pset footer off
SELECT result, id, what, expected, actual FROM erms_check ORDER BY seq;

DO $$
DECLARE
  n_fail int := (SELECT count(*) FROM erms_check WHERE result <> 'PASS');
  n_all  int := (SELECT count(*) FROM erms_check);
BEGIN
  IF n_fail > 0 THEN
    RAISE EXCEPTION '% of % Secure-ERMS checks FAILED', n_fail, n_all;
  END IF;
END $$;
\pset tuples_only on
SELECT 'ALL PASSED (' || count(*) || ' Secure-ERMS checks)' FROM erms_check;
