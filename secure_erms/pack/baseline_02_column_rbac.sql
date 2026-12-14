-- Secure-ERMS | COLUMN-SCOPE complement to strict table-level grants
-- Required to express different A01/A02 rights and to prevent writes to owner/tenant keys.
-- Not an RLS or AM policy. Execute AFTER 01_table_level_rbac.sql.
-- The GRANTED/NOT GRANTED lists describe ordinary direct role privileges,
-- including table-level SELECT grants in 01_table_level_rbac.sql. A column
-- SELECT grant does not narrow an existing full-table SELECT grant.
-- TENANT_ADMIN: script 01 grants SELECT on roles only; no column grants here;
-- all HR, account-provisioning and owner-administration writes remain restricted.
-- Protected-type and permission catalogs: HR_ADMIN has table-level SELECT from
-- script 01; ordinary roles have no catalog writes via this script.
-- Account password provisioning, TENANT_ADMIN bootstrap, owner governance and metadata
-- mutation MUST use separately reviewed privileged services, not ordinary role GRANTs.
BEGIN;
-- HR_ADMIN
-- employees: table-level SELECT already grants ALL columns in script 01,
--   including date_of_birth (A01) and ssn (A02). No SELECT columns withheld.
-- employees INSERT: GRANTED tenant_id, department_id, role_id, first_name,
--   last_name, date_of_birth (A01), ssn (A02), hire_date, status.
--   NOT GRANTED for INSERT: employee_id (identity-generated; no explicit insert).
-- employees UPDATE: GRANTED department_id, first_name, last_name,
--   date_of_birth (A01), ssn (A02), hire_date, status.
--   NOT GRANTED for UPDATE: employee_id, tenant_id, role_id (protect identity,
--   tenant association and immutable role).
-- departments: table-level SELECT already grants ALL columns in script 01.
-- departments INSERT: GRANTED tenant_id, name; NOT GRANTED department_id
--   (identity-generated).
-- departments UPDATE: GRANTED name ONLY; NOT GRANTED department_id, tenant_id.
-- user_accounts SELECT: GRANTED user_id, tenant_id, employee_id, username,
--   status, must_change_password, created_on, activated_on.
--   NOT GRANTED: password_hash (credential material).
-- user_accounts INSERT/UPDATE/DELETE: NOT GRANTED (trusted provisioning only).
GRANT INSERT (tenant_id, department_id, role_id, first_name, last_name, date_of_birth, ssn, hire_date, status) ON TABLE public.employees TO erms_hr_admin;
GRANT UPDATE (department_id, first_name, last_name, date_of_birth, ssn, hire_date, status) ON TABLE public.employees TO erms_hr_admin;
GRANT INSERT (tenant_id, name) ON TABLE public.departments TO erms_hr_admin;
GRANT UPDATE (name) ON TABLE public.departments TO erms_hr_admin;
GRANT SELECT (user_id, tenant_id, employee_id, username, status, must_change_password, created_on, activated_on) ON TABLE public.user_accounts TO erms_hr_admin;
-- HR_MANAGER
-- employees: table-level SELECT already grants ALL columns in script 01,
--   including date_of_birth (A01) and ssn (A02). No SELECT columns withheld.
-- employees INSERT: GRANTED tenant_id, department_id, role_id, first_name,
--   last_name, hire_date, status.
--   NOT GRANTED for INSERT: employee_id (identity-generated),
--   date_of_birth (A01), ssn (A02).
-- employees UPDATE: GRANTED department_id, first_name, last_name,
--   hire_date, status.
--   NOT GRANTED for UPDATE: employee_id, tenant_id, role_id,
--   date_of_birth (A01), ssn (A02).
-- compensation: table-level SELECT already grants ALL columns (current salary);
--   INSERT/UPDATE/DELETE not granted to this role.
GRANT INSERT (tenant_id, department_id, role_id, first_name, last_name, hire_date, status) ON TABLE public.employees TO erms_hr_manager;
GRANT UPDATE (department_id, first_name, last_name, hire_date, status) ON TABLE public.employees TO erms_hr_manager;
-- DEPT_MANAGER
-- employees SELECT: GRANTED employee_id, tenant_id, department_id,
--   first_name, last_name, hire_date, status, date_of_birth (A01).
--   NOT GRANTED for SELECT: ssn (A02).
-- employees INSERT/UPDATE/DELETE: NOT GRANTED.
-- departments: table-level SELECT already grants ALL columns in script 01.
-- compensation, bank_accounts: no ordinary table/column access.
-- IMPORTANT: restricting employee rows to managed departments is deferred to
--   RLS and must not be inferred from these column grants.
GRANT SELECT (employee_id, tenant_id, department_id, first_name, last_name, hire_date, status, date_of_birth) ON TABLE public.employees TO erms_dept_manager;
-- PAYROLL_OFFICER
-- employees SELECT: GRANTED employee_id, tenant_id, department_id,
--   first_name, last_name, hire_date, status, ssn (A02).
--   NOT GRANTED for SELECT: date_of_birth (A01).
-- employees INSERT/UPDATE/DELETE: NOT GRANTED.
-- compensation: table-level SELECT already grants ALL columns in script 01.
--   INSERT: GRANTED tenant_id, employee_id, base_salary (A03).
--   NOT GRANTED for INSERT: compensation_id (identity-generated).
--   UPDATE: GRANTED base_salary (A03) ONLY; NOT GRANTED compensation_id,
--   tenant_id, employee_id. DELETE not granted.
-- bank_accounts: table-level SELECT already grants ALL columns in script 01.
--   INSERT: GRANTED tenant_id, employee_id, account_number (A04), bank_name.
--   NOT GRANTED for INSERT: bank_account_id (identity-generated).
--   UPDATE: GRANTED account_number (A04), bank_name ONLY;
--   NOT GRANTED bank_account_id, tenant_id, employee_id. DELETE not granted.
GRANT SELECT (employee_id, tenant_id, department_id, first_name, last_name, hire_date, status, ssn) ON TABLE public.employees TO erms_payroll_officer;
GRANT INSERT (tenant_id, employee_id, base_salary) ON TABLE public.compensation TO erms_payroll_officer;
GRANT UPDATE (base_salary) ON TABLE public.compensation TO erms_payroll_officer;
GRANT INSERT (tenant_id, employee_id, account_number, bank_name) ON TABLE public.bank_accounts TO erms_payroll_officer;
GRANT UPDATE (account_number, bank_name) ON TABLE public.bank_accounts TO erms_payroll_officer;
-- EMPLOYEE
-- employees SELECT: GRANTED employee_id, tenant_id, department_id,
--   first_name, last_name, hire_date, status, date_of_birth (A01).
--   NOT GRANTED for SELECT: ssn (A02).
-- employees INSERT/UPDATE/DELETE: NOT GRANTED.
-- compensation: table-level SELECT already grants ALL columns in script 01;
--   INSERT/UPDATE/DELETE not granted (salary read-only).
-- bank_accounts: table-level SELECT already grants ALL columns in script 01.
--   INSERT: GRANTED tenant_id, employee_id, account_number (A04), bank_name.
--   NOT GRANTED for INSERT: bank_account_id (identity-generated).
--   UPDATE: GRANTED account_number (A04), bank_name ONLY;
--   NOT GRANTED bank_account_id, tenant_id, employee_id. DELETE not granted.
-- IMPORTANT: own-record only restrictions are RLS, not table/column RBAC.
GRANT SELECT (employee_id, tenant_id, department_id, first_name, last_name, hire_date, status, date_of_birth) ON TABLE public.employees TO erms_employee;
GRANT INSERT (tenant_id, employee_id, account_number, bank_name) ON TABLE public.bank_accounts TO erms_employee;
GRANT UPDATE (account_number, bank_name) ON TABLE public.bank_accounts TO erms_employee;
COMMIT;
