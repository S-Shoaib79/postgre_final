"""
What psql shows for the protected columns (A01 date_of_birth, A02 ssn, A03 base_salary,
A04 account_number): the real value or NOT ALLOWED, never the encrypted data.
PostgreSQL (rebuilt), the AM and login_server.py must be running (start.ps1), and the access
rules loaded (merged/04_security.sql). Nobody should be signed in to tenant ACME.

    python test_protected_reads.py [--server http://127.0.0.1:7000]

It signs alice.sharma (EMPLOYEE) and pete.novak (PAYROLL_OFFICER) in and out; no data changes.
"""
import argparse
import re
import subprocess

from test_oauth import CFG, call, check, db, results

CIPHERTEXT = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{64}|[A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
NO = "NOT ALLOWED"


def psql(sql, role=None, employee="", tenant="1001", before=""):
    """What a user sees on cmd, errors and messages included."""
    ctx = (f"SET erms.tenant_id = '{tenant}'; SET erms.employee_id = '{employee}'; SET ROLE {role}; "
           if role else "")
    r = subprocess.run([CFG["psql"], "-X", "-q", "-A", "-t", "-U", CFG["db_user"], "-d", CFG["db_name"],
                        "-c", before + ctx + sql], capture_output=True, text=True, timeout=30)
    return (r.stdout + r.stderr).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default=f"http://127.0.0.1:{CFG.get('port', 7000)}")
    S = ap.parse_args().server.rstrip("/")
    tokens = []

    def sign_in(user, password):
        st, d = call("POST", S + "/oauth/token", form={"grant_type": "password", "tenant": "ACME",
                                                       "username": user, "password": password})
        tokens.append(d.get("access_token", ""))
        for _ in range(20):      # the AM stub pushes the keys a moment after its answer
            if db(f"SELECT count(*) > 0 AND count(*) = count(asset_key) FROM user_asset_map "
                  f"JOIN user_accounts USING (user_id) WHERE username = '{user}'") == "t":
                return check(f"{user} is signed in and has keys", st == 200)
            db("SELECT pg_sleep(0.5)")
        return check(f"{user} is signed in and has keys", False, f"{st} {d}")

    def shows(name, out, want):
        ok = want(out) if callable(want) else out == want
        check(name, ok and not CIPHERTEXT.search(out), out[:300])

    def real(out):
        return bool(out) and "\n" not in out and NO not in out and "ERROR" not in out

    dob = "SELECT date_of_birth FROM employees WHERE employee_id = 3106"
    ssn = "SELECT ssn FROM employees WHERE employee_id = 3106"
    pay = "SELECT base_salary FROM compensation WHERE employee_id = 3106"
    if db("SELECT count(*) FROM user_accounts WHERE tenant_id = 1001 AND login_status = 1") != "0":
        print("Someone is signed in to ACME: sign them out first.")
        return 1
    try:
        print("1. Nobody signed in")
        shows("postgres: ssn", psql(ssn), NO)
        shows("HR_ADMIN: ssn", psql(ssn, "erms_hr_admin"), NO)

        print("2. Alice signed in (EMPLOYEE: A01, A03, A04, not A02)")
        sign_in("alice.sharma", "Alice-pass-1")
        shows("EMPLOYEE: own date of birth", psql(dob, "erms_employee", "3106"), real)
        shows("EMPLOYEE: own salary", psql(pay, "erms_employee", "3106"), real)
        shows("EMPLOYEE: ssn refused", psql(ssn, "erms_employee", "3106"), lambda o: "permission denied" in o)
        shows("postgres: ssn", psql(ssn), NO)
        shows("postgres: SELECT * has both", psql("SELECT * FROM employees WHERE employee_id = 3106"),
              lambda o: NO in o and psql(dob) in o)

        print("3. Pete signed in too (PAYROLL_OFFICER: A02, A03, A04)")
        sign_in("pete.novak", "Pete-pass-1")
        shows("PAYROLL_OFFICER: ssn", psql(ssn, "erms_payroll_officer"), real)
        shows("PAYROLL_OFFICER: salary", psql(pay, "erms_payroll_officer"), real)
        shows("PAYROLL_OFFICER: date of birth refused", psql(dob, "erms_payroll_officer"),
              lambda o: "permission denied" in o)
        # A column grant alone is not enough: the matrix decides too
        grant = "BEGIN; GRANT SELECT (ssn) ON employees TO erms_employee; "
        shows("EMPLOYEE given the column but not the type", psql(ssn, "erms_employee", "3106", before=grant), NO)
        shows("HR_ADMIN without a tenant context", psql("SELECT count(*) FROM employees", "erms_hr_admin", tenant=""), "0")

        print("4. No way around it")
        for name, sql in (("cast", "SELECT ssn::text FROM employees WHERE employee_id = 3106"),
                          ("max()", "SELECT max(ssn) FROM employees WHERE employee_id = 3106"),
                          ("UNION", f"{ssn} UNION {ssn}"), ("DISTINCT", f"SELECT DISTINCT e.ssn FROM employees e, generate_series(1, 3) WHERE employee_id = 3106"),
                          ("COPY", f"COPY ({ssn}) TO STDOUT")):
            shows(f"PAYROLL_OFFICER, {name}: ssn", psql(sql, "erms_payroll_officer"), real)
            shows(f"EMPLOYEE, {name}: not allowed", psql(sql, "erms_employee", "3106", before=grant), NO)
        shows("log messages sent to the client", psql("SET client_min_messages = log; " + ssn, "erms_employee",
                                                      "3106", before=grant), NO)
    finally:
        for t in tokens:
            call("POST", S + "/oauth/revoke", form={"token": t})
    print("5. Both signed out")
    shows("postgres: ssn", psql(ssn), NO)
    print(f"\n{sum(results)} of {len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
