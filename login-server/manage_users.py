"""
Passwords in the OAuth server, from the command line (for the first tenant admin, a forgotten
password, or the test data). The user must already be in PostgreSQL (user_accounts).

    python manage_users.py set-password ACME tara.admin      asks for the password
    python manage_users.py temporary ACME bob.lee            new temporary password: the user
                                                             must choose their own at sign-in
    python manage_users.py test-users                        every user of 03_tenant_data.sql:
                                                             <First name>-pass-1; a user waiting
                                                             for the first login: <First name>-temp-1
"""
import getpass
import sys

import login_server as ls


def give(org, username, password, temporary):
    user = ls.db_find_user(org, username)
    if not user:
        raise SystemExit(f"No user '{username}' in tenant '{org}' (PostgreSQL, user_accounts).")
    ls.STORE.set_password(user["org_code"], username, password, temporary)
    ls.db_set_status(user["user_id"], pending=temporary)
    try:
        ls.am_set_password(user, password)
    except ls.AmError as e:
        print(f"  (the AM does not have it yet, it gets it at the next sign-in: {e})")


def main(args):
    if args == ["test-users"]:
        doc = ls.psql("SELECT json_build_object('users', json_agg(json_build_object('org', t.org_code, "
                      "'name', u.username, 'pending', u.status = 'PENDING_FIRST_LOGIN') ORDER BY u.user_id)) "
                      "FROM user_accounts u JOIN tenants t USING (tenant_id) WHERE u.user_id BETWEEN 4101 AND 4299")
        for u in doc["users"] or []:
            password = f"{u['name'].split('.')[0].capitalize()}-{'temp' if u['pending'] else 'pass'}-1"
            give(u["org"], u["name"], password, u["pending"])
            print(f"  {u['org']} / {u['name']}: {password}" + (" (temporary)" if u["pending"] else ""))
    elif len(args) == 3 and args[0] == "set-password":
        password = getpass.getpass("New password: ")
        if password != getpass.getpass("Again: "):
            raise SystemExit("The two passwords are not the same.")
        problems = ls.password_problems(password, args[2])
        if problems:
            raise SystemExit("The password " + ", ".join(problems) + ".")
        give(args[1], args[2], password, False)
        print("Password set.")
    elif len(args) == 3 and args[0] == "temporary":
        password = ls.new_temporary_password()
        give(args[1], args[2], password, True)
        print(f"Temporary password of {args[2]}: {password}")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except ls.DbError as e:
        raise SystemExit(f"PostgreSQL: {e}")
