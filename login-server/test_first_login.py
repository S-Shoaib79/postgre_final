"""
End-to-end test: a tenant admin creates a user, first login, password and role changes.
PostgreSQL (rebuilt), the AM and login_server.py must be running (start.ps1), and the test
passwords set (python manage_users.py test-users).

    python test_first_login.py [--server http://127.0.0.1:7000] [--keep]

It signs in tara.admin (TENANT_ADMIN of ACME), creates a user through POST /oauth/users, and
deletes them again from PostgreSQL and the OAuth server (--keep leaves them). The AM never
deletes users, so each run leaves one there, named first.login<time>.
"""
import argparse
import json
import os
import time

import credentials
from test_oauth import CFG, HERE, call, check, db, keys_state, results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default=f"http://127.0.0.1:{CFG.get('port', 7000)}")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    S = a.server.rstrip("/")
    store = credentials.Store(os.path.join(HERE, CFG.get("oauth_db", "oauth.db")))
    user = f"first.login{int(time.time())}"
    temp, own, changed = "Temp \"é' pass-1", "My-own-é'Pass-2", "Changed-Pass-3"
    tokens = []

    def sign_in(password, name=user):
        st, d = call("POST", S + "/oauth/token", form={"grant_type": "password", "tenant": "ACME",
                                                       "username": name, "password": password})
        if d.get("access_token"):
            tokens.append(d["access_token"])
        return st, d

    def bearer(token):
        return {"Authorization": "Bearer " + token}

    def create(token, **fields):
        body = {"username": user, "first_name": "José", "last_name": "O'Neil", "role": "EMPLOYEE",
                "temporary_password": temp, **fields}
        return call("POST", S + "/oauth/users", json_body=body, headers=bearer(token))

    def set_password(ticket, password, confirm=None):
        return call("POST", S + "/oauth/first-login", json_body={
            "first_login_ticket": ticket, "new_password": password,
            "confirm_password": password if confirm is None else confirm})

    def account():
        return db(f"SELECT status || '|' || must_change_password || '|' || (activated_on IS NOT NULL) "
                  f"|| '|' || login_status FROM user_accounts WHERE username = '{user}'")

    def types():
        return db(f"SELECT string_agg(type_id || CASE WHEN asset_key IS NULL THEN '-' ELSE '' END, ',' ORDER BY type_id) "
                  f"FROM user_asset_map JOIN user_accounts USING (user_id) WHERE username = '{user}'")

    def set_role(role, end="COMMIT"):
        db(f"BEGIN; UPDATE employees SET role_id = (SELECT role_id FROM roles WHERE role_name = '{role}') "
           f"WHERE employee_id = (SELECT employee_id FROM user_accounts WHERE username = '{user}'); {end}")

    def roles_sent():
        """What PostgreSQL itself told the AM: (role, HTTP status)"""
        with open(os.path.join(db("SHOW data_directory"), "am_outbox.jsonl"), encoding="utf-8") as f:
            return [(c["body"]["role"], c["status"]) for c in map(json.loads, f)
                    if c["path"].endswith(f"/{user}/role")]

    def outbox():
        with open(os.path.join(db("SHOW data_directory"), "am_outbox.jsonl"), encoding="utf-8") as f:
            return [c for c in map(json.loads, f) if c["path"].endswith("/users") and user in json.dumps(c)]

    def has_keys():
        for _ in range(20):
            login, rows, keys = (keys_state(user) or "0|0|0").split("|")
            if login == "1" and rows == keys != "0":
                return True
            time.sleep(0.5)
        return False

    print(f"Test against {S}: new user ACME/{user}\n\n1. The tenant admin creates the user")
    st, d = sign_in("Tara-pass-1", "tara.admin")
    admin = d.get("access_token", "")
    if not check("tara.admin (TENANT_ADMIN, no protected types) signs in", st == 200, f"{st} {d}"):
        return 1
    try:
        st, d = create("not-a-token")
        check("refused without a sign-in", st == 401, f"{st} {d}")
        _, alice = sign_in("Alice-pass-1", "alice.sharma")
        st, d = create(alice.get("access_token", ""))
        check("refused for an EMPLOYEE", st == 403, f"{st} {d}")
        st, d = create(admin, role="TENANT_ADMIN")
        check("refused: another TENANT_ADMIN", st == 400, f"{st} {d}")
        st, d = create(admin, temporary_password="short")
        check("refused: temporary password too short", st == 400, f"{st} {d}")
        st, d = create(admin, department_id="999999")
        check("refused: no such department, and nothing is left behind",
              st == 400 and account() == "" and store.get("ACME", user) is None, f"{st} {d}")
        st, d = create(admin)
        check("created, registered in the AM with the role",
              st == 201 and d.get("am_registered") and d.get("role") == "EMPLOYEE", f"{st} {d}")
        check("OAuth server: has the password, first login pending",
              (store.get("ACME", user) or {}).get("must_change") == 1)
        check("PostgreSQL: user listed, PENDING_FIRST_LOGIN", account() == "PENDING_FIRST_LOGIN|true|false|0", account())
        check("PostgreSQL: no password",
              db(f"SELECT password_hash FROM user_accounts WHERE username = '{user}'") == "MANAGED-BY-OAUTH")
        check("PostgreSQL: the name is intact", db(f"SELECT first_name = U&'Jos\\00e9' AND last_name = 'O''Neil' "
              f"FROM employees JOIN user_accounts USING (employee_id) WHERE username = '{user}'") == "t")
        check("PostgreSQL did not register the user in the AM itself", outbox() == [], outbox())
        st, d = create(admin)
        check("refused: the same username again", st == 409, f"{st} {d}")

        print("2. First sign-in with the temporary password")
        st, d = sign_in("Wrong-pass-1")
        check("a wrong password is refused", st == 400 and d.get("error") == "invalid_grant", f"{st} {d}")
        st, d = sign_in(temp)
        ticket = d.get("first_login_ticket", "")
        check("password_change_required and a ticket, no tokens",
              st == 400 and d.get("error") == "password_change_required" and ticket and "access_token" not in d, f"{st} {d}")
        check("not logged in, no keys", keys_state(user) == "0|0|0", keys_state(user))

        print("3. Password requirements")
        for name, pw, confirm in (("too short", "Ab1", None), ("no digit", "Abcdefghij", None),
                                  ("no uppercase letter", "abcdefgh1", None), ("over 72 bytes", "Aa1" * 25, None),
                                  ("contains the username", user.capitalize() + "A1", None),
                                  ("same as the temporary one", temp, None), ("confirmation differs", own, own + "x")):
            st, d = set_password(ticket, pw, confirm)
            check(f"refused: {name}", st == 400 and d.get("error") == "invalid_password", f"{st} {d}")
        st, d = set_password("not-a-ticket", own)
        check("a made-up ticket is refused", st == 400 and d.get("error") == "invalid_grant", f"{st} {d}")
        check("still pending", account() == "PENDING_FIRST_LOGIN|true|false|0", account())

        print("4. The user's own password")
        st, d = set_password(ticket, own)
        token = d.get("access_token", "")
        tokens.append(token)
        check("accepted, signed in", st == 200 and token, f"{st} {d}")
        check("PostgreSQL: ACTIVE, activated, logged in", account() == "ACTIVE|false|true|1", account())
        check("the AM took the password and sent the keys", has_keys(), keys_state(user))
        st, d = set_password(ticket, "Another-Pass-9")
        check("the ticket works only once", st == 400 and d.get("error") == "invalid_grant", f"{st} {d}")
        st, d = sign_in(temp)
        check("the temporary password no longer works", st == 400 and d.get("error") == "invalid_grant", f"{st} {d}")

        print("5. Changing the password later")
        _, second = sign_in(own)

        def change(current, new):
            return call("POST", S + "/oauth/password", headers=bearer(token),
                        json_body={"current_password": current, "new_password": new})
        st, d = change("Wrong-pass-1", changed)
        check("refused: wrong current password", st == 400 and d.get("error") == "invalid_grant", f"{st} {d}")
        st, d = change(own, changed)
        check("changed", st == 200, f"{st} {d}")
        st, _ = call("GET", S + "/oauth/userinfo", headers=bearer(token))
        st2, _ = call("GET", S + "/oauth/userinfo", headers=bearer(second.get("access_token", "")))
        check("this session goes on, the user's other session ended", (st, st2) == (200, 401), f"{st} {st2}")
        call("POST", S + "/oauth/revoke", form={"token": token})
        check("sign-out removes the keys", keys_state(user).endswith("|0"), keys_state(user))
        st, d = sign_in(own)
        check("the old password no longer works", st == 400 and d.get("error") == "invalid_grant", f"{st} {d}")
        st, d = sign_in(changed)
        check("the new one signs in, and the AM sends the keys", st == 200 and has_keys(), f"{st} {d}")

        print("6. An active, signed-in user's role changes")
        if db("SELECT 1 FROM pg_trigger WHERE tgname = 'trg_employee_role_immutable'"):
            print("  [SKIP] the client's schema forbids role changes (merged/allow_role_changes.sql lifts it)")
        else:
            check("EMPLOYEE has the keys A01, A03, A04", types() == "A01,A03,A04", types())
            set_role("PAYROLL_OFFICER", end="ROLLBACK")
            check("a rolled-back change: nothing sent, keys stay", (roles_sent(), types()) == ([], "A01,A03,A04"),
                  f"{roles_sent()} {types()}")
            set_role("PAYROLL_OFFICER")
            check("the AM is told at once and accepts it", roles_sent() == [("PAYROLL_OFFICER", 200)], roles_sent())
            check("the key the new role does not have (A01) is gone at once", types() == "A03,A04", types())
            st, d = sign_in(changed)
            check("next sign-in: the AM sends the new role's keys", st == 200 and has_keys() and types() == "A02,A03,A04",
                  f"{st} {types()}")
            set_role("TENANT_ADMIN")
            check("a role without protected types: no keys left", types() == "" and
                  roles_sent()[-1] == ("TENANT_ADMIN", 200), f"{types()} {roles_sent()}")
    finally:
        for t in tokens:
            call("POST", S + "/oauth/revoke", form={"token": t})
        if not a.keep:
            emp = db(f"SELECT employee_id FROM user_accounts WHERE username = '{user}'")
            db(f"DELETE FROM user_accounts WHERE username = '{user}'")
            if emp:
                db(f"DELETE FROM employees WHERE employee_id = {emp}")
            store.delete("ACME", user)
    print(f"\n{sum(results)} of {len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
