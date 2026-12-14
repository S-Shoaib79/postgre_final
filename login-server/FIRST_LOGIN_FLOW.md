# Users, passwords and the first login

The OAuth server (`login_server.py`) creates the users, keeps their passwords and checks every
sign-in. PostgreSQL only lists the users. The AM gets a copy of each password.

| Where | What it has |
|---|---|
| OAuth server, `login-server\oauth.db` | Password (scrypt hash) and "must choose a new one" |
| PostgreSQL, `employees`, `user_accounts` | Name, role, status, login status. **No password**: `password_hash` is always `MANAGED-BY-OAUTH`, and any other value is refused |
| AM | Its own copy of the password, and the role |

```
1. CREATE        frontend, signed in as the tenant's TENANT_ADMIN: POST /oauth/users
                   {username, first_name, last_name, role}
                   OAuth server: temporary password stored, first login not done
                   PostgreSQL:   employee + user, status = PENDING_FIRST_LOGIN
                   POST /api/v1/users {username, password, role, displayName} -> AM

2. FIRST SIGN-IN user: tenant + username + temporary password
                   checked in the OAuth server
                   AM login NOT called; no session, no keys
                   answer: "choose a new password" + a ticket (5 minutes, one use)

3. NEW PASSWORD  OAuth server checks the rules, then
                   PUT /api/v1/users/{u}/password and /role ----------------> AM
                   OAuth server: new password stored, first login done
                   PostgreSQL:   status = ACTIVE, activated_on = now()

4. NORMAL FLOW   at once, and at every later sign-in:
                   password checked in the OAuth server (wrong: it stops here)
                   session in oauth_tokens, login_status = 1
                   POST /api/v1/auth/login ---------------------------------> AM
                   AM pushes the keys to am_keys --> user_asset_map

5. CHANGE LATER  signed-in user: POST /oauth/password {current, new}
                   AM first, then the OAuth server; the user's other sessions end

6. NEW ROLE      UPDATE employees SET role_id = ...   (needs merged/allow_role_changes.sql)
                   PostgreSQL hook, after commit:
                   PUT /api/v1/users/{u}/role {role} -----------------------> AM
                   keys the new role does not have are removed at once;
                   keys of types it adds come with the next sign-in
```

The client's schema forbids role changes (`Employee business role is immutable in this PoC`), so
step 6 does nothing until someone runs `merged\allow_role_changes.sql`.

Password rules: at least 8 characters (`password_min_length` in `config.json`) and at most 72
bytes, an uppercase letter, a lowercase letter, a digit, not containing the username, and
different from the current password.

## For the frontend

Every answer is JSON. Send `Authorization: Bearer <access token>` where it says Bearer.

| Call | Who | Fields | Answer |
|---|---|---|---|
| `POST /oauth/token` | anyone | `grant_type=password`, `tenant`, `username`, `password` | tokens; or `400 password_change_required` with `first_login_ticket` and `password_rules` |
| `POST /oauth/first-login` | has a ticket | `first_login_ticket`, `new_password` [, `confirm_password`] | tokens; or `400 invalid_password` (the ticket still works) |
| `POST /oauth/users` | Bearer, TENANT_ADMIN | `username`, `first_name`, `last_name`, `role` [, `department_id`, `temporary_password`] | `201` with `temporary_password`, `status`, `am_registered` |
| `POST /oauth/password` | Bearer | `current_password`, `new_password` [, `confirm_password`] | `200`; or `400` |

- The new user always belongs to the admin's own tenant. `TENANT_ADMIN` itself cannot be given
  this way. `403`: not an admin. `409`: the username is taken.
- Without `temporary_password` one is made up. It is in the answer once and cannot be read later.
- No CORS headers are sent: call these from the frontend's server, or from the same address.
- The same things as web pages: `/users` and `/password`, linked after signing in.

## First admin, forgotten passwords, test data

```powershell
python D:\postgres-dev\login-server\manage_users.py set-password ACME tara.admin   # asks for it
python D:\postgres-dev\login-server\manage_users.py temporary ACME bob.lee         # a new temporary one
python D:\postgres-dev\login-server\manage_users.py test-users                     # Alice-pass-1, ...
```

## If something fails

| Case | Result |
|---|---|
| AM down when the user is created | The user is created, `am_registered` is `false`; step 3 registers them in the AM |
| AM down or refuses at step 3 or 5 | The password is not changed; try again |
| PostgreSQL fails when the user is created | Nothing is created |
| PostgreSQL fails at step 3 | The new password counts; the next sign-in sets `ACTIVE` |
| AM down when a role changes | The role changes here; the next sign-in sends it to the AM |
| The AM has an old password | At sign-in it is sent the right one and asked again |
| 5 wrong passwords in 15 minutes | Refused for a while (counted in memory, per user) |
| Ticket expired or used | Sign in with the temporary password again |
| `oauth.db` is lost | Nobody can sign in: set the passwords again with `manage_users.py`. Back it up |

## Where it is in the code

| Part | Where |
|---|---|
| Password store and tickets | `login-server/credentials.py` |
| Password check, sign-in | `login_server.py` `authenticate`, `sign_in` |
| Creating a user | `login_server.py` `create_user`, `db_create_user` |
| New password, to the AM | `login_server.py` `complete_first_login`, `change_password`, `am_set_password` |
| PostgreSQL refuses passwords | `merged/oauth_passwords.sql` |
| The insert hook leaves these users to the OAuth server | `execMain.c` `_PGS_rsc_user_created` (`erms.user_from_oauth`) |
| Changed role, to the AM | `execMain.c` `_PGS_rsc_role_changed`; at sign-in `login_server.py` `am_set_role` |
| Test | `login-server/test_first_login.py` |

A user added with plain SQL (`INSERT INTO user_accounts`) is still sent to the AM by the hook, with
a random password, but cannot sign in until `manage_users.py` gives them one.

Passwords travel to this server and to the AM over plain HTTP, which is fine on one
machine; use HTTPS before they are on different ones.
