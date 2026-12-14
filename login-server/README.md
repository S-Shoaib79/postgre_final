# Login → AM → keys in PostgreSQL

```
login (tenant, username, password): browser form, or POST /oauth/token
   → login app checks the password in its own store, oauth.db (wrong: it ends here)
   → the session (loginId) goes into oauth_tokens, login_status = 1
         (the PostgreSQL hook makes the user_asset_map rows)
   → login app asks the AM for the keys, with the tenant's API key and the loginId
   → AM sends the keys straight to PostgreSQL: POST 127.0.0.1:7001/api/am/keys, same loginId
   → PostgreSQL (the am_keys background worker) writes them into user_asset_map,
     only if the loginId is a live session of that user
   → the user's last session ends (revoke, sign-out, expiry): login_status = 0, keys removed
```
The login app never sees a key. Creating users, the first login and passwords: `FIRST_LOGIN_FLOW.md`.
The keys endpoint runs inside PostgreSQL
(`postgresql-changes/contrib/am_keys`, loaded with `shared_preload_libraries = 'am_keys'`).

## OAuth 2.0

`login_server.py` is an OAuth 2.0 server. Sessions are kept in PostgreSQL (`oauth_tokens`,
made by `merged\05_oauth.sql`), so they survive a restart of the login app. Only SHA-256 hashes
of the tokens are stored.

| Endpoint | Standard | What |
|---|---|---|
| `POST /oauth/token` | RFC 6749 | `grant_type=password` (`tenant`, `username`, `password`) or `grant_type=refresh_token` (`refresh_token`). Answers `access_token`, `refresh_token`, `expires_in`, `scope`, `login_id`. Each refresh swaps **both** tokens; the old ones stop working. |
| `POST /oauth/introspect` | RFC 7662 | `token` → `{ "active": true, "username", "tenant_id", "sub", "scope", "exp", ... }` or `{ "active": false }` |
| `POST /oauth/first-login` | ours | `first_login_ticket`, `new_password` → tokens. First sign-in only, see `FIRST_LOGIN_FLOW.md`. |
| `POST /oauth/users` | ours | Bearer, TENANT_ADMIN: creates a user of the admin's tenant with a temporary password |
| `POST /oauth/password` | ours | Bearer: `current_password`, `new_password`; also sent to the AM |
| `POST /oauth/revoke` | RFC 7009 | `token` (access or refresh) → ends the whole session. Always `200`. |
| `GET /oauth/userinfo` | | `Authorization: Bearer <access token>` → user, tenant and which keys are set (never the keys) |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 | Endpoint list (also at `/.well-known/openid-configuration`) |

Bodies are form-encoded or JSON. `client_id` (body or HTTP Basic) must be in `clients` in
`config.json`; it defaults to `erms_web`. Access tokens last `token_lifetime_seconds` (1 hour),
refresh tokens `refresh_token_lifetime_seconds` (8 hours). Every `sweep_seconds` the app ends
expired sessions. A user stays signed in (`login_status = 1`) while **any** of their sessions is
live. The browser form makes a session without a refresh token.

```powershell
# a token, then who it belongs to
$t = Invoke-RestMethod -Method Post http://127.0.0.1:7000/oauth/token -Body @{grant_type='password'; tenant='ACME'; username='hana.kim'; password='Hana-pass-1'}
Invoke-RestMethod http://127.0.0.1:7000/oauth/userinfo -Headers @{Authorization = "Bearer $($t.access_token)"}
```

Test everything (servers running): `python D:\postgres-dev\login-server\test_oauth.py`

## 1. Start

In PowerShell:
```powershell
powershell -ExecutionPolicy Bypass -File D:\postgres-dev\login-server\start.ps1
```
This starts PostgreSQL (if needed, with its keys endpoint on port 7001), the AM stub and the login app. The two Python servers open in their own windows; leave them open.

## 2. Log in

Open http://127.0.0.1:7000 and sign in with:
- Tenant: `ACME`
- Username: `hana.kim`
- Password: `Hana-pass-1`

Nobody can sign in? Set the test passwords: `python D:\postgres-dev\login-server\manage_users.py test-users`

## 3. See the tables in PostgreSQL

```powershell
& 'D:\postgres-dev\install\bin\psql.exe' -U postgres -d erms -f 'D:\postgres-dev\login-server\show_tables.sql'
```
- `hana.kim` has `login_status` **1**.
- `user_asset_map` has her role's rows (A01, A02, A03), each with a 44-character `asset_key`.

Press **Sign out** on the page and run it again: `login_status` is **0** and the `asset_key` values are empty.

Other users to try: `alice.sharma` (ACME) and `greg.walsh` (tenant `GLOBEX`).

## 4. Stop

```powershell
powershell -ExecutionPolicy Bypass -File D:\postgres-dev\login-server\stop.ps1
```
Add `-StopPostgres` to stop PostgreSQL too.

---

## For the AM developer

**1. The login app calls the AM** (a new endpoint the AM needs):
```
POST {AM}/api/v1/auth/login
X-Api-Key: <tenant's API key>
Content-Type: application/json
{ "tenantId": 1001, "username": "hana.kim", "password": "...", "loginId": "<one-time id>" }
```
Answer **OK or FAILURE only, no keys**:
- `200 { "result": "OK" }` if the password is right
- `401 { "result": "FAILURE" }` if it's wrong

**2. After an OK, the AM sends the keys to PostgreSQL:**
```
POST http://127.0.0.1:7001/api/am/keys
X-AM-Secret: <push_secret from data\am_client.conf>
Content-Type: application/json
{ "loginId": "<same id>", "username": "hana.kim",
  "assets": [ { "name": "A01", "value": "<32-byte key, base64, 44 characters>" } ] }
```
- `X-AM-Secret` is a shared secret, agreed privately.
- `loginId` is **required** and must be the one from the login call: it is the id of the user's
  OAuth session. Keys sent with any other loginId, or for a session that has ended, are refused
  (`NOT_SIGNED_IN`); without one the answer is `MISSING_LOGIN_ID`.
- `name` is the type id (`A01`–`A04`); types outside the user's role are ignored.
- The user must be signed in; PostgreSQL waits up to 10 seconds for the login.
- Optional `"tenantId"`: only needed if two tenants have a signed-in user with the same username.
- The answer is `200`, listing which keys were stored.
- An error answer has a `code`: `INVALID_SECRET`, `INVALID_JSON`, `INVALID_VALUE`, `MISSING_LOGIN_ID`, `NOT_SIGNED_IN` or `AMBIGUOUS_USER`.

Until the real AM has this, `am_stub.py` plays it. To use the real AM, set `"am_url": ""` in `config.json` (the AM's address is then taken from `data\am_client.conf`).

## Files

| File | What |
|---|---|
| `login_server.py` | The login page and OAuth 2.0 server: creates users, checks passwords, keeps the session in `oauth_tokens`, sets `login_status`, asks the AM for the keys |
| `credentials.py`, `oauth.db` | The password store (the .db is not in git; back it up) |
| `manage_users.py` | Sets passwords from the command line |
| `test_first_login.py` | End-to-end test: create a user, first login, password changes |
| `test_oauth.py` | End-to-end test: tokens, refresh, introspect, revoke, keys, am_keys refusing a wrong loginId |
| `..\merged\05_oauth.sql` | `oauth_tokens` and the session functions (safe to run again) |
| `am_stub.py` | Stand-in for the AM until the Java side is ready |
| `config.json` | Settings: port, AM address, `push_secret` for the stub (not in git) |
| `start.ps1`, `stop.ps1` | Start and stop everything |
| `show_tables.sql` | Shows `user_accounts` and `user_asset_map` |

The keys endpoint, in `D:\postgres-dev\postgresql-changes\contrib\am_keys`:

| File | What |
|---|---|
| `am_keys.cpp` | C++: the HTTP request and answer, the secret check, the settings |
| `am_keys_worker.c` | C: the background worker inside PostgreSQL; writes `user_asset_map` |
| `am_keys.h` | The C interface between the two |
| `build_am_keys.bat` | Builds `am_keys.dll` into `install\lib` |

Settings in `data\am_client.conf`: `push_secret`, `keys_port` (7001), `keys_database` (erms), `keys_wait_seconds` (10).
