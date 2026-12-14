# PostgreSQL runtime security: AM keys, encrypted data and OAuth login

A modified PostgreSQL that runs Secure-ERMS's security by itself, with a login server next to it.

| Part | What it does |
|---|---|
| **OAuth login server** (`login-server/`) | Creates users, keeps and checks their passwords, signs them in |
| **PostgreSQL** (modified) | Lists tenants and users, stores the protected data encrypted, shows it only to those allowed |
| **AM** (`asset-access-service.jar`) | Knows which role may use which protected type, and sends the keys for it |

PostgreSQL has no passwords, and the login server never sees a key: the AM sends the keys straight
to PostgreSQL.

Built on upstream PostgreSQL commit `9e7d152488f197e96f171f0714459c227c3f7693` (master).
Windows only.

**New here?** Do sections 1 to 5 in order, then test with section 6.
**Already have an older copy running?** Go to [Updating](#updating-an-older-copy).

---

## 1. What you need

| Need | Notes |
|---|---|
| Windows 10 or 11, 64-bit | about 10 GB free |
| Visual Studio Build Tools, "Desktop development with C++" | the compiler |
| Strawberry Perl | also brings the OpenSSL that the encryption (`pgcrypto`) needs |
| WinFlexBison | `winget install WinFlexBison.win_flex_bison` |
| Python 3.10 or newer, on the PATH | the login server needs no extra packages |
| Meson and Ninja | `pip install meson ninja` |
| Git | |
| Java 21 | only for the AM jar |
| `asset-access-service.jar` | **not in this repo** (too large): ask the team for it. Without it, use the stand-in of section 8 |

Ports used: 5432 (PostgreSQL), 7000 (login server), 7001 (PostgreSQL's keys endpoint), 8080 (AM).
Another PostgreSQL already on 5432 must be stopped first.

### Clone to `D:\postgres-dev`

```bat
git clone https://github.com/S-Shoaib79/postgre_final.git D:\postgres-dev
```

The scripts use that folder. If you have no `D:` drive, the easiest way is
`subst D: C:\some-folder` before cloning (again after each restart of Windows).

### Check these paths

| File | Path | Change it if |
|---|---|---|
| `build.bat` and `postgresql-changes\contrib\am_keys\build_am_keys.bat` | `C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\...\vcvars64.bat` | your Visual Studio is another version or edition |
| `build.bat` (two places) | `D:\strawberryperl\...` | Strawberry Perl is elsewhere (it installs to `C:\Strawberry` by default) |

## 2. Build

In a **cmd** window (not PowerShell). Use your own Visual Studio and Strawberry paths in the first
two lines:

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
set "PATH=D:\strawberryperl\perl\bin;D:\strawberryperl\c\bin;%LOCALAPPDATA%\Microsoft\WinGet\Packages\WinFlexBison.win_flex_bison_Microsoft.Winget.Source_8wekyb3d8bbwe;%PATH%"
cd /d D:\postgres-dev
meson setup build postgresql --prefix=D:/postgres-dev/install --buildtype=debugoptimized
build.bat
```

Then, in the same window:

```bat
D:\postgres-dev\postgresql-changes\contrib\am_keys\build_am_keys.bat
dir D:\postgres-dev\install\lib\pgcrypto.dll D:\postgres-dev\install\lib\am_keys.dll
```

- The first build takes a while. Expect `PostgreSQL built and installed successfully`, then
  `am_keys.dll built and installed`, and both files listed by `dir`.
- `pgcrypto.dll` missing? Meson did not find OpenSSL: check the Strawberry path, delete the `build`
  folder and start this section again.
- `meson setup` is needed only once. After a change in the C code: `stop.bat`, close every psql
  window, `build.bat`, `build_am_keys.bat`, `start.bat`.

## 3. Settings (once)

### 3a. The database cluster

```bat
cd /d D:\postgres-dev
install\bin\initdb.exe -D D:\postgres-dev\data -U postgres -A trust -E UTF8 --locale=C
echo shared_preload_libraries = 'am_keys'>> data\postgresql.conf
copy new\am_client.conf.example data\am_client.conf
copy login-server\config.example.json login-server\config.json
```

`-A trust` means no database password on this machine: for development only.

### 3b. One shared secret, in three files

Make up one long random value and put the **same** one in all three:

| File | Setting |
|---|---|
| `data\am_client.conf` | `push_secret` |
| `login-server\config.json` | `push_secret` |
| `asset-access-handoff\config\application.yml` | `app.asset-delivery.secret` |

### 3c. The AM's passwords

| In `asset-access-handoff\config\application.yml` | Same value in |
|---|---|
| `spring.datasource.password` | `YOUR-PASSWORD` in the command below |
| `app.bootstrap.admin-password` | `admin_password` in `data\am_client.conf` |

Also choose a `tenant_admin_password` in `data\am_client.conf`. Leave the other settings as they are.

Put `asset-access-service.jar` in `asset-access-handoff\`, then create its database:

```bat
start.bat
install\bin\psql.exe -U postgres -v app_password=YOUR-PASSWORD -f asset-access-handoff\sql\create_database.sql
```

**Do not commit these files with real values.** `data\`, `config.json` and the jar are ignored by
git, but `application.yml` is not.

## 4. Create the `erms` database

Start the AM in its **own** window and leave it open:

```bat
cd /d D:\postgres-dev\asset-access-handoff
java -jar asset-access-service.jar
```

When it says `Started AssetAccessApplication`, run in the first window:

```bat
cd /d D:\postgres-dev
powershell -ExecutionPolicy Bypass -File merged\setup_merged_jar.ps1
install\bin\psql.exe -U postgres -d erms -f merged\04_security.sql
```

Expect steps 1 to 5, one line per test user with their password, then `Done.`

- This **deletes and rebuilds** the database `erms`.
- It makes each tenant's API key in the AM and adds it to `data\am_client.conf`.
- On a second run, warnings with `409` (`MAP_ALREADY_LOADED`, `TENANT_EXISTS`, `USER_EXISTS`) are
  normal: the AM keeps what it has.

## 5. Start and stop

```bat
powershell -ExecutionPolicy Bypass -File D:\postgres-dev\login-server\start.ps1
```

It starts whatever is not running yet (PostgreSQL, the AM, the login server), each server in its own
window, and opens http://127.0.0.1:7000. Expect `Ready.` Leave the windows open.

To stop: `powershell -ExecutionPolicy Bypass -File D:\postgres-dev\login-server\stop.ps1 -StopPostgres`,
then Ctrl+C in the AM's window.

## 6. Test it

### Test users

| Tenant | User | Password | Role |
|---|---|---|---|
| `ACME` | `tara.admin` | `Tara-pass-1` | TENANT_ADMIN, creates users |
| `ACME` | `hugo.reyes` | `Hugo-pass-1` | HR_ADMIN |
| `ACME` | `hana.kim` | `Hana-pass-1` | HR_MANAGER |
| `ACME` | `dan.okafor` | `Dan-pass-1` | DEPT_MANAGER |
| `ACME` | `pete.novak` | `Pete-pass-1` | PAYROLL_OFFICER |
| `ACME` | `alice.sharma` | `Alice-pass-1` | EMPLOYEE |
| `ACME` | `bob.lee` | `Bob-temp-1` (temporary) | EMPLOYEE, first login not done |
| `GLOBEX` | `gina.morales`, `greg.walsh`, `carol.nguyen` | `Gina-pass-1`, `Greg-pass-1`, `Carol-pass-1` | |

Capital letters count. Five wrong passwords block that user for 15 minutes.

### 6a. All automatic

With everything running and nobody signed in:

```bat
cd /d D:\postgres-dev
python login-server\test_first_login.py
python login-server\test_oauth.py
python login-server\test_protected_reads.py
install\bin\psql.exe -X -q -U postgres -d erms -f merged\test_erms_security.sql
```

| Test | Expect |
|---|---|
| `test_first_login.py`: create a user, first login, password changes | `36 of 36 checks passed` |
| `test_oauth.py`: tokens, refresh, sign-out, keys | `22/22 passed` |
| `test_protected_reads.py`: real value or `NOT ALLOWED` | `26 of 26 checks passed` |
| `test_erms_security.sql`: the access rules | `ALL PASSED (38 Secure-ERMS checks)` |

### 6b. Create a user, first login (browser)

1. Sign in at http://127.0.0.1:7000 as `ACME` / `tara.admin` / `Tara-pass-1`.
2. Click **Create a user**, fill it in with role `EMPLOYEE`, and copy the temporary password.
3. In a private window, sign in as that user with the temporary password. Expect **Choose a new
   password**.
4. Choose one, for example `My-own-Pass-2`. Expect to be signed in, with the keys A01, A03 and A04
   shown as `set`.
5. Sign out. The temporary password is now refused, and the new one works.

### 6c. Encrypted data (psql)

Open psql: `install\bin\psql.exe -U postgres -d erms`

1. With nobody signed in:
   ```sql
   SELECT employee_id, first_name, date_of_birth, ssn FROM employees WHERE employee_id = 3106;
   ```
   Expect `NOT ALLOWED` for `date_of_birth` and `ssn`, never encrypted text.
2. Sign in `alice.sharma` in the browser and run it again. Expect the real `date_of_birth`, and
   `NOT ALLOWED` for `ssn`: her role does not have it.
3. Read as her role:
   ```sql
   SET erms.tenant_id = '1001';
   SET erms.employee_id = '3106';
   SET ROLE erms_employee;
   SELECT date_of_birth FROM employees;      -- real value
   SELECT ssn FROM employees;                -- ERROR: permission denied
   RESET ROLE;
   ```
4. Sign her out and run step 1 again: `NOT ALLOWED`.

A longer walk through every part, with the logs to look at: `TEST_FLOW.md`.

---

## 7. How it works

```
 Setup, once
   roles, protected types, matrix, tenants ──► PostgreSQL ──► AM

 A tenant admin creates a user                   (page /users, or POST /oauth/users)
   login server   keeps the temporary password, "first login not done"
   PostgreSQL     employee + user, status PENDING_FIRST_LOGIN, no password
   AM             user, password and role

 First login                                     (AM login NOT called, no keys)
   login server   checks the temporary password, asks for a new one, checks the rules
                  ──► AM gets the new password and role
                  ──► PostgreSQL: status ACTIVE
                  then the normal login below

 Normal login
   login server   checks the password (wrong: it stops here)
                  ──► PostgreSQL: session in oauth_tokens, login_status = 1
                  ──► AM: send this user's keys
   AM             ──► PostgreSQL keys endpoint (7001): one key per type of the role,
                      stored in user_asset_map only for a live session of that user
   login server   gives the user their tokens; on any failure the session ends

 After login
   read a protected column      real value, or NOT ALLOWED
   change password              login server + AM; the user's other sessions end
   last session ends, or the user or tenant is disabled     keys removed at once
   role changed                 AM is told, keys the new role does not have are removed
                                (blocked by default, see below)
```

Who may use what (S select, I insert, U update):

| Type | HR_ADMIN | HR_MANAGER | DEPT_MANAGER | PAYROLL_OFFICER | EMPLOYEE | TENANT_ADMIN |
|---|---|---|---|---|---|---|
| A01 Date of birth | S I U | S | S | | S | |
| A02 SSN | S I U | S | | S | | |
| A03 Salary | | S | | S I U | S | |
| A04 Account number | | | | S I U | S I U | |

**Reading a protected column** shows the real value only if the role may read that type **and** a
signed-in user of that tenant has the key. `COPY` and `pg_dump` still write the encrypted data, so
backups can be restored.

**Role changes** are refused by the client's schema (`Employee business role is immutable in this
PoC`). `merged\allow_role_changes.sql` lifts that; run it only if the client agrees.

**Passwords** are in `login-server\oauth.db`, as scrypt hashes. Back it up: if it is lost, every
password must be set again. From the command line:

```bat
python login-server\manage_users.py set-password ACME tara.admin
python login-server\manage_users.py temporary ACME bob.lee
python login-server\manage_users.py test-users
```

More detail, and the calls for a frontend: `login-server\FIRST_LOGIN_FLOW.md`. All the OAuth
endpoints: `login-server\README.md`.

### Folders

| Path | What |
|---|---|
| `postgresql/` | The full PostgreSQL source with our changes applied: this is what gets built |
| `postgresql-changes/` | Only the files we changed or added, and the keys endpoint (`contrib/am_keys/`) |
| `patches/runtime-security.patch` | The same changes as one patch against the upstream commit |
| `merged/` | The `erms` database: schema, data, access rules, setup scripts |
| `secure_erms/pack/` | The client's schema and access rules, unchanged |
| `login-server/` | The login server, its tests, start and stop scripts |
| `asset-access-handoff/` | The AM's config, SQL and scripts; the jar goes here |
| `new/am_client.conf.example` | Template for `data\am_client.conf` |
| `*.bat` | Build, start, stop, status and psql helpers |

Change C code in `postgresql/` **and** copy the file to `postgresql-changes/`.

## 8. Without the AM jar

`login-server\am_stub.py` stands in for the AM. Do sections 1 to 3b, then:

1. In `data\am_client.conf`: `url =` (empty), `api_key.1001 = test-acme` and
   `api_key.1002 = test-globex` (any text).
2. In `login-server\config.json`: `"am_url": "http://127.0.0.1:8097"`.
3. Run:
   ```bat
   cd /d D:\postgres-dev
   start.bat
   merged\setup_merged.bat
   install\bin\psql.exe -U postgres -d erms -f merged\04_security.sql
   powershell -ExecutionPolicy Bypass -File login-server\start.ps1
   ```

`setup_merged.bat` says the AM does not have the passwords yet; that is fine, it gets them at each
user's first sign-in. Then test with section 6.

## Updating an older copy

Close every psql window, then in cmd:

```bat
cd /d D:\postgres-dev
powershell -ExecutionPolicy Bypass -File login-server\stop.ps1 -StopPostgres
git pull
build.bat
postgresql-changes\contrib\am_keys\build_am_keys.bat
start.bat
install\bin\psql.exe -U postgres -d erms -f merged\05_oauth.sql
install\bin\psql.exe -U postgres -d erms -f merged\oauth_passwords.sql
install\bin\psql.exe -U postgres -d erms -f merged\04_security.sql
powershell -ExecutionPolicy Bypass -File login-server\start.ps1
python login-server\manage_users.py test-users
```

Your data stays. The last line is needed once: passwords used to be checked by the AM, and until it
has run nobody can sign in.

## When something fails

| Problem | Fix |
|---|---|
| `Wrong tenant, username or password.` for everyone | The login server has no passwords yet: `python login-server\manage_users.py test-users` |
| `Too many failed sign-ins` | Wait 15 minutes, or restart the login server |
| `Sign-in is unavailable: the AM could not deliver the keys` | `push_secret` is not the same in the three files (3b), or `am_keys` is not running. Restart the AM after changing `application.yml` |
| `am_keys is not listening on port 7001` | `shared_preload_libraries = 'am_keys'` is missing in `data\postgresql.conf`, or `am_keys.dll` was not built; restart PostgreSQL. Right after creating `erms`, wait 10 seconds and run `start.ps1` again |
| `No API key for tenant ...` | Run `merged\setup_merged_jar.ps1` again (without the jar: section 8, step 1) |
| Build: `PermissionError ... libpq.dll` or `psql.exe` | Something from `install\bin` is still open: close every psql window, stop PostgreSQL, run `build.bat` again |
| Build: `Failed to load Visual Studio environment` | Wrong `vcvars64.bat` path, see section 1 |
| `postgres.exe` or `psql.exe` ends with `0xC0000135` | DLLs missing: wrong Strawberry Perl path in `build.bat` |
| `could not open extension control file ... pgcrypto` | Built without OpenSSL, see section 2 |
| The AM stops with `Could not get Connection` | Start PostgreSQL first |
| `oauth_tokens is missing` | Run `merged\05_oauth.sql` on `erms` |
| `NOT ALLOWED` where you expect a value | Nobody of that tenant with that type is signed in. The `[ERMS_DECRYPT]` lines in `data\server.log` say why |
| WARNING `could not get the asset values from AM` in `server.log` | Harmless: the keys come with the login delivery |
| WARNING `AM refused ... (HTTP 401)` | Wrong `admin_password` or `api_key.<tenant_id>` in `data\am_client.conf` |
| The matrix must change in the AM | Stop the jar, run `asset-access-handoff\sql\reset_database.sql` as `postgres`, start it, remove the `api_key.*` lines from `am_client.conf`, run `setup_merged_jar.ps1` |

Logs: `data\server.log` (PostgreSQL), the login server's window, the AM's window.
