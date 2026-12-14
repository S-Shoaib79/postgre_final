-- ============================================================================
-- Passwords live in the OAuth server (login-server), not in PostgreSQL.
--
--   psql -U postgres -d erms -f oauth_passwords.sql      (safe to run again;
--   01_schema.sql runs it for a fresh database)
--
-- The OAuth server creates users, stores and checks their passwords and tells
-- the AM about them. user_accounts only lists the users: the client's
-- password_hash column stays, but it can hold nothing except a marker.
-- ============================================================================
BEGIN;
UPDATE user_accounts SET password_hash = 'MANAGED-BY-OAUTH'
 WHERE password_hash <> 'MANAGED-BY-OAUTH';
ALTER TABLE user_accounts ALTER COLUMN password_hash SET DEFAULT 'MANAGED-BY-OAUTH';
ALTER TABLE user_accounts DROP CONSTRAINT IF EXISTS ck_user_account_no_password;
ALTER TABLE user_accounts ADD CONSTRAINT ck_user_account_no_password
    CHECK (password_hash = 'MANAGED-BY-OAUTH');
COMMIT;
