"""
The OAuth server's own password store: a SQLite file next to login_server.py (oauth.db).
This is the only place where a user's password is checked. PostgreSQL has no passwords; the AM
gets its own copy from the OAuth server whenever a password is set.

Only scrypt hashes of passwords and SHA-256 hashes of tickets are stored.
"""
import contextlib
import hashlib
import hmac
import secrets
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS credentials (
  org_code      TEXT NOT NULL,              -- tenant, upper case
  username      TEXT NOT NULL,
  password_hash TEXT NOT NULL,              -- scrypt$n$r$p$salt$hash
  must_change   INTEGER NOT NULL,           -- 1 = temporary password, first login not done
  created_at    REAL NOT NULL,
  changed_at    REAL NOT NULL,
  PRIMARY KEY (org_code, username));
CREATE TABLE IF NOT EXISTS first_login_tickets (
  ticket_hash   TEXT PRIMARY KEY,
  org_code      TEXT NOT NULL,
  username      TEXT NOT NULL,
  expires_at    REAL NOT NULL,
  FOREIGN KEY (org_code, username) REFERENCES credentials ON DELETE CASCADE);
"""
N, R, P = 2 ** 15, 8, 3


def hash_password(password):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=2 ** 27)
    return f"scrypt${N}${R}${P}${salt.hex()}${h.hex()}"


def verify(password, stored):
    _, n, r, p, salt, h = stored.split("$")
    got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                         maxmem=2 ** 27)
    return hmac.compare_digest(got.hex(), h)


NOBODY = hash_password(secrets.token_hex(16))   # checked for unknown users: same time, always wrong


class Store:
    def __init__(self, path):
        self.path = path
        with self._db() as db:
            db.executescript(SCHEMA)

    @contextlib.contextmanager
    def _db(self):
        """One connection per call (the server has many threads); commits, or rolls back on error."""
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                yield db
        finally:
            db.close()

    def count(self):
        with self._db() as db:
            return db.execute("SELECT count(*) FROM credentials").fetchone()[0]

    def get(self, org, username):
        with self._db() as db:
            row = db.execute("SELECT * FROM credentials WHERE org_code = ? AND username = ?",
                             (org.upper(), username)).fetchone()
        return dict(row) if row else None

    def check(self, org, username, password):
        """The user's row if the password is right, else None."""
        row = self.get(org, username)
        ok = verify(password, row["password_hash"] if row else NOBODY)
        return row if row and ok else None

    def set_password(self, org, username, password, must_change):
        """Adds the user or replaces the password. Any open ticket stops working."""
        now, h = time.time(), hash_password(password)
        with self._db() as db:
            db.execute("DELETE FROM first_login_tickets WHERE org_code = ? AND username = ?",
                       (org.upper(), username))
            db.execute("INSERT INTO credentials VALUES (?, ?, ?, ?, ?, ?) "
                       "ON CONFLICT (org_code, username) DO UPDATE SET password_hash = excluded.password_hash, "
                       "must_change = excluded.must_change, changed_at = excluded.changed_at",
                       (org.upper(), username, h, int(must_change), now, now))

    def delete(self, org, username):
        with self._db() as db:
            db.execute("DELETE FROM credentials WHERE org_code = ? AND username = ?", (org.upper(), username))

    def new_ticket(self, org, username, seconds):
        """A first-login ticket; the user's earlier ones stop working."""
        ticket = secrets.token_urlsafe(32)
        with self._db() as db:
            db.execute("DELETE FROM first_login_tickets WHERE expires_at < ? OR (org_code = ? AND username = ?)",
                       (time.time(), org.upper(), username))
            db.execute("INSERT INTO first_login_tickets VALUES (?, ?, ?, ?)",
                       (hashlib.sha256(ticket.encode()).hexdigest(), org.upper(), username, time.time() + seconds))
        return ticket

    def ticket_user(self, ticket):
        """The credentials row a live ticket belongs to, or None."""
        with self._db() as db:
            row = db.execute("SELECT c.* FROM first_login_tickets t JOIN credentials c USING (org_code, username) "
                             "WHERE t.ticket_hash = ? AND t.expires_at > ? AND c.must_change = 1",
                             (hashlib.sha256(ticket.encode()).hexdigest(), time.time())).fetchone()
        return dict(row) if row else None
