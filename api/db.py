"""
db.py — shared SQLite schema definition and migration logic.

Schema v2 (dashboard release):
  users:     + is_admin column
  whitelist: now has a surrogate `id` (needed for per-row revoke from the
             dashboard); `ip` remains UNIQUE so only one active entry exists
             per IP regardless of who whitelisted it.
  sessions:  new — server-side opaque session tokens (httpOnly cookie),
             so logout actually invalidates something (a stateless JWT
             can't be revoked early; this can).

init_and_migrate() is idempotent and safe to call on every startup,
including against a pre-dashboard (v1) database with existing data.
"""
import sqlite3


def init_and_migrate(conn: sqlite3.Connection):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username      TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            api_key_hash  TEXT,
            created_at    TEXT NOT NULL,
            disabled      INTEGER NOT NULL DEFAULT 0,
            is_admin      INTEGER NOT NULL DEFAULT 0
        )
    """)
    # v1 -> v2: add is_admin if upgrading an existing DB
    cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    if "is_admin" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")

    legacy_exists = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='whitelist'"
    ).fetchone()
    legacy_has_id = False
    if legacy_exists:
        legacy_cols = {row[1] for row in conn.execute("PRAGMA table_info(whitelist)")}
        legacy_has_id = "id" in legacy_cols

    if not legacy_exists:
        conn.execute("""
            CREATE TABLE whitelist (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                ip             TEXT NOT NULL UNIQUE,
                username       TEXT NOT NULL,
                whitelisted_at TEXT NOT NULL,
                expires_at     TEXT NOT NULL
            )
        """)
    elif not legacy_has_id:
        # v1 schema (ip TEXT PRIMARY KEY, no surrogate id) -> migrate to v2
        conn.execute("""
            CREATE TABLE whitelist_new (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                ip             TEXT NOT NULL UNIQUE,
                username       TEXT NOT NULL,
                whitelisted_at TEXT NOT NULL,
                expires_at     TEXT NOT NULL
            )
        """)
        conn.execute("""
            INSERT INTO whitelist_new (ip, username, whitelisted_at, expires_at)
            SELECT ip, username, whitelisted_at, expires_at FROM whitelist
        """)
        conn.execute("DROP TABLE whitelist")
        conn.execute("ALTER TABLE whitelist_new RENAME TO whitelist")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            username   TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ts         TEXT NOT NULL,
            username   TEXT,
            source_ip  TEXT,
            action     TEXT NOT NULL,
            success    INTEGER NOT NULL,
            detail     TEXT
        )
    """)
    conn.commit()
