#!/usr/bin/env python3
"""
manage_users.py — Admin CLI for the Secure Proxy Dashboard user store.

Usage:
  python3 manage_users.py add-user <username> <password> [--admin]
  python3 manage_users.py set-password <username> <new_password>
  python3 manage_users.py set-admin <username> <0|1>
  python3 manage_users.py gen-api-key <username>        # prints raw key once (legacy/automation)
  python3 manage_users.py disable <username>
  python3 manage_users.py enable <username>
  python3 manage_users.py list
  python3 manage_users.py prune-expired                  # manual whitelist/session prune
"""
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timezone

from passlib.context import CryptContext

import db as dbschema

DB_PATH = os.environ.get("DB_PATH", "/opt/secure-proxy/data/proxyauth.db")
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")


def get_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    dbschema.init_and_migrate(conn)
    return conn


def add_user(username, password, is_admin=False):
    conn = get_conn()
    pw_hash = pwd_ctx.hash(password)
    conn.execute(
        "INSERT INTO users (username, password_hash, created_at, disabled, is_admin) "
        "VALUES (?, ?, ?, 0, ?) "
        "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, is_admin=excluded.is_admin",
        (username, pw_hash, datetime.now(timezone.utc).isoformat(), int(is_admin)),
    )
    conn.commit()
    print(f"User '{username}' created/updated. is_admin={is_admin}")


def set_password(username, password):
    conn = get_conn()
    cur = conn.execute("SELECT 1 FROM users WHERE username=?", (username,))
    if not cur.fetchone():
        print(f"No such user: {username}", file=sys.stderr)
        sys.exit(1)
    conn.execute("UPDATE users SET password_hash=? WHERE username=?",
                 (pwd_ctx.hash(password), username))
    conn.commit()
    print(f"Password updated for '{username}'.")


def set_admin(username, flag: str):
    conn = get_conn()
    cur = conn.execute("SELECT 1 FROM users WHERE username=?", (username,))
    if not cur.fetchone():
        print(f"No such user: {username}", file=sys.stderr)
        sys.exit(1)
    val = 1 if flag in ("1", "true", "yes") else 0
    conn.execute("UPDATE users SET is_admin=? WHERE username=?", (val, username))
    conn.commit()
    print(f"User '{username}' is_admin={bool(val)}.")


def gen_api_key(username):
    conn = get_conn()
    cur = conn.execute("SELECT 1 FROM users WHERE username=?", (username,))
    if not cur.fetchone():
        print(f"No such user: {username}", file=sys.stderr)
        sys.exit(1)
    raw_key = secrets.token_urlsafe(32)
    conn.execute("UPDATE users SET api_key_hash=? WHERE username=?",
                 (pwd_ctx.hash(raw_key), username))
    conn.commit()
    print(f"API key for '{username}' (shown ONCE, store it now):")
    print(raw_key)


def set_disabled(username, disabled: bool):
    conn = get_conn()
    conn.execute("UPDATE users SET disabled=? WHERE username=?", (int(disabled), username))
    conn.commit()
    print(f"User '{username}' {'disabled' if disabled else 'enabled'}.")


def list_users():
    conn = get_conn()
    rows = conn.execute(
        "SELECT username, created_at, disabled, is_admin, (api_key_hash IS NOT NULL) FROM users"
    ).fetchall()
    print(f"{'username':<20}{'created_at':<28}{'disabled':<10}{'is_admin':<10}{'has_api_key'}")
    for u, created, disabled, is_admin, has_key in rows:
        print(f"{u:<20}{created:<28}{bool(disabled):<10}{bool(is_admin):<10}{bool(has_key)}")


def prune_expired():
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    cur1 = conn.execute("DELETE FROM whitelist WHERE expires_at <= ?", (now,))
    cur2 = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    conn.commit()
    print(f"Pruned {cur1.rowcount} expired whitelist entries, {cur2.rowcount} expired sessions.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    cmd = sys.argv[1]
    args = sys.argv[2:]

    if cmd == "add-user" and len(args) in (2, 3):
        is_admin_flag = len(args) == 3 and args[2] == "--admin"
        add_user(args[0], args[1], is_admin=is_admin_flag)
    elif cmd == "set-password" and len(args) == 2:
        set_password(*args)
    elif cmd == "set-admin" and len(args) == 2:
        set_admin(*args)
    elif cmd == "gen-api-key" and len(args) == 1:
        gen_api_key(*args)
    elif cmd == "disable" and len(args) == 1:
        set_disabled(args[0], True)
    elif cmd == "enable" and len(args) == 1:
        set_disabled(args[0], False)
    elif cmd == "list":
        list_users()
    elif cmd == "prune-expired":
        prune_expired()
    else:
        print(__doc__)
        sys.exit(1)
