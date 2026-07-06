#!/usr/bin/env python3
"""
prune_expired.py — deletes expired whitelist rows and expired sessions, and
regenerates /etc/tinyproxy/tinyproxy.conf (template + dynamic Allow lines)
to match. Run by prune-whitelist.timer.

Tinyproxy has no 'Include' directive, so the live config is the static
template concatenated with the current set of non-expired "Allow <ip>"
lines, written atomically. The tinyproxy-reload.path systemd unit picks up
the change and reloads automatically.
"""
import os
import sqlite3
from datetime import datetime, timezone

import db as dbschema

DB_PATH = os.environ.get("DB_PATH", "/opt/secure-proxy/data/proxyauth.db")
TINY_TEMPLATE_PATH = os.environ.get("TINY_TEMPLATE_PATH", "/etc/tinyproxy/tinyproxy.conf.template")
TINY_CONF_PATH = os.environ.get("TINY_CONF_PATH", "/etc/tinyproxy/tinyproxy.conf")

WHITELIST_HEADER = (
    "# ----------------------------------------------------------------------------\n"
    "# DYNAMIC ACCESS CONTROL LIST (machine-managed, regenerated below the template)\n"
    "# ----------------------------------------------------------------------------\n"
    "Allow 127.0.0.1\n"
)


def main():
    now = datetime.now(timezone.utc)
    conn = sqlite3.connect(DB_PATH)
    dbschema.init_and_migrate(conn)

    deleted_ips = conn.execute(
        "DELETE FROM whitelist WHERE expires_at <= ?", (now.isoformat(),)
    ).rowcount
    deleted_sessions = conn.execute(
        "DELETE FROM sessions WHERE expires_at <= ?", (now.isoformat(),)
    ).rowcount
    conn.commit()

    rows = conn.execute(
        "SELECT ip FROM whitelist WHERE expires_at > ?", (now.isoformat(),)
    ).fetchall()
    conn.close()

    with open(TINY_TEMPLATE_PATH, "r") as f:
        template = f.read()

    lines = [template, WHITELIST_HEADER]
    for (ip,) in rows:
        lines.append(f"Allow {ip}\n")

    tmp_path = TINY_CONF_PATH + ".tmp"
    with open(tmp_path, "w") as f:
        f.writelines(lines)
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, TINY_CONF_PATH)  # atomic; triggers tinyproxy-reload.path

    print(f"Pruned {deleted_ips} expired whitelist entries, {deleted_sessions} expired sessions. "
          f"{len(rows)} active entries remain.")


if __name__ == "__main__":
    main()
