#!/usr/bin/env bash
# ============================================================================
# 03-auth-api.sh
# Phase 3: Deploy the FastAPI Auth API that whitelists client IPs in Tinyproxy.
# Idempotent: safe to re-run (re-syncs code/deps, preserves existing DB/.env).
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: This script must be run as root (sudo)." >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR=/opt/secure-proxy/api
DATA_DIR=/opt/secure-proxy/data
VENV_DIR="${APP_DIR}/venv"
ENV_FILE="${APP_DIR}/.env"

echo "=== [1/6] Copying application code ==="
mkdir -p "${APP_DIR}" "${DATA_DIR}"
cp "${SRC_DIR}/api/main.py" "${APP_DIR}/main.py"
cp "${SRC_DIR}/api/db.py" "${APP_DIR}/db.py"
cp "${SRC_DIR}/api/manage_users.py" "${APP_DIR}/manage_users.py"
cp "${SRC_DIR}/api/prune_expired.py" "${APP_DIR}/prune_expired.py"
cp "${SRC_DIR}/api/requirements.txt" "${APP_DIR}/requirements.txt"

echo "=== [2/6] Creating/refreshing Python virtual environment ==="
if [[ ! -d "${VENV_DIR}" ]]; then
  python3 -m venv "${VENV_DIR}"
fi
"${VENV_DIR}/bin/pip" install --upgrade pip -q
"${VENV_DIR}/bin/pip" install -r "${APP_DIR}/requirements.txt" -q

echo "=== [3/6] Provisioning .env (secrets) ==="
if [[ ! -f "${ENV_FILE}" ]]; then
  cp "${SRC_DIR}/api/.env.example" "${ENV_FILE}"
  echo "    -> EDIT ${ENV_FILE} to set SEED_ADMIN_PASSWORD before first run if you haven't already."
else
  echo "    -> .env already exists, leaving as-is."
fi
chmod 600 "${ENV_FILE}"

echo "=== [4/6] Setting permissions for proxyauth on tinyproxy.conf ==="
# proxyauth writes /etc/tinyproxy/tinyproxy.conf directly (template + dynamic
# Allow lines concatenated — Tinyproxy has no Include directive). The actual
# `reload` of Tinyproxy is handled by a root-owned systemd path-unit watcher
# (installed in Phase 6), so the API process itself never needs sudo or
# elevated privileges.
usermod -aG tinyproxy proxyauth || true
# Directory write permission is required to CREATE the .tmp file used for
# the atomic rename — chown'ing only tinyproxy.conf itself is insufficient.
chgrp tinyproxy /etc/tinyproxy
chmod 775 /etc/tinyproxy
chown proxyauth:tinyproxy /etc/tinyproxy/tinyproxy.conf /etc/tinyproxy/tinyproxy.conf.template || true
chmod 664 /etc/tinyproxy/tinyproxy.conf || true
chmod 644 /etc/tinyproxy/tinyproxy.conf.template || true
chown -R proxyauth:proxyauth "${APP_DIR}" "${DATA_DIR}"

echo "=== [5/6] Seeding initial admin user (only if no users exist yet) ==="
# shellcheck disable=SC1090
set -a; source "${ENV_FILE}"; set +a
USER_COUNT=$(sudo -u proxyauth env DB_PATH="${DATA_DIR}/proxyauth.db" \
  "${VENV_DIR}/bin/python3" - <<'PYEOF'
import sqlite3, os
try:
    conn = sqlite3.connect(os.environ["DB_PATH"])
    conn.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT, api_key_hash TEXT, created_at TEXT, disabled INTEGER DEFAULT 0)")
    print(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
except Exception:
    print(0)
PYEOF
)

if [[ "${USER_COUNT}" -eq 0 ]]; then
  sudo -u proxyauth env DB_PATH="${DATA_DIR}/proxyauth.db" \
    "${VENV_DIR}/bin/python3" "${APP_DIR}/manage_users.py" add-user \
    "${SEED_ADMIN_USERNAME}" "${SEED_ADMIN_PASSWORD}" --admin
  echo "    -> Seeded admin user '${SEED_ADMIN_USERNAME}' (is_admin=1)."
else
  echo "    -> Users already exist (${USER_COUNT}), skipping seed."
  # Upgrade path: if this admin username already existed from a pre-dashboard
  # install, it predates the is_admin column and defaults to 0. Ensure it's
  # promoted so the upgrade doesn't silently lock the original admin out of
  # admin-only dashboard features.
  sudo -u proxyauth env DB_PATH="${DATA_DIR}/proxyauth.db" \
    "${VENV_DIR}/bin/python3" "${APP_DIR}/manage_users.py" set-admin \
    "${SEED_ADMIN_USERNAME}" 1 2>/dev/null || true
fi

echo "=== [6/6] Installing systemd service ==="
cp "${SRC_DIR}/systemd/secure-proxy-api.service" /etc/systemd/system/secure-proxy-api.service
systemctl daemon-reload
systemctl enable secure-proxy-api
systemctl restart secure-proxy-api
sleep 1
systemctl is-active --quiet secure-proxy-api && echo "Auth API is running on 127.0.0.1:8000." \
  || { echo "ERROR: secure-proxy-api failed to start"; journalctl -u secure-proxy-api --no-pager -n 40; exit 1; }

echo "=== Auth API deployed ==="
