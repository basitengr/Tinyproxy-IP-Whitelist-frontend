#!/usr/bin/env bash
# ============================================================================
# 06-systemd-timers.sh
# Phase 6: Install the reload path-watcher and the expiration-prune timer.
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: This script must be run as root (sudo)." >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== [1/3] Installing tinyproxy-reload path watcher (whitelist.conf -> SIGHUP) ==="
cp "${SRC_DIR}/systemd/tinyproxy-reload.path" /etc/systemd/system/
cp "${SRC_DIR}/systemd/tinyproxy-reload.service" /etc/systemd/system/

echo "=== [2/3] Installing whitelist expiration prune timer (every 10 min) ==="
cp "${SRC_DIR}/systemd/prune-whitelist.service" /etc/systemd/system/
cp "${SRC_DIR}/systemd/prune-whitelist.timer" /etc/systemd/system/

echo "=== [3/3] Enabling and starting units ==="
systemctl daemon-reload
systemctl enable --now tinyproxy-reload.path
systemctl enable --now prune-whitelist.timer

systemctl is-active --quiet tinyproxy-reload.path && echo "tinyproxy-reload.path active." \
  || { echo "ERROR: path watcher failed"; exit 1; }
systemctl is-active --quiet prune-whitelist.timer && echo "prune-whitelist.timer active." \
  || { echo "ERROR: prune timer failed"; exit 1; }

echo "=== Systemd automation units installed ==="
echo "    Verify with: systemctl list-timers prune-whitelist.timer"
echo "                 systemctl status tinyproxy-reload.path"
