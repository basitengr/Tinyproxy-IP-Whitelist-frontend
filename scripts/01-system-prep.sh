#!/usr/bin/env bash
# ============================================================================
# 01-system-prep.sh
# Phase 2: Base system preparation for Ubuntu 24.04 LTS
# Idempotent: safe to re-run.
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: This script must be run as root (sudo)." >&2
  exit 1
fi

echo "=== [1/4] Updating package index ==="
apt-get update -y

echo "=== [2/4] Upgrading existing packages (security patches) ==="
DEBIAN_FRONTEND=noninteractive apt-get upgrade -y

echo "=== [3/4] Installing base dependencies ==="
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  tinyproxy \
  nginx \
  python3 \
  python3-venv \
  python3-pip \
  sqlite3 \
  certbot \
  python3-certbot-nginx \
  apache2-utils \
  ufw \
  fail2ban \
  curl \
  jq \
  unattended-upgrades

echo "=== [4/4] Creating service user 'proxyauth' (no shell, no login) ==="
if ! id -u proxyauth >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin proxyauth
  echo "Created system user: proxyauth"
else
  echo "User 'proxyauth' already exists, skipping."
fi

# Standard directory layout used by all subsequent scripts
mkdir -p /opt/secure-proxy/{api,web,logs,data}
mkdir -p /etc/tinyproxy
chown -R proxyauth:proxyauth /opt/secure-proxy

echo "=== System prep complete ==="
