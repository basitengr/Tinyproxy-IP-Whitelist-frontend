#!/usr/bin/env bash
# ============================================================================
# deploy.sh — Master orchestrator for the Secure Proxy deployment.
#
# Usage:
#   sudo ./deploy.sh <domain> <letsencrypt-email>
#
# Runs all phases in order on a fresh Ubuntu 24.04 LTS server.
# Safe to re-run (each sub-script is idempotent).
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run as root: sudo ./deploy.sh <domain> <email>" >&2
  exit 1
fi

if [[ $# -lt 2 ]]; then
  echo "Usage: sudo ./deploy.sh <domain> <letsencrypt-email>" >&2
  exit 1
fi

DOMAIN="$1"
EMAIL="$2"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "############################################################"
echo "# Secure Proxy Deployment — domain: ${DOMAIN}"
echo "############################################################"

bash "${DIR}/scripts/01-system-prep.sh"
bash "${DIR}/scripts/02-tinyproxy.sh"

if [[ ! -f /opt/secure-proxy/api/.env ]]; then
  echo ""
  echo "!! /opt/secure-proxy/api/.env will be generated now from .env.example."
  echo "!! Edit SEED_ADMIN_USERNAME / SEED_ADMIN_PASSWORD in it BEFORE the API"
  echo "!! script runs, or re-run 03-auth-api.sh afterward to reseed."
  echo ""
fi

bash "${DIR}/scripts/03-auth-api.sh"
bash "${DIR}/scripts/04-nginx-tls.sh" "${DOMAIN}" "${EMAIL}"
bash "${DIR}/scripts/05-firewall.sh"
bash "${DIR}/scripts/06-systemd-timers.sh"

echo ""
echo "############################################################"
echo "# DEPLOYMENT COMPLETE"
echo "############################################################"
echo "Web UI:     https://${DOMAIN}/"
echo "API health: https://${DOMAIN}/api/health"
echo "Proxy:      ${DOMAIN}:8888  (HTTP CONNECT proxy, no proxy auth)"
echo ""
echo "Admin credentials are in /opt/secure-proxy/api/.env (SEED_ADMIN_*)."
echo "Manage users with:"
echo "  sudo -u proxyauth /opt/secure-proxy/api/venv/bin/python3 \\"
echo "    /opt/secure-proxy/api/manage_users.py list"
echo ""
echo "See docs/RUNBOOK.md for day-2 operations and testing steps."
