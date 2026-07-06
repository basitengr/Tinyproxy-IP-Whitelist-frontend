#!/usr/bin/env bash
# ============================================================================
# 04-nginx-tls.sh
# Phase 4: Configure nginx as TLS-terminating reverse proxy + serve web UI,
# and issue a Let's Encrypt certificate via certbot.
#
# Usage: sudo ./04-nginx-tls.sh <domain> <email-for-letsencrypt>
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: This script must be run as root (sudo)." >&2
  exit 1
fi

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <domain> <email>" >&2
  exit 1
fi

DOMAIN="$1"
EMAIL="$2"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SITE_AVAILABLE=/etc/nginx/sites-available/secure-proxy.conf
SITE_ENABLED=/etc/nginx/sites-enabled/secure-proxy.conf

echo "=== [1/6] Copying web UI static assets ==="
mkdir -p /opt/secure-proxy/web /var/www/html/.well-known/acme-challenge
cp -r "${SRC_DIR}/web/." /opt/secure-proxy/web/
chown -R proxyauth:proxyauth /opt/secure-proxy/web

echo "=== [2/6] Provisioning nginx-level Basic Auth gate for the static UI ==="
# This is a SEPARATE credential layer from the app's own users (defense in
# depth: the whitelist form itself isn't even reachable without it). It is
# intentionally NOT applied to /api/ — see comment in the nginx template.
HTPASSWD_FILE=/etc/nginx/.htpasswd
if [[ ! -f "${HTPASSWD_FILE}" ]]; then
  GATE_USER="${HTACCESS_USER:-portal}"
  GATE_PASS="${HTACCESS_PASSWORD:-$(openssl rand -base64 18)}"
  htpasswd -bc "${HTPASSWD_FILE}" "${GATE_USER}" "${GATE_PASS}" >/dev/null
  chmod 640 "${HTPASSWD_FILE}"
  chown root:www-data "${HTPASSWD_FILE}"
  echo "    -> Generated nginx Basic Auth gate credentials (SAVE THESE NOW, shown once):"
  echo "       user: ${GATE_USER}"
  echo "       pass: ${GATE_PASS}"
  echo "    -> These are separate from your app admin login. Add another user with:"
  echo "       sudo htpasswd ${HTPASSWD_FILE} <newuser>"
else
  echo "    -> ${HTPASSWD_FILE} already exists, leaving as-is."
fi

echo "=== [3/6] Writing nginx site config for domain: ${DOMAIN} ==="
sed "s/DOMAIN_NAME/${DOMAIN}/g" "${SRC_DIR}/nginx/secure-proxy.conf.template" > "${SITE_AVAILABLE}"

# Temporarily disable HTTPS server block on first run if no cert exists yet,
# so nginx can start and certbot's HTTP-01 challenge can succeed.
if [[ ! -d "/etc/letsencrypt/live/${DOMAIN}" ]]; then
  echo "    -> No existing certificate found; deploying HTTP-only config for ACME challenge first."
  cat > "${SITE_AVAILABLE}" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};
    location /.well-known/acme-challenge/ {
        root /var/www/html;
    }
    location / {
        return 200 'OK - awaiting certificate issuance';
        add_header Content-Type text/plain;
    }
}
EOF
fi

ln -sf "${SITE_AVAILABLE}" "${SITE_ENABLED}"
rm -f /etc/nginx/sites-enabled/default

echo "=== [4/6] Validating and reloading nginx ==="
nginx -t
systemctl enable nginx
systemctl restart nginx

echo "=== [5/6] Requesting Let's Encrypt certificate ==="
if [[ ! -d "/etc/letsencrypt/live/${DOMAIN}" ]]; then
  certbot certonly --nginx --non-interactive --agree-tos \
    --email "${EMAIL}" -d "${DOMAIN}"
else
  echo "    -> Certificate already exists for ${DOMAIN}, skipping issuance."
fi

echo "=== [6/6] Deploying final HTTPS site config and reloading ==="
sed "s/DOMAIN_NAME/${DOMAIN}/g" "${SRC_DIR}/nginx/secure-proxy.conf.template" > "${SITE_AVAILABLE}"
nginx -t
systemctl reload nginx

# certbot's systemd timer (installed by the package) auto-renews; confirm it's active
systemctl enable --now certbot.timer 2>/dev/null || true

echo "=== nginx + TLS configured for https://${DOMAIN} ==="
