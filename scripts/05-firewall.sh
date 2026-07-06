#!/usr/bin/env bash
# ============================================================================
# 05-firewall.sh
# Phase 5: iptables baseline firewall.
#
# Design note (see Phase 1 architecture discussion):
# We do NOT attempt to mirror the dynamic Tinyproxy whitelist into iptables.
# Port 8888 is opened at the packet level for everyone; Tinyproxy's own
# `Allow` ACL (re-read on SIGHUP/reload) is the actual access-control layer.
# Keeping a single source of truth for the dynamic ACL avoids drift between
# two independently-updated filters (a common source of either lockouts or
# accidental opens). iptables here protects: SSH, default-deny posture, and
# basic abuse mitigation (SYN flood / port scan throttling).
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: This script must be run as root (sudo)." >&2
  exit 1
fi

SSH_PORT="${SSH_PORT:-22}"

echo "=== [1/6] Installing iptables-persistent (non-interactive) ==="
echo "iptables-persistent iptables-persistent/autosave_v4 boolean true" | debconf-set-selections
echo "iptables-persistent iptables-persistent/autosave_v6 boolean true" | debconf-set-selections
DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent

echo "=== [2/6] Flushing existing rules (clean baseline) ==="
iptables -F
iptables -X
iptables -t nat -F

echo "=== [3/6] Default policies: deny inbound, allow outbound ==="
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

echo "=== [4/6] Core allow rules ==="
# Loopback always allowed
iptables -A INPUT -i lo -j ACCEPT
# Established/related connections (return traffic)
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Drop invalid packets
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP

# SSH — rate-limited to slow brute force (fail2ban handles deeper enforcement)
iptables -A INPUT -p tcp --dport "${SSH_PORT}" -m conntrack --ctstate NEW \
  -m recent --set --name SSH --rsource
iptables -A INPUT -p tcp --dport "${SSH_PORT}" -m conntrack --ctstate NEW \
  -m recent --update --seconds 60 --hitcount 6 --name SSH --rsource -j DROP
iptables -A INPUT -p tcp --dport "${SSH_PORT}" -j ACCEPT

# HTTP (only needed transiently for ACME HTTP-01 challenge / redirect to HTTPS)
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
# HTTPS — the only public entrypoint to the Auth API / Web UI
iptables -A INPUT -p tcp --dport 443 -j ACCEPT

# Tinyproxy port — open at packet level; Allow-list ACL inside Tinyproxy
# itself is the real gate (see design note above).
iptables -A INPUT -p tcp --dport 8888 -m conntrack --ctstate NEW -j ACCEPT

echo "=== [5/6] ICMP (ping) — allow but rate-limited (diagnostics, not attack surface) ==="
iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 5/s -j ACCEPT

echo "=== [6/6] Logging dropped packets (sampled) and persisting rules ==="
iptables -A INPUT -m limit --limit 5/min -j LOG --log-prefix "iptables-dropped: " --log-level 4

netfilter-persistent save

echo "=== Firewall baseline applied ==="
echo "    SSH: rate-limited on port ${SSH_PORT}"
echo "    80/443: open (nginx)"
echo "    8888: open at packet level (Tinyproxy Allow-ACL is the real gate)"
echo ""
echo "    NOTE: ensure your SSH session/key works BEFORE closing this shell."

echo "=== Deploying fail2ban jails (SSH + Auth API brute-force protection) ==="
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cp "${SRC_DIR}/scripts/fail2ban/secure-proxy-api.conf" /etc/fail2ban/filter.d/secure-proxy-api.conf
cp "${SRC_DIR}/scripts/fail2ban/jail.local" /etc/fail2ban/jail.local
systemctl enable fail2ban
systemctl restart fail2ban
sleep 1
systemctl is-active --quiet fail2ban && echo "fail2ban active." || echo "WARNING: fail2ban did not start — check logs."
