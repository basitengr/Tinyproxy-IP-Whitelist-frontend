# Secure IP-Whitelisted Proxy

**A credential-free HTTP proxy gated entirely by dynamic IP whitelisting — with a self-service web dashboard, session-based auth API, and fully automated deployment.**

Users authenticate once through a secure web dashboard. Their public IP is detected automatically and whitelisted in [Tinyproxy](https://tinyproxy.github.io/) within about a second — no proxy username/password ever required. When their ISP hands them a new IP, they simply log in again. Entries expire automatically after a configurable TTL.

Built for and tested on **Ubuntu Server 24.04 LTS** with **Tinyproxy 1.11.x**.

---

## Table of Contents

- [Why this exists](#why-this-exists)
- [Architecture](#architecture)
- [Features](#features)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Installation](#installation)
- [Step-by-step: what each deployment phase does](#step-by-step-what-each-deployment-phase-does)
- [Using the dashboard](#using-the-dashboard)
- [Using the REST API directly](#using-the-rest-api-directly)
- [Configuring proxy clients](#configuring-proxy-clients)
- [User management](#user-management)
- [Security design](#security-design)
- [Operations](#operations)
- [Troubleshooting](#troubleshooting)
- [Lessons learned / gotchas](#lessons-learned--gotchas)
- [Contributing](#contributing)
- [License](#license)

---

## Why this exists

Many applications, devices, and mobile OSes support HTTP proxies but handle proxy authentication poorly or not at all. Managing per-client proxy credentials is painful; leaving a proxy open to the internet is not an option.

This project takes a different approach: **the proxy itself has no authentication at all**. Access is controlled purely by an IP allow-list, and the allow-list is managed through a separate, properly secured web application. Authenticate once from any device → that device's network is authorized → every proxy-capable app on it just works.

## Architecture

```
                        ┌──────────────────────────────┐
  User (browser) ──────▶│  nginx  (443, Let's Encrypt) │
                        │  • TLS termination            │
                        │  • HTTP Basic Auth gate       │
                        │    in front of the dashboard  │
                        │  • rate limiting              │
                        └──────────────┬───────────────┘
                                       │ 127.0.0.1:8000
                        ┌──────────────▼───────────────┐
                        │  Auth API (FastAPI/Uvicorn)  │
                        │  • bcrypt password hashing    │
                        │  • server-side sessions       │
                        │    (httpOnly cookies)         │
                        │  • role-scoped entries        │
                        │  • SQLite: users, whitelist,  │
                        │    sessions, audit log        │
                        │  • atomic config rewrite      │
                        └──────────────┬───────────────┘
                                       │ writes /etc/tinyproxy/tinyproxy.conf
                        ┌──────────────▼───────────────┐
                        │  systemd path-unit watcher    │──▶ systemctl reload tinyproxy
                        └──────────────┬───────────────┘         (SIGHUP, no dropped
                                       │                          connections)
                        ┌──────────────▼───────────────┐
  Proxy clients ───────▶│  Tinyproxy (:8888)            │
  (any device)          │  • Allow <ip> ACL only        │
                        │  • zero proxy credentials     │
                        └──────────────────────────────┘
```

**Key design decision — single source of truth.** The SQLite database is authoritative. The live `tinyproxy.conf` is always *regenerated in full* (static template + current `Allow` lines) and written atomically, never patched incrementally. A root-owned systemd path-unit watches the file and reloads Tinyproxy — so the API process itself runs fully unprivileged, with systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`, syscall filtering) and no sudo access whatsoever.

**Deliberately *not* done:** mirroring the dynamic whitelist into iptables. Keeping two independently-updated dynamic ACLs in sync is a reliability and security liability (drift means either lockouts or accidental holes). iptables provides the static default-deny baseline; Tinyproxy's own `Allow` list is the single dynamic gate.

## Features

- **Zero proxy credentials** — whitelisted IPs connect to `host:8888` directly from any browser, mobile OS, or app with HTTP proxy support
- **Self-service dashboard** — login, view whitelisted IPs (ID, IP, owner, added, expires), one-click *Add My IP*, per-row *Revoke*, logout
- **Role-based access** — regular users see and manage only their own entries; admins see and manage everyone's, and can whitelist arbitrary IPs
- **Automatic expiry** — entries expire after a configurable TTL (default 24 h); a systemd timer prunes them; re-authenticating refreshes the clock
- **Instant effect** — whitelist changes reach Tinyproxy within ~1 second via a path-unit-triggered `SIGHUP` reload that does not drop established connections
- **Defense in depth** — Let's Encrypt TLS, a *separate* nginx Basic Auth gate in front of the dashboard page itself, strict CSP (no inline scripts), bcrypt hashing, server-side revocable sessions, CSRF header requirement, split rate limiting (strict on login, generous on dashboard traffic), fail2ban jails, iptables default-deny, hardened systemd units
- **Full audit trail** — every login, add, and revoke recorded with timestamp, username, and source IP
- **One-command reproducible deployment** — `sudo ./deploy.sh <domain> <email>` on a fresh Ubuntu 24.04 box; every script is idempotent and safe to re-run

## Repository layout

```
deploy.sh                        Master orchestrator — run this
scripts/
  01-system-prep.sh              Packages, service user, directory layout
  02-tinyproxy.sh                Tinyproxy config template + initial live config
  03-auth-api.sh                 API code sync, venv, .env, DB migration, admin seed, systemd unit
  04-nginx-tls.sh                nginx site, .htpasswd gate, Let's Encrypt issuance
  05-firewall.sh                 iptables baseline + fail2ban jails
  06-systemd-timers.sh           Reload path-watcher + expiry prune timer
  fail2ban/                      Jail + filter definitions
api/
  main.py                        FastAPI application (sessions, entries, roles)
  db.py                          Shared schema + idempotent migrations
  manage_users.py                Admin CLI (add users, set admin, passwords)
  prune_expired.py               Expiry pruner (run by systemd timer)
  requirements.txt               Pinned Python dependencies
  .env.example                   Configuration template
nginx/
  secure-proxy.conf.template     Site config (TLS, gates, rate limits)
systemd/
  secure-proxy-api.service       Hardened API service
  tinyproxy-reload.path          Watches tinyproxy.conf for changes
  tinyproxy-reload.service       Root-owned oneshot reload
  prune-whitelist.timer/.service Expiry pruning every 10 minutes
web/
  index.html, app.js             Dashboard (vanilla JS, no build step)
  robots.txt
docs/
  RUNBOOK.md                     Day-2 operations, testing, troubleshooting
```

## Requirements

- Fresh **Ubuntu Server 24.04 LTS** with root/sudo access
- A **domain name** with an A record pointing at the server (required for Let's Encrypt)
- Ports **80** (ACME challenge), **443** (dashboard/API), and **8888** (proxy) reachable from the internet
- Outbound internet access for package installation

## Installation

```bash
git clone https://github.com/<your-username>/secure-ip-whitelisted-proxy.git
cd secure-ip-whitelisted-proxy
chmod +x deploy.sh scripts/*.sh

sudo ./deploy.sh proxy.example.com you@example.com
```

The deployment prints the auto-generated **nginx gate credentials** once — save them. Then set your real application admin password:

```bash
sudo nano /opt/secure-proxy/api/.env          # set SEED_ADMIN_PASSWORD
sudo ./scripts/03-auth-api.sh                  # re-run to seed (idempotent)
```

> **Note:** `SEED_ADMIN_PASSWORD` is only read on *first* seed. To change a
> password later, use the CLI: see [User management](#user-management).

Visit `https://proxy.example.com/` — you'll pass the browser's Basic Auth prompt (gate credentials), then the dashboard login (app credentials).

## Step-by-step: what each deployment phase does

The orchestrator runs six idempotent phases. Each can also be run individually, which is how you apply updates to a single layer.

### Phase 1 — System preparation (`01-system-prep.sh`)
Updates packages and installs `tinyproxy`, `nginx`, `certbot`, `python3-venv`, `sqlite3`, `fail2ban`, `apache2-utils`, and friends. Creates the unprivileged `proxyauth` system user (no shell, no home) that the API runs as, and the `/opt/secure-proxy/{api,web,data,logs}` layout.

### Phase 2 — Tinyproxy (`02-tinyproxy.sh`)
Writes `/etc/tinyproxy/tinyproxy.conf.template` — the static portion of the config (port 8888, logging, `DisableViaHeader`, `ConnectPort` restrictions) — and generates the initial live `tinyproxy.conf` from it with a lone `Allow 127.0.0.1`.

> Tinyproxy has **no `Include` directive**, so the dynamic ACL cannot live in
> a separate file. The API regenerates the entire live config
> (template + `Allow` lines) on every change and writes it atomically.

### Phase 3 — Auth API (`03-auth-api.sh`)
Syncs the FastAPI code to `/opt/secure-proxy/api`, builds a Python venv, provisions `.env`, runs the idempotent DB migration, seeds the initial admin (with `is_admin=1`), grants `proxyauth` write access to the Tinyproxy config **directory** (creating the atomic-rename temp file requires directory write permission, not just file ownership), and installs the hardened systemd service.

### Phase 4 — nginx + TLS (`04-nginx-tls.sh <domain> <email>`)
Generates the `.htpasswd` gate, deploys a temporary HTTP-only config so certbot's HTTP-01 challenge can succeed on a cert-less first run, obtains the Let's Encrypt certificate, then deploys the final HTTPS config: TLS 1.2/1.3 with modern ECDHE ciphers, HSTS, strict CSP, split rate-limit zones, and JSON-formatted 429 responses. Re-running detects the existing cert and skips issuance.

### Phase 5 — Firewall (`05-firewall.sh`)
iptables default-deny inbound; allows SSH (kernel-level rate-limited), 80, 443, and 8888. Persists rules via `iptables-persistent` and deploys fail2ban jails for SSH and repeated `401`/`429` responses on `/api/login`. Override the SSH port with `SSH_PORT=2222 sudo ./scripts/05-firewall.sh`.

### Phase 6 — Automation units (`06-systemd-timers.sh`)
Installs and enables `tinyproxy-reload.path` (watches `tinyproxy.conf`, triggers a root-owned `systemctl reload tinyproxy` within ~1 s of any change) and `prune-whitelist.timer` (every 10 minutes: deletes expired whitelist entries and sessions, regenerates the config).

## Using the dashboard

1. Open `https://your-domain/` → browser Basic Auth prompt (**gate** credentials)
2. Sign in with your **application** credentials
3. Click **➕ Add My IP** — your detected public IP is whitelisted instantly, with its expiry shown
4. Configure any device on that network to use the proxy (below) — no proxy credentials needed
5. IP changed? Just log in and click **Add My IP** again
6. **Revoke** any of your entries at any time; admins can also add arbitrary IPs and manage all entries

## Using the REST API directly

All state-changing calls require the `X-Requested-With` header (CSRF guard — any value works; it proves the request isn't a plain cross-site form).

```bash
COOKIES=/tmp/proxy-session.txt

# Log in (stores session cookie)
curl -s -c "$COOKIES" -X POST https://proxy.example.com/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"secret"}'

# List entries (own entries; all if admin)
curl -s -b "$COOKIES" https://proxy.example.com/api/entries

# Whitelist my current IP
curl -s -b "$COOKIES" -X POST https://proxy.example.com/api/entries \
  -H 'Content-Type: application/json' -H 'X-Requested-With: cli' -d '{}'

# Whitelist a specific IP (admin only)
curl -s -b "$COOKIES" -X POST https://proxy.example.com/api/entries \
  -H 'Content-Type: application/json' -H 'X-Requested-With: cli' \
  -d '{"ip":"203.0.113.7"}'

# Revoke entry by id
curl -s -b "$COOKIES" -X DELETE https://proxy.example.com/api/entries/3 \
  -H 'X-Requested-With: cli'

# Log out (invalidates the session server-side)
curl -s -b "$COOKIES" -X POST https://proxy.example.com/api/logout \
  -H 'X-Requested-With: cli'
```

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/health` | none | Liveness check |
| `POST` | `/api/login` | credentials | Create session, set cookie |
| `GET` | `/api/session` | session | Who am I / role |
| `GET` | `/api/entries` | session | List whitelist entries (role-scoped) |
| `POST` | `/api/entries` | session + CSRF header | Add own IP (`{}`) or any IP (admin, `{"ip":"..."}`) |
| `DELETE` | `/api/entries/{id}` | session + CSRF header | Revoke an entry |
| `POST` | `/api/logout` | session + CSRF header | Destroy session |

## Configuring proxy clients

Once your IP is whitelisted, point anything at `your-domain:8888` with **no username or password**:

| Client | Where |
|---|---|
| Desktop browsers / OS | Network settings → HTTP/HTTPS proxy → `your-domain` : `8888` |
| Android | Wi-Fi → long-press network → Modify → Proxy: Manual |
| iOS | Wi-Fi → ⓘ → Configure Proxy → Manual |
| curl | `curl -x http://your-domain:8888 https://example.com` |
| Any app with proxy support | Same host/port, leave credentials blank |

## User management

```bash
VENV=/opt/secure-proxy/api/venv/bin/python3
CLI=/opt/secure-proxy/api/manage_users.py

sudo -u proxyauth $VENV $CLI add-user alice 'StrongPassw0rd!'           # regular user
sudo -u proxyauth $VENV $CLI add-user bob 'StrongPassw0rd!' --admin     # admin
sudo -u proxyauth $VENV $CLI set-password alice 'NewPassw0rd!'
sudo -u proxyauth $VENV $CLI set-admin alice 1                          # promote
sudo -u proxyauth $VENV $CLI disable alice
sudo -u proxyauth $VENV $CLI list
```

Gate (nginx `.htpasswd`) users are managed separately:

```bash
sudo htpasswd /etc/nginx/.htpasswd newperson
sudo systemctl reload nginx
```

## Security design

| Layer | Mechanism |
|---|---|
| Transport | TLS 1.2/1.3 only (Let's Encrypt, auto-renewing), HSTS with preload |
| Page access | nginx HTTP Basic Auth gate (`.htpasswd`) in front of the dashboard — the page isn't reachable at all without it |
| Application auth | bcrypt-hashed passwords; server-side opaque session tokens in httpOnly/Secure/SameSite=Strict cookies (revocable, unlike stateless JWTs) |
| CSRF | State-changing endpoints require a custom header; cross-site forms can't set one, and no CORS grant exists for cross-site fetch |
| XSS | Strict CSP (`script-src 'self'`, no inline scripts); all dynamic values HTML-escaped |
| Brute force | nginx: 5 req/min on `/api/login`; app-level sliding window; fail2ban bans repeat offenders at the firewall |
| Privilege separation | API runs as a no-shell system user with `NoNewPrivileges`, `ProtectSystem=strict`, syscall filtering; Tinyproxy reloads happen via a root-owned path-unit, never via the API process |
| Information exposure | Generic page copy and error messages; `DisableViaHeader`; `robots.txt`; no unauthenticated status endpoints |
| Audit | Every login/add/revoke logged to SQLite with timestamp, user, and source IP |
| Expiry | Whitelist TTL (default 24 h) + 10-minute prune timer, so a reassigned ISP address doesn't stay authorized for a stranger |

Instant session revocation after a suspected leak:

```bash
sqlite3 /opt/secure-proxy/data/proxyauth.db "DELETE FROM sessions;"
```

## Operations

```bash
# Service health
systemctl status tinyproxy secure-proxy-api nginx
systemctl status tinyproxy-reload.path
systemctl list-timers prune-whitelist.timer

# Live logs
journalctl -u secure-proxy-api -f
journalctl -u tinyproxy -f

# Current live ACL (template + Allow lines)
cat /etc/tinyproxy/tinyproxy.conf

# Audit trail
sqlite3 /opt/secure-proxy/data/proxyauth.db \
  "SELECT ts, username, source_ip, action, success FROM audit_log ORDER BY ts DESC LIMIT 20;"
```

**Backups:** only two stateful pieces exist — `/opt/secure-proxy/data/proxyauth.db` and `/opt/secure-proxy/api/.env`. Everything else is reproducible by re-running the scripts.

**Configuration** lives in `/opt/secure-proxy/api/.env`: `WHITELIST_TTL_HOURS` (default 24), `SESSION_TTL_MINUTES` (default 30), `TRUSTED_PROXY_HOPS` (1 = nginx directly in front). Restart `secure-proxy-api` after changes.

See [`docs/RUNBOOK.md`](docs/RUNBOOK.md) for the full end-to-end test procedure and day-2 reference.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Add IP returns 500 | `proxyauth` can't write the config dir | `sudo chgrp tinyproxy /etc/tinyproxy && sudo chmod 775 /etc/tinyproxy && sudo systemctl restart secure-proxy-api` |
| Whitelisted but proxy returns 403 | Reload didn't fire, or config parse error | `journalctl -u tinyproxy -n 20` — look for `Syntax error`; check `systemctl status tinyproxy-reload.path` |
| "Too many requests" in dashboard | Rate limit tripped | Wait ~60 s; sustained → raise `apizone` rate in the nginx template and re-run phase 4 |
| Cert issuance fails with DNS SERVFAIL | Domain's nameservers misconfigured (often stale DNSSEC `DS` records after a provider move) | Fix DNS, verify via dnschecker.org, re-run phase 4 |
| Locked out of SSH after phase 5 | Non-standard SSH port | Console/rescue → `iptables -F` → re-run with `SSH_PORT=<port>` |
| `bcrypt __about__` warning in logs | bcrypt/passlib version mismatch | Already pinned (`bcrypt==4.0.1`); rebuild the venv if you changed pins |

## Lessons learned / gotchas

Hard-won, environment-specific findings baked into this repo — documented so you don't rediscover them:

1. **Tinyproxy has no `Include` directive.** The dynamic ACL must live inside `tinyproxy.conf` itself; this repo regenerates the whole file from a template on every change.
2. **Tinyproxy rejects inline comments on directive lines.** `Allow 1.2.3.4  # note` is a fatal syntax error — and on `reload`, Tinyproxy *silently keeps running the last good config*, which looks like "reload succeeded but nothing changed."
3. **Tinyproxy 1.11 removed** `MinSpareServers` / `MaxSpareServers` / `StartServers` / `MaxRequestsPerChild`. Only `MaxClients` remains.
4. **`NoNewPrivileges` and sudo don't mix.** The API can't call `systemctl reload` itself under systemd hardening; the path-unit watcher pattern keeps the API fully unprivileged and is cleaner anyway.
5. **Atomic renames need *directory* write permission.** Owning the target file isn't enough to create the `.tmp` file beside it. Also: supplementary group changes (`usermod -aG`) only apply to processes started *after* the change — restart the service.
6. **Recent certbot no longer generates** `options-ssl-nginx.conf` / `ssl-dhparam.pem`. Referencing them breaks nginx startup; hardcode modern TLS settings instead (ECDHE needs no DH params).
7. **Strict CSP silently kills inline `<script>` and `onclick=`.** The page renders, the button does nothing, and the only evidence is in the browser console. Externalize JS instead of weakening the policy.
8. **Scope rate limits per endpoint.** A 5 req/min limit meant for login brute-force will strangle a dashboard that fires several API calls per user action. And make nginx's 429 return JSON, or `fetch().json()` failures will mask the real cause behind generic errors.

## Contributing

Issues and pull requests welcome. Useful conventions:

- Keep every script **idempotent** — safe to re-run on both fresh and existing installs
- DB schema changes go in `api/db.py` as idempotent migrations
- Test against a clean Ubuntu 24.04 VM before submitting
- Security reports: please open a private advisory rather than a public issue

## License

MIT — see [LICENSE](LICENSE).

---

*Built and battle-tested through a real deployment: every gotcha above was hit, diagnosed, and fixed on a live server.*
