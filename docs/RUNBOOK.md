# Secure Proxy — Runbook

## 1. Deployment

```bash
git clone <this repo> secure-proxy && cd secure-proxy
chmod +x deploy.sh scripts/*.sh
sudo ./deploy.sh proxy.example.com you@example.com
```

Re-running `deploy.sh` is safe — every script is idempotent (checks before creating/overwriting).

Before the API starts for the first time, set real admin credentials:
```bash
sudo nano /opt/secure-proxy/api/.env
# set SEED_ADMIN_USERNAME / SEED_ADMIN_PASSWORD
sudo bash scripts/03-auth-api.sh   # re-run to seed if not already seeded
```

## 2. Web UI access gate (separate from app login)

The static "Access Portal" page is gated by its own nginx-level HTTP
Basic Auth (`/etc/nginx/.htpasswd`) — a second, separate credential layer
in front of the page itself, so the dashboard isn't reachable by anyone who
just finds the URL. This is intentionally **not** applied to `/api/`, since
the app's own session cookie/login flow needs to reach those endpoints
directly and stacking another auth layer there would conflict with it.

```bash
# Generated once on first deploy — printed to the terminal, not stored
# anywhere else in plaintext. If lost, reset it:
sudo htpasswd -bc /etc/nginx/.htpasswd portal 'NewGatePassword'
sudo systemctl reload nginx

# Add additional gate users (e.g. one per person who needs the dashboard):
sudo htpasswd /etc/nginx/.htpasswd anotherperson
```

REST/automation clients (curl, scripts, etc.) hitting `/api/login` and
`/api/entries` directly are unaffected by this gate — it only protects the
browser-facing HTML page.

## 3. End-to-end test

```bash
COOKIES=/tmp/cookies.txt

# 1. Confirm health
curl -s https://proxy.example.com/api/health

# 2. Log in (stores the session cookie)
curl -s -c "$COOKIES" -X POST https://proxy.example.com/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"yourpassword"}' | jq

# 3. List current entries (own entries; all entries if admin)
curl -s -b "$COOKIES" https://proxy.example.com/api/entries | jq

# 4. Add your own current IP
curl -s -b "$COOKIES" -X POST https://proxy.example.com/api/entries \
  -H 'Content-Type: application/json' -H 'X-Requested-With: dashboard' \
  -d '{}' | jq

# 5. Use the proxy (no proxy credentials needed)
curl -x http://proxy.example.com:8888 https://example.com -I

# 6. Revoke by entry id (get the id from step 3/4's response)
curl -s -b "$COOKIES" -X DELETE https://proxy.example.com/api/entries/<id> \
  -H 'X-Requested-With: dashboard'

# 7. Log out
curl -s -b "$COOKIES" -X POST https://proxy.example.com/api/logout \
  -H 'X-Requested-With: dashboard'
```

Note: `/api/login`, `/api/logout`, `/api/entries` (POST/DELETE) all require
the `X-Requested-With` header as a lightweight CSRF guard — it's not a
secret, just proof the request didn't come from a plain cross-site HTML
form. The browser dashboard sets this automatically.

## 4. Client configuration

- **Desktop/mobile browsers**: set HTTP/HTTPS proxy to `proxy.example.com:8888`, no username/password.
- **Android**: Wi-Fi settings → modify network → Proxy: Manual → host/port as above.
- **iOS**: Wi-Fi → (i) → Configure Proxy → Manual → host/port as above.
- **Apps with proxy support**: same host:port, no credentials field needed.
- If the device gets a new public IP (e.g. switches networks or ISP reassigns), open the dashboard and click **Add My IP** again.

## 5. User management

```bash
VENV=/opt/secure-proxy/api/venv/bin/python3
SCRIPT=/opt/secure-proxy/api/manage_users.py

sudo -u proxyauth $VENV $SCRIPT add-user alice 'StrongPassw0rd!'          # regular user
sudo -u proxyauth $VENV $SCRIPT add-user bob 'StrongPassw0rd!' --admin    # admin (sees/manages all entries)
sudo -u proxyauth $VENV $SCRIPT set-admin alice 1                         # promote an existing user
sudo -u proxyauth $VENV $SCRIPT disable alice
sudo -u proxyauth $VENV $SCRIPT enable alice
sudo -u proxyauth $VENV $SCRIPT list
```

## 6. Inspecting state

```bash
# Active whitelist entries (live config Tinyproxy is reading — template + dynamic Allow lines)
cat /etc/tinyproxy/tinyproxy.conf

# Audit log (who did what, when, success/fail)
sqlite3 /opt/secure-proxy/data/proxyauth.db \
  "SELECT ts, username, source_ip, action, success FROM audit_log ORDER BY ts DESC LIMIT 20;"

# Currently active (non-expired) whitelist rows, with their dashboard ID
sqlite3 /opt/secure-proxy/data/proxyauth.db \
  "SELECT id, ip, username, expires_at FROM whitelist;"

# Active login sessions
sqlite3 /opt/secure-proxy/data/proxyauth.db \
  "SELECT username, created_at, expires_at FROM sessions;"
```


## 7. Service control

```bash
systemctl status tinyproxy
systemctl status secure-proxy-api
systemctl status nginx
systemctl status tinyproxy-reload.path     # watches tinyproxy.conf
systemctl list-timers prune-whitelist.timer
journalctl -u secure-proxy-api -f          # live API logs
journalctl -u tinyproxy -f                 # live proxy connection logs
```

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `/api/entries` (POST) returns 500 | proxyauth lacks write perms on tinyproxy.conf | `sudo chown proxyauth:tinyproxy /etc/tinyproxy/tinyproxy.conf && sudo chmod 664 /etc/tinyproxy/tinyproxy.conf` |
| Whitelisted but proxy still refuses | path-unit didn't fire | `sudo systemctl status tinyproxy-reload.path`; manually `sudo systemctl reload tinyproxy` |
| 429 on every request | nginx `limit_req` or app-level rate limiter tripped | wait 60s, or raise `authzone rate=` in nginx config |
| Cert renewal failing | port 80 blocked or DNS changed | `sudo certbot renew --dry-run`; confirm `iptables -L` allows 80 |
| Locked out of SSH after firewall script | `SSH_PORT` mismatch | boot via console/rescue, `iptables -F`, re-run with correct `SSH_PORT=` env var |

## 9. Forcing everyone to log out (session revocation)

Sessions are server-side opaque tokens (not stateless JWTs), so they can be
revoked instantly — useful after a suspected credential leak:

```bash
# Kill every active dashboard session immediately
sqlite3 /opt/secure-proxy/data/proxyauth.db "DELETE FROM sessions;"
```

No service restart needed — the next request from any logged-in browser
will get a 401 and bounce back to the login screen.

## 10. Backups

Back up `/opt/secure-proxy/data/proxyauth.db` (users, whitelist, audit log) and `/opt/secure-proxy/api/.env` (secrets) — these are the only stateful pieces. Everything else is reproducible from this repo via `deploy.sh`.
