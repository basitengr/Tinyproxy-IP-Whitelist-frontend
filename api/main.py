"""
Secure Proxy Dashboard API
===========================
Session-cookie based (no more per-request Basic Auth on these endpoints).
Login issues a server-side session (httpOnly cookie) so logout actually
invalidates it. Regular users see/manage only their own whitelist entries;
admins see/manage everyone's.

Run behind nginx (TLS termination + X-Forwarded-For). Never expose directly.
"""
import ipaddress
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Request, Response, HTTPException, Depends
from pydantic import BaseModel
from passlib.context import CryptContext

import db as dbschema

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
DB_PATH = os.environ.get("DB_PATH", "/opt/secure-proxy/data/proxyauth.db")
TINY_TEMPLATE_PATH = os.environ.get("TINY_TEMPLATE_PATH", "/etc/tinyproxy/tinyproxy.conf.template")
TINY_CONF_PATH = os.environ.get("TINY_CONF_PATH", "/etc/tinyproxy/tinyproxy.conf")
WHITELIST_TTL_HOURS = float(os.environ.get("WHITELIST_TTL_HOURS", "24"))
SESSION_TTL_MINUTES = int(os.environ.get("SESSION_TTL_MINUTES", "30"))
TRUSTED_PROXY_HOPS = int(os.environ.get("TRUSTED_PROXY_HOPS", "1"))

SESSION_COOKIE = "session"
CSRF_HEADER = "x-requested-with"  # any non-empty value is accepted

pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

app = FastAPI(title="Secure Proxy Dashboard API", version="2.0.0")


# ----------------------------------------------------------------------------
# Database helpers
# ----------------------------------------------------------------------------
@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.execute("PRAGMA journal_mode=WAL;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def audit(username: str | None, source_ip: str, action: str, success: bool, detail: str = ""):
    with db() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, username, source_ip, action, success, detail) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(), username, source_ip, action, int(success), detail),
        )


# ----------------------------------------------------------------------------
# Rate limiting (simple in-memory sliding window; single uvicorn worker)
# ----------------------------------------------------------------------------
_attempts: dict[str, list[float]] = {}
RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW_SEC = 60


def check_rate_limit(key: str):
    now = time.time()
    window = _attempts.setdefault(key, [])
    window[:] = [t for t in window if now - t < RATE_LIMIT_WINDOW_SEC]
    if len(window) >= RATE_LIMIT_MAX:
        raise HTTPException(status_code=429, detail="Too many attempts. Try again shortly.")
    window.append(now)


# ----------------------------------------------------------------------------
# IP detection & validation
# ----------------------------------------------------------------------------
def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        parts = [p.strip() for p in xff.split(",")]
        idx = max(len(parts) - TRUSTED_PROXY_HOPS, 0)
        candidate = parts[idx]
    else:
        candidate = request.client.host if request.client else None

    if not candidate:
        raise HTTPException(status_code=400, detail="Could not determine client IP")
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid client IP detected")
    if ip_obj.is_link_local or ip_obj.is_multicast:
        raise HTTPException(status_code=400, detail="Unroutable client IP rejected")
    return str(ip_obj)


def validate_ip_string(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="Not a valid IP address")


# ----------------------------------------------------------------------------
# Tinyproxy config regeneration (template + dynamic Allow lines)
# ----------------------------------------------------------------------------
WHITELIST_HEADER = (
    "# ----------------------------------------------------------------------------\n"
    "# DYNAMIC ACCESS CONTROL LIST (machine-managed, regenerated below the template)\n"
    "# ----------------------------------------------------------------------------\n"
    "Allow 127.0.0.1\n"
)


def rewrite_tinyproxy_conf():
    now = datetime.now(timezone.utc)
    with db() as conn:
        rows = conn.execute(
            "SELECT ip FROM whitelist WHERE expires_at > ?", (now.isoformat(),)
        ).fetchall()

    with open(TINY_TEMPLATE_PATH, "r") as f:
        template = f.read()

    lines = [template, WHITELIST_HEADER]
    for (ip,) in rows:
        # No trailing inline comments — Tinyproxy's parser doesn't support
        # end-of-line comments on directive lines.
        lines.append(f"Allow {ip}\n")

    tmp_path = TINY_CONF_PATH + ".tmp"
    with open(tmp_path, "w") as f:
        f.writelines(lines)
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, TINY_CONF_PATH)  # atomic; triggers tinyproxy-reload.path


# ----------------------------------------------------------------------------
# Auth helpers
# ----------------------------------------------------------------------------
def verify_user_password(username: str, password: str):
    """Returns (ok, is_admin) tuple."""
    with db() as conn:
        row = conn.execute(
            "SELECT password_hash, disabled, is_admin FROM users WHERE username=?", (username,)
        ).fetchone()
    if not row or row[1]:
        return False, False
    return pwd_ctx.verify(password, row[0]), bool(row[2])


def create_session(username: str) -> tuple[str, datetime]:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=SESSION_TTL_MINUTES)
    with db() as conn:
        conn.execute(
            "INSERT INTO sessions (token, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (token, username, now.isoformat(), expires.isoformat()),
        )
    return token, expires


class CurrentUser(BaseModel):
    username: str
    is_admin: bool


def get_current_user(request: Request) -> CurrentUser:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    now = datetime.now(timezone.utc)
    with db() as conn:
        row = conn.execute(
            "SELECT s.username, u.is_admin FROM sessions s "
            "JOIN users u ON u.username = s.username "
            "WHERE s.token=? AND s.expires_at > ? AND u.disabled = 0",
            (token, now.isoformat()),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Session expired or invalid")
    return CurrentUser(username=row[0], is_admin=bool(row[1]))


def require_csrf_header(request: Request):
    """
    Lightweight CSRF mitigation for the cookie-based session: state-changing
    requests must carry a custom header. A plain cross-site HTML form cannot
    set custom headers, and a cross-site fetch/XHR attempt would need a CORS
    preflight that this API does not grant (no Access-Control-Allow-Origin),
    so the browser blocks it before the request ever lands here.
    """
    if not request.headers.get(CSRF_HEADER):
        raise HTTPException(status_code=403, detail="Missing required header")


# ----------------------------------------------------------------------------
# Schemas
# ----------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


class AddEntryRequest(BaseModel):
    ip: str | None = None  # omitted = "add my own current IP"


class EntryOut(BaseModel):
    id: int
    ip: str
    username: str
    whitelisted_at: str
    expires_at: str


# ----------------------------------------------------------------------------
# Startup
# ----------------------------------------------------------------------------
@app.on_event("startup")
def on_startup():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db() as conn:
        dbschema.init_and_migrate(conn)


# ----------------------------------------------------------------------------
# Public routes
# ----------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/login")
def login(payload: LoginRequest, request: Request, response: Response):
    client_ip = get_client_ip(request)
    check_rate_limit(f"login:{client_ip}")

    ok, is_admin = verify_user_password(payload.username, payload.password)
    if not ok:
        audit(payload.username, client_ip, "login", False, "bad credentials")
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token, expires = create_session(payload.username)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=SESSION_TTL_MINUTES * 60,
        path="/",
    )
    audit(payload.username, client_ip, "login", True)
    return {"username": payload.username, "is_admin": is_admin, "expires_at": expires.isoformat()}


# ----------------------------------------------------------------------------
# Authenticated routes
# ----------------------------------------------------------------------------
@app.post("/api/logout")
def logout(
    request: Request,
    response: Response,
    user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(require_csrf_header),
):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        with db() as conn:
            conn.execute("DELETE FROM sessions WHERE token=?", (token,))
    response.delete_cookie(SESSION_COOKIE, path="/")
    audit(user.username, get_client_ip(request), "logout", True)
    return {"status": "logged_out"}


@app.get("/api/session")
def session_info(user: CurrentUser = Depends(get_current_user)):
    return {"username": user.username, "is_admin": user.is_admin}


@app.get("/api/entries", response_model=list[EntryOut])
def list_entries(user: CurrentUser = Depends(get_current_user)):
    now = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        if user.is_admin:
            rows = conn.execute(
                "SELECT id, ip, username, whitelisted_at, expires_at "
                "FROM whitelist WHERE expires_at > ? ORDER BY expires_at DESC",
                (now,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, ip, username, whitelisted_at, expires_at "
                "FROM whitelist WHERE expires_at > ? AND username = ? ORDER BY expires_at DESC",
                (now, user.username),
            ).fetchall()
    return [
        EntryOut(id=r[0], ip=r[1], username=r[2], whitelisted_at=r[3], expires_at=r[4])
        for r in rows
    ]


@app.post("/api/entries", response_model=EntryOut)
def add_entry(
    payload: AddEntryRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(require_csrf_header),
):
    client_ip = get_client_ip(request)
    check_rate_limit(f"add:{user.username}")

    if payload.ip:
        if not user.is_admin:
            raise HTTPException(status_code=403, detail="Only admins can whitelist an arbitrary IP")
        target_ip = validate_ip_string(payload.ip)
        owner = user.username
    else:
        target_ip = client_ip
        owner = user.username

    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=WHITELIST_TTL_HOURS)
    with db() as conn:
        conn.execute(
            """
            INSERT INTO whitelist (ip, username, whitelisted_at, expires_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                username=excluded.username,
                whitelisted_at=excluded.whitelisted_at,
                expires_at=excluded.expires_at
            """,
            (target_ip, owner, now.isoformat(), expires.isoformat()),
        )
        row = conn.execute(
            "SELECT id, ip, username, whitelisted_at, expires_at FROM whitelist WHERE ip=?",
            (target_ip,),
        ).fetchone()

    rewrite_tinyproxy_conf()
    audit(user.username, client_ip, "add_entry", True, f"ip={target_ip}")
    return EntryOut(id=row[0], ip=row[1], username=row[2], whitelisted_at=row[3], expires_at=row[4])


@app.delete("/api/entries/{entry_id}")
def revoke_entry(
    entry_id: int,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(require_csrf_header),
):
    client_ip = get_client_ip(request)
    with db() as conn:
        row = conn.execute(
            "SELECT id, ip, username FROM whitelist WHERE id=?", (entry_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Entry not found")
        if not user.is_admin and row[2] != user.username:
            raise HTTPException(status_code=403, detail="Not your entry")
        conn.execute("DELETE FROM whitelist WHERE id=?", (entry_id,))

    rewrite_tinyproxy_conf()
    audit(user.username, client_ip, "revoke_entry", True, f"id={entry_id} ip={row[1]}")
    return {"status": "revoked", "id": entry_id, "ip": row[1]}
