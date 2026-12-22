"""Accounts, sessions, roles, API tokens. Passwords use scrypt; session and token values are stored only as hashes."""
import base64, hashlib, hmac, os, re, secrets, time

from fastapi import Depends, HTTPException, Request

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
TTL, FAILS, S = 12 * 3600, {}, {}
digest = lambda v: hashlib.sha256(v.encode()).hexdigest()


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return base64.b64encode(salt + hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)).decode()


def check_pw(pw, stored):
    raw = base64.b64decode(stored)
    return hmac.compare_digest(hash_pw(pw, raw[:16]), stored)


DUMMY = hash_pw(secrets.token_hex(8))


def valid_new(username, pw):
    if not re.fullmatch(r"[a-z0-9._-]{2,40}", username):
        raise HTTPException(400, "Use 2 to 40 letters, numbers, dots or dashes for the username.")
    if len(pw) < 12:
        raise HTTPException(400, "Use a password of at least 12 characters.")


async def bootstrap(db):
    """The login from .env is always an admin. It is re-applied only when .env changes, so a password changed in the app stays."""
    name, pw = os.environ["CONSOLE_USER"].strip().lower(), os.environ["CONSOLE_PASSWORD"].strip()
    old = await db.q("SELECT value FROM settings WHERE key='env_login'")
    if old and check_pw(f"{name}\n{pw}", old[0]["value"]):
        return
    await db.q("INSERT INTO users(username,pw,role) VALUES (%s,%s,'admin') ON CONFLICT (username) DO UPDATE SET pw=excluded.pw,role='admin',active=true", (name, hash_pw(pw)))
    await db.q("INSERT INTO settings VALUES ('env_login',%s) ON CONFLICT (key) DO UPDATE SET value=excluded.value", (hash_pw(f"{name}\n{pw}"),))


async def login(db, username, pw, ip):
    now = time.time()
    for k in list(FAILS):
        FAILS[k] = [t for t in FAILS[k] if t > now - 300]
        if not FAILS[k]:
            del FAILS[k]
    if len(FAILS.get(username, [])) >= 8 or sum(map(len, FAILS.values())) >= 60:
        raise HTTPException(429, "Too many attempts. Wait five minutes.")
    r = await db.q("SELECT id,username,pw,role,active FROM users WHERE username=%s", (username,))
    good = check_pw(pw, r[0]["pw"] if r else DUMMY) and bool(r) and r[0]["active"]      # same work for unknown names
    if not good:
        FAILS.setdefault(username, []).append(now)
        await db.audit(username[:40] or "?", "login failed", ip)
        raise HTTPException(401, "Wrong username or password.")
    FAILS.pop(username, None)
    token = secrets.token_urlsafe(32)
    await db.q("INSERT INTO sessions VALUES (%s,%s,now()+make_interval(secs=>%s))", (digest(token), r[0]["id"], TTL))
    await db.q("UPDATE users SET last_login=now() WHERE id=%s", (r[0]["id"],))
    await db.audit(username, "signed in", ip)
    return token


async def current(request: Request):
    t = request.cookies.get("cti", "")
    r = t and await S["db"].q("SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=%s AND s.expires>now() AND u.active", (digest(t),))
    if not r:
        raise HTTPException(401, "not signed in")
    return r[0]


def need(role):
    async def dep(u=Depends(current)):
        if ROLES[u["role"]] < ROLES[role]:
            raise HTTPException(403, f"This needs the {role} role.")
        return u
    return dep


async def machine(request: Request):
    """API token for feeds, TAXII and scripts: 'Authorization: Bearer X', or Basic with the token as password (firewalls)."""
    kind, _, val = request.headers.get("authorization", "").partition(" ")
    if kind.lower() == "basic":
        try:
            val = base64.b64decode(val).decode().partition(":")[2]
        except ValueError:
            val = ""
    r = val.strip() and await S["db"].q("UPDATE api_tokens SET last_used=now() WHERE hash=%s AND revoked_at IS NULL RETURNING name", (digest(val.strip()),))
    if not r:
        raise HTTPException(401, "API token required", headers={"WWW-Authenticate": 'Basic realm="CTI feeds"'})
    return r[0]["name"]
