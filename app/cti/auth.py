"""Accounts, sessions, roles, API tokens. Passwords use scrypt; session and token values are stored only as hashes."""
import asyncio, base64, hashlib, hmac, os, re, secrets, struct, time
from concurrent.futures import ThreadPoolExecutor

from fastapi import Depends, HTTPException, Request

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
TTL, FAILS, S = 12 * 3600, {}, {}
DEVICE_TTL = 180 * 86400
# Wrong passwords allowed in five minutes. An address is one computer, or a whole office behind one router.
WINDOW, PER_ACCOUNT, PER_ADDRESS = 300, 8, 30
COST = 5                                 # scrypt N=2^14, r=8, p=5
POOL = ThreadPoolExecutor(2)             # password checks are slow on purpose, so they run beside the app, two at a time
digest = lambda v: hashlib.sha256(v.encode()).hexdigest()


def _scrypt(pw, salt, p):
    return hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=p, dklen=32)


def hash_pw(pw):
    salt = secrets.token_bytes(16)
    return f"{COST}$" + base64.b64encode(salt + _scrypt(pw, salt, COST)).decode()


def check_pw(pw, stored):
    p, _, b = stored.rpartition("$")     # older hashes have no cost in front; it was 1
    raw = base64.b64decode(b)
    return hmac.compare_digest(_scrypt(pw, raw[:16], int(p or 1)), raw[16:])


async def slow(fn, *args):
    return await asyncio.get_running_loop().run_in_executor(POOL, fn, *args)


DUMMY = hash_pw(secrets.token_hex(8))


def attempt(limits):
    """Count one try against every key, or refuse it. Counted before the check, so parallel guesses cannot slip through."""
    now = time.time()
    for k in list(FAILS):
        FAILS[k] = [t for t in FAILS[k] if t > now - WINDOW]
        if not FAILS[k]:
            del FAILS[k]
    wait = max((FAILS[k][-n] + WINDOW - now for k, n in limits.items() if len(FAILS.get(k, [])) >= n), default=0)
    if wait > 0:
        m = int(wait // 60) + 1
        raise HTTPException(429, f"Too many wrong passwords. Try again in {m} minute{'s' * (m > 1)}.")
    for k in limits:
        FAILS.setdefault(k, []).append(now)


def device_cookie(username, nonce=None):
    nonce = nonce or secrets.token_urlsafe(16)
    return f"{nonce}." + hmac.new(S["device_key"].encode(), f"{nonce}|{username}".encode(), "sha256").hexdigest()


def known_device(username, cookie):
    return bool(cookie) and hmac.compare_digest(device_cookie(username, cookie.partition(".")[0]).encode(), cookie.encode())


def new_totp():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_code(secret, step):
    d = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), "sha1").digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"


def totp_step(secret, code, last=0, now=None):
    """The 30-second step a code belongs to, or 0. One step of clock drift is fine; a code works only once."""
    code, now = re.sub(r"\s", "", code), int((now or time.time()) // 30)
    return next((s for s in (now, now - 1, now + 1) if secret and s > last and len(code) == 6 and hmac.compare_digest(totp_code(secret, s).encode(), code.encode())), 0)


def valid_new(username, pw):
    if not re.fullmatch(r"[a-z0-9._-]{2,40}", username):
        raise HTTPException(400, "Use 2 to 40 letters, numbers, dots or dashes for the username.")
    if len(pw) < 12:
        raise HTTPException(400, "Use a password of at least 12 characters.")


async def bootstrap(db):
    """The login from .env is always an admin. It is re-applied only when .env changes, so a password changed in the app stays."""
    name, pw = os.environ["CONSOLE_USER"].strip().lower(), os.environ["CONSOLE_PASSWORD"].strip()
    await db.q("INSERT INTO settings VALUES ('device_key',%s) ON CONFLICT DO NOTHING", (secrets.token_hex(32),))
    S["device_key"] = (await db.q("SELECT value FROM settings WHERE key='device_key'"))[0]["value"]
    old = await db.q("SELECT value FROM settings WHERE key='env_login'")
    if old and check_pw(f"{name}\n{pw}", old[0]["value"]):
        return
    await db.q("INSERT INTO users(username,pw,role) VALUES (%s,%s,'admin') ON CONFLICT (username) DO UPDATE SET pw=excluded.pw,role='admin',active=true,totp=NULL,totp_new=NULL", (name, hash_pw(pw)))
    await db.q("INSERT INTO settings VALUES ('env_login',%s) ON CONFLICT (key) DO UPDATE SET value=excluded.value", (hash_pw(f"{name}\n{pw}"),))


async def login(db, username, pw, ip, device="", code=""):
    """A browser that signed in to this account before has its own count, so nobody can lock its owner out by guessing."""
    known = known_device(username, device)
    account, address = ("device", device) if known else ("account", username[:64]), ("address", ip)
    attempt({account: PER_ACCOUNT} if known else {account: PER_ACCOUNT, address: PER_ADDRESS})
    r = await db.q("SELECT id,username,pw,role,active,totp,totp_last FROM users WHERE username=%s", (username,))
    good = await slow(check_pw, pw, r[0]["pw"] if r else DUMMY) and bool(r) and r[0]["active"]      # same work for unknown names
    if not good:
        await db.audit(username[:40] or "?", "login failed", ip)
        raise HTTPException(401, "Wrong username or password.")
    if r[0]["totp"]:
        if not code.strip():
            for k in (account, address):          # the password was right, so this is not a wrong attempt
                if FAILS.get(k) and not (known and k == address):
                    FAILS[k].pop()
            raise HTTPException(401, "Enter the code from your authenticator app.")
        step = totp_step(r[0]["totp"], code, r[0]["totp_last"])
        if not step or not await db.q("UPDATE users SET totp_last=%s WHERE id=%s AND totp_last<%s", (step, r[0]["id"], step)):
            await db.audit(username[:40], "login failed", f"{ip}, wrong code")
            raise HTTPException(401, "That code from your authenticator app is not right, or was already used.")
    FAILS.pop(account, None)
    if not known and FAILS.get(address):
        FAILS[address].pop()
    if not r[0]["pw"].startswith(f"{COST}$"):
        await db.q("UPDATE users SET pw=%s WHERE id=%s AND pw=%s", (await slow(hash_pw, pw), r[0]["id"], r[0]["pw"]))
    token = secrets.token_urlsafe(32)
    await db.q("INSERT INTO sessions VALUES (%s,%s,now()+make_interval(secs=>%s))", (digest(token), r[0]["id"], TTL))
    await db.q("UPDATE users SET last_login=now() WHERE id=%s", (r[0]["id"],))
    await db.audit(username, "signed in", ip)
    return token, device if known else device_cookie(username)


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
