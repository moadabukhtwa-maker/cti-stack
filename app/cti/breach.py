"""Breach exposure for domains you own. Secrets are classified in memory and dropped.

  python -m cti.breach hibp                          HIBP domain search (domain verified in your HIBP account)
  python -m cti.breach import --format leaker -      JSONL from `leaker -j --no-write-db` on stdin
  python -m cti.breach import --format combo FILE    email:secret, url:email:secret or CSV lines, streamed
  python -m cti.breach score | purge
"""
import argparse, asyncio, contextlib, io, json, math, os, re, sys
from dataclasses import dataclass
from datetime import date

import httpx
from .common import Alert, Fetcher, Store, in_scope, load_config, log

EMAIL = re.compile(r"^[a-z0-9._%+'-]{1,64}@([a-z0-9-]+\.)+[a-z]{2,}$")
HASH = re.compile(r"^(\$[\w./$=,+-]{8,}|\{?[a-z0-9]+\}[\w+/=]{16,}|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{56}|[a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128})$", re.I)
PRIV = re.compile(r"^(admin|administrator|root|it|sysadmin|security|soc|vpn|finance|ceo|cto|ciso|cfo|devops|support)([._+@-]|$)", re.I)
STEALER_SOURCES = {"hudsonrock", "whiteintel"}
BASE = {"none": 10, "hash": 35, "plaintext": 60, "stealer": 80}


@dataclass(frozen=True)
class Exposure:
    email: str
    source: str
    breach: str
    kind: str
    breach_date: date | None = None
    owner: str = ""              # for logins to our own site that are a number, a name or an outside address

    @property
    def domain(self):
        return self.owner or self.email.rsplit("@", 1)[-1]


def mask(email):
    user, at, dom = email.partition("@")
    return f"{user[0]}***@{dom}" if at else f"{user[:2]}***"


def make(email, domains, **kw):
    """The scope gate: returns None for anything outside the authorised domains."""
    email = (email or "").strip().lower()
    if not EMAIL.match(email) or not in_scope(email.rsplit("@", 1)[1], domains):
        return None
    return Exposure(email, **kw)


def secret_kind(secret):
    return "none" if not secret else "hash" if HASH.match(secret) else "plaintext"


def parse_leaker(line, domains):
    r = json.loads(line)
    email = r.get("email") or (r.get("username") if "@" in (r.get("username") or "") else "")
    src = re.sub(r"[^a-z0-9]", "", r.get("source", "unknown").lower())
    if src in STEALER_SOURCES:
        kind = "stealer"
    elif r.get("password"):
        kind = secret_kind(r["password"])
    else:
        kind = "hash" if r.get("hash") else "none"
    return make(email, domains, source=f"leaker:{src}", breach=(r.get("database") or src)[:200], kind=kind)


LINE = re.compile(r"([a-z0-9._%+'-]{1,64}@(?:[a-z0-9-]+\.)+[a-z]{2,24})(?![\w.@-])(?:[\"']?\s*([:;|,\t])\s*(.*))?", re.I)
KEYED = re.compile(r"[\"']?(?:password_?hash|passwd_?hash|pass_?hash|password|passwd|pwd|pass|hash)[\"']?\s*:\s*[\"']([^\"']*)[\"']", re.I)
SITE = re.compile(r"(?:[a-z]+://)?(?:[^\s/@:|;,]*@)?((?:[a-z0-9-]+\.)+[a-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:/[^\s|;]*)?[:;|,\s]*$", re.I)


def classify(line):
    """(email, kind, website, secret) for one line of leaked data, or None. The secret is only for counting in memory.

    email:secret, url:email:secret (infostealer logs), JSON objects, and CSV or SQL rows with an email in them.
    """
    m = LINE.search(line)
    if not m:
        return None
    before, sep, rest = line[:m.start()], m[2], (m[3] or "").strip()
    keyed = KEYED.search(line)
    if keyed:
        return m[1].lower(), secret_kind(keyed[1]), "", keyed[1]
    if sep in (",", "\t") and len(cells := [c.strip(" \"'()") for c in re.split(r"[,\t]", rest)]) > 1:
        # Several columns: only a recognisable hash is certain, so do not guess about the rest.
        h = next((c for c in cells if HASH.match(c)), "")
        return m[1].lower(), "hash" if h else "none", "", h
    secret = rest.strip("\"'")
    kind, site = secret_kind(secret), SITE.search(before[-300:])
    if kind == "plaintext" and site:
        return m[1].lower(), "stealer", site[1].lower(), secret      # a site in front of the login: taken from a browser
    return m[1].lower(), kind, "", secret


# Search tools put "results.txt:12: Collection 7.txt:3456: " in front of every line they found.
FOUND = re.compile(r"^(?:[^:|]{1,200}\.(?:txt|csv|log|sql|json):\d+:\s*)+", re.I)
HOST = r"(?:[a-z0-9-]+\.)+[a-z]{2,24}"
LOGIN = re.compile(rf"^(?:[A-Z]{{2}}\s+)?((?:https?|android|ftp):)?(?://)?({HOST})(?::\d{{2,5}}(?=/))?(/[^\s:|]*)?(\s*[:|;]\s*|\s+)(.+)$", re.I)
AFTER = re.compile(rf"^([^:|\s]{{2,120}})[:|]([^|]{{1,200}}?)[:|](https?://{HOST}(?:/[^\s:|]*)?)$", re.I)
SPLIT_MAIL = re.compile(rf"^([\w.]{{0,30}}@{HOST})\s*[:|;]\s*(.*)$", re.I)
LOST = re.compile(r"^decryption\s*:?\s*(failed\.?)?$", re.I)
JUNK = re.compile(rf"^(?:https?|decryption|password|username|user|login|unknown|null|none|n/a)$|t\.me|^(?:www\.)?{HOST}/|\s\S*\s", re.I)


@dataclass(frozen=True)
class Login:
    site: str
    path: str
    user: str
    secret: str                  # only looked at in memory; empty when the thief's tool could not decrypt it


def unwrap(line):
    """(line without the search tool's prefix, name of the collection file it was found in)"""
    if ":" in line[:210] and (m := FOUND.match(line)):
        return line[m.end():], re.split(r":\d+:\s*", m[0])[-2].strip()
    return line, ""


def parse_login(line, domains=()):
    """A website login: url:user:password with : | ; or spaces, in either order. None if it is not one, False if it is damaged."""
    line = re.sub(r":https?://https?$", "", line.strip())
    if m := AFTER.match(line):
        line = f"{m[3]}:{m[1]}:{m[2]}"
    m = LOGIN.match(line)
    if not m:
        return None
    scheme, site, path, sep, rest = m.groups()
    site, path = site.lower().removeprefix("www."), path or ""
    mine = in_scope(site, domains)
    if not (scheme or path or mine) or (not sep.strip() and not mine):
        return None
    r = re.match(r"^([^:|;]{1,120}?)(\s*)[:|;](\s*)(.*)$", rest)
    if not r:
        return None
    user, secret = r[1].rstrip("\\").strip(), r[4].strip()
    if sep.endswith(" ") and sep.strip() and not r[2]:
        return None                              # "https://x/y: error: text" is an ordinary log line
    if "@" not in user and (s := SPLIT_MAIL.match(secret)):
        user, secret = user + s[1], s[2]         # an address that was cut by a stray colon
    if "@" in user:
        user = user.replace(" ", "")
    if len(user) < 2 or not user[0].isalnum() or JUNK.search(user) or JUNK.search(secret) and "/" in secret:
        return False
    return Login(site, path.lower(), user.lower(), "" if LOST.match(secret) else secret)


def weakness(user, secret):
    """Why a password is easy to guess, in words that do not reveal it."""
    low, name = secret.lower(), re.split(r"[@._\d-]", user.lower())[0]
    if not secret:
        return ""
    if secret.isdigit() and len(secret) <= 6:
        return "short number"
    if re.search(r"(?<!\d)0?9[1-5]\d{7}(?!\d)", secret):
        return "contains a phone number"
    if re.fullmatch(r"(.)\1*|.*(?:123456|12345678|qwerty|password|p@ssw0rd|abcd1234).*", low):
        return "common password"
    if len(name) >= 4 and name in low:
        return "contains the user name"
    if len(secret) < 8:
        return "under 8 characters"
    return "only numbers" if secret.isdigit() else ""


def parse_combo(line, domains, name="local-dump"):
    c = classify(unwrap(line)[0])
    return make(c[0], domains, source="local", breach=name, kind=c[1]) if c else None


def age_factor(d, today=None):
    if d is None:
        return 0.6
    days = ((today or date.today()) - d).days
    return 1.0 if days <= 90 else 0.8 if days <= 365 else 0.5 if days <= 1095 else 0.3


def account_score(rows, today=None):
    """0-100. Independent exposures combine, so many weak ones never beat one fresh stealer log by much."""
    miss = 1.0
    for r in rows:
        miss *= 1 - BASE[r["kind"]] / 100 * age_factor(r["breach_date"], today)
    s = 100 * (1 - miss) + (15 if PRIV.match(rows[0]["email"]) else 0)
    return min(100, round(s))


def domain_score(accounts):
    if not accounts:
        return 0
    high = sum(s >= 60 for s in accounts)
    return min(100, round(0.7 * max(accounts) + min(30, 15 * math.log10(1 + high))))


async def save(store, x, alert=True):
    new = await store.q(
        "INSERT INTO exposures(email,domain,source,breach,breach_date,kind) VALUES (%s,%s,%s,%s,%s,%s) "
        "ON CONFLICT (email,breach,kind) DO UPDATE SET last_seen=now(),"
        "breach_date=coalesce(excluded.breach_date,exposures.breach_date) RETURNING (xmax=0) AS new",
        (x.email, x.domain, x.source, x.breach, x.breach_date, x.kind))
    if not new[0]["new"]:
        return 0
    s = account_score([{"email": x.email, "kind": x.kind, "breach_date": x.breach_date}])
    if alert and s >= 35:
        await store.add_alert(Alert(f"breach:{x.email}:{x.breach}:{x.kind}", "breach", s,
                                    f"{x.kind} exposure: {mask(x.email)}", f"Source: {x.breach}. Reset the password and revoke sessions."))
    return 1


async def hibp(store, domains, f=None):
    key = os.getenv("HIBP_API_KEY")
    if not key:
        raise RuntimeError("HIBP_API_KEY is not set")
    f = f or Fetcher(min_interval=7)
    api = "https://haveibeenpwned.com/api/v3"
    meta = {b["Name"]: b for b in (await f.get(f"{api}/breaches")).json()}
    n = 0
    for d in sorted(domains):
        try:
            hits = (await f.get(f"{api}/breachedDomain/{d}", headers={"hibp-api-key": key})).json()
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                continue
            log.error("HIBP %s: HTTP %s%s", d, e.response.status_code,
                      " (verify the domain in your HIBP dashboard)" if e.response.status_code == 403 else "")
            continue
        for alias, breaches in hits.items():
            for b in breaches:
                m = meta.get(b, {})
                kind = "stealer" if m.get("IsStealerLog") else "hash" if "Passwords" in m.get("DataClasses", []) else "none"
                x = make(f"{alias}@{d}", domains, source="hibp", breach=b, kind=kind,
                         breach_date=date.fromisoformat(m["BreachDate"]) if m.get("BreachDate") else None)
                n += await save(store, x) if x else 0
    return n


async def announce(store, name, per):
    """One alert per file and domain, not one per account. per = {domain: {kind: {emails}}}"""
    for d, kinds in per.items():
        worst = max(kinds, key=lambda k: BASE[k])
        n = len(set().union(*kinds.values()))
        what = ", ".join(f"{len(kinds[k])} {k if k != 'none' else 'email only'}" for k in sorted(kinds, key=lambda k: -BASE[k]))
        await store.add_alert(Alert(f"import:{name}:{d}:{date.today()}:{n}", "breach", BASE[worst], f"{n} accounts of {d} found in {name}",
                                    f"{what}. Reset these passwords and revoke sessions. The list is on the Exposure page."))


async def import_stream(store, domains, stream, fmt, name="local-dump"):
    kept = dropped = new = 0
    per = {}
    for line in stream:
        if not line.strip():
            continue
        try:
            x = parse_leaker(line, domains) if fmt == "leaker" else parse_combo(line, domains, name)
        except (ValueError, AttributeError, TypeError):
            x = None
        if x is None:
            dropped += 1
            continue
        kept += 1
        fresh = await save(store, x, alert=False)
        new += fresh
        if fresh:
            per.setdefault(x.domain, {}).setdefault(x.kind, set()).add(x.email)
    await announce(store, name, per)
    return {"in_scope": kept, "new": new, "discarded": dropped}


async def summary(store):
    by = {}
    for r in await store.q("SELECT email,domain,kind,breach_date FROM exposures"):
        by.setdefault(r["domain"], {}).setdefault(r["email"], []).append(r)
    out = []
    for d, accts in by.items():
        s = [account_score(v) for v in accts.values()]
        out.append({"domain": d, "score": domain_score(s), "accounts": len(s), "high_risk": sum(x >= 60 for x in s)})
    return sorted(out, key=lambda x: -x["score"])


async def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for c in ("hibp", "score", "purge"):
        sub.add_parser(c)
    i = sub.add_parser("import")
    i.add_argument("--format", choices=["leaker", "combo"], required=True)
    i.add_argument("--name", default="local-dump", help="breach label for combo files")
    i.add_argument("file")
    a = p.parse_args()
    cfg, store = load_config(), await Store.open()
    await store.migrate()
    domains = await store.domains(cfg)
    if a.cmd in ("hibp", "import") and not domains:
        raise SystemExit("No authorised domains. Add one in Settings or config.yml.")
    if a.cmd == "hibp":
        print(f"{await hibp(store, domains)} new exposures")
    elif a.cmd == "import":
        src = contextlib.nullcontext(io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")) if a.file == "-" else open(a.file, encoding="utf-8", errors="replace")
        with src as s:
            print(json.dumps(await import_stream(store, domains, s, a.format, a.name)))
    elif a.cmd == "score":
        for r in await summary(store):
            print(f"{r['score']:>3}  {r['domain']}  accounts={r['accounts']} high_risk={r['high_risk']}")
    else:
        print(await store.purge(cfg["retention_days"]))


if __name__ == "__main__":
    asyncio.run(main())
