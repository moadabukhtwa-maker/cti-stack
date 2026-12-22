"""Ransomware victims claimed on leak sites, through the ransomware.live PRO API (free key)."""
import hashlib, os
from datetime import datetime, timezone
import httpx
from ..common import UA, Alert

API = "https://api-pro.ransomware.live/victims/recent"


def pick(r, *keys):
    return next((str(r[k]).strip() for k in keys if r.get(k)), "")


def normalize(r):
    name, grp = pick(r, "victim", "post_title", "name"), pick(r, "group", "group_name")
    when = pick(r, "discovered", "published", "attackdate")
    if not name or not grp:
        return None
    try:
        dt = datetime.fromisoformat(when.replace("Z", "+00:00"))
        dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        dt = datetime.now(timezone.utc)
    link = pick(r, "url", "permalink")
    return (pick(r, "id") or hashlib.sha256(f"{grp}|{name}|{dt.date()}".encode()).hexdigest()[:24], name[:300], grp[:100], pick(r, "country")[:60].upper(), pick(r, "activity", "sector")[:100],
            pick(r, "domain", "website")[:300], dt, pick(r, "description")[:1500], link if link.startswith("https://www.ransomware.live/") else "")


async def alerts_for(store, rows, domains):
    """Tell the team when a victim matches a watched keyword, country or sector, or one of our own domains."""
    watch = await store.q("SELECT kind,term,severity FROM watch")
    for v in rows:
        _, name, grp, country, sector, site, _, desc, _ = v
        hay = f"{name} {site} {desc}".lower()
        hits = [(95, d) for d in domains if d in hay]
        hits += [(w["severity"], w["term"]) for w in watch if (w["kind"] == "keyword" and w["term"].lower() in hay) or
                 (w["kind"] == "country" and w["term"].upper() == country) or (w["kind"] == "sector" and w["term"].lower() in sector.lower())]
        if hits:
            sev, term = max(hits)
            await store.add_alert(Alert(f"rw:{v[0]}", "ransomware", sev, f"Ransomware claim: {name} by {grp}", f"Matches {term}. Country {country or 'unknown'}, sector {sector or 'unknown'}. This is the gang's claim, not a confirmed breach."))


async def sync(conf, ctx):
    key, store = os.getenv("RANSOMWARE_LIVE_KEY"), ctx["store"]
    if not key:
        raise RuntimeError("RANSOMWARE_LIVE_KEY is not set (free at my.ransomware.live)")
    async with httpx.AsyncClient(timeout=60, headers={"User-Agent": UA, "X-API-KEY": key}) as c:
        r = await c.get(API)
        r.raise_for_status()
        d = r.json()
    raw = d if isinstance(d, list) else next((v for v in d.values() if isinstance(v, list)), [])
    rows = list({v[0]: v for v in map(normalize, raw) if v}.values())
    known = {r["id"] for r in await store.q("SELECT id FROM victims WHERE id=ANY(%s)", ([v[0] for v in rows],))}
    fresh = [v for v in rows if v[0] not in known]
    await store.many("INSERT INTO victims VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", fresh)
    await alerts_for(store, fresh, ctx["domains"])
    return len(fresh)
