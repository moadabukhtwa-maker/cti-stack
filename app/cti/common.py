"""Config, storage, HTTP with retry/backoff, and STIX helpers shared by every module."""
import asyncio, hashlib, json, logging, os, random, re, time, uuid
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime

import httpx, yaml

log = logging.getLogger("cti")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)

UA = "cti-stack/1.0 (defensive CTI collector)"
SCO_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # STIX 2.1 namespace


def load_config(path=None):
    with open(path or os.getenv("CTI_CONFIG", "/config/config.yml")) as f:
        return yaml.safe_load(f)


def owned_domains(cfg):
    """Domains with a real authorization note. The placeholder does not count."""
    out = set()
    for a in cfg.get("assets") or []:
        note = str(a.get("authorization") or "").strip()
        if note and not note.upper().startswith("CHANGE ME"):
            out.add(a["domain"].lower().strip("."))
        else:
            log.warning("asset %s skipped: no authorization recorded", a.get("domain"))
    return out


def in_scope(host, domains):
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


@dataclass
class Alert:
    dedupe_key: str
    source: str
    severity: int
    title: str
    detail: str = ""


@dataclass
class Item:
    key: str
    objects: list = field(default_factory=list)
    alerts: list = field(default_factory=list)
    scope: str = ""           # alerts are muted on the first run of each scope (baseline)
    version: str = ""         # changes when upstream edits the item

    @property
    def fingerprint(self):
        return hashlib.sha256((self.version or self.key).encode()).hexdigest()


# ---------- HTTP ----------
class Fetcher:
    def __init__(self, min_interval=1.0, retries=5, client=None, base_delay=1.0):
        self.client = client or httpx.AsyncClient(timeout=60, follow_redirects=True, headers={"User-Agent": UA})
        self.min_interval, self.retries, self.base_delay = min_interval, retries, base_delay
        self._next, self._lock = 0.0, asyncio.Lock()

    async def get(self, url, **kw):
        for attempt in range(self.retries + 1):
            async with self._lock:
                await asyncio.sleep(max(0, self._next - time.monotonic()))
                self._next = time.monotonic() + self.min_interval
            try:
                r = await self.client.get(url, **kw)
                if r.status_code != 429 and r.status_code < 500:
                    r.raise_for_status()
                    return r
                err, wait = f"HTTP {r.status_code}", self._retry_after(r)
            except httpx.TransportError as e:
                err, wait = repr(e), None
            if attempt == self.retries:
                raise RuntimeError(f"giving up on {httpx.URL(url).host}: {err}")
            if wait is None:
                wait = min(120, self.base_delay * 2 ** attempt) * random.uniform(0.5, 1.5)
            log.info("%s from %s, retry in %.1fs", err, httpx.URL(url).host, wait)
            await asyncio.sleep(wait)

    @staticmethod
    def _retry_after(r):
        v = r.headers.get("Retry-After")
        if not v:
            return None
        try:
            return min(600.0, float(v))
        except ValueError:
            try:
                return min(600.0, max(0.0, parsedate_to_datetime(v).timestamp() - time.time()))
            except (TypeError, ValueError):
                return None


# ---------- STIX ----------
def sco(type_, id_props=None, **props):
    """Observable with the deterministic ID the STIX 2.1 spec asks for."""
    raw = json.dumps(id_props or props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"type": type_, "spec_version": "2.1", "id": f"{type_}--{uuid.uuid5(SCO_NS, raw)}", **props}


def bundle(objects):
    uniq = {o["id"]: o for o in objects}
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(uniq.values())}


def observable(kind, value):
    if kind in ("md5", "sha1", "sha256"):
        alg = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[kind]
        return sco("file", hashes={alg: value})
    return sco({"ipv4": "ipv4-addr", "domain": "domain-name", "url": "url"}[kind], value=value)


def pattern(kind, value):
    path = {"ipv4": "ipv4-addr:value", "domain": "domain-name:value", "url": "url:value", "md5": "file:hashes.MD5",
            "sha1": "file:hashes.'SHA-1'", "sha256": "file:hashes.'SHA-256'"}[kind]
    v = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{path} = '{v}']"


def indicator(kind, value, source, ts, confidence, labels=(), description="", refs=(), malware=None):
    """Indicator + observable (+ malware family) in the shape the scoring and blocklists expect."""
    from pycti import Indicator, Malware, StixCoreRelationship
    base = {"spec_version": "2.1", "created": ts, "modified": ts}
    pat, obs = pattern(kind, value), observable(kind, value)
    ind = {**base, "type": "indicator", "id": Indicator.generate_id(pat), "name": value, "pattern": pat, "pattern_type": "stix", "valid_from": ts,
           "confidence": int(confidence), "indicator_types": ["malicious-activity"], "labels": sorted({source, *labels}), "description": description,
           "external_references": list(refs), "x_cti_kind": kind, "x_cti_sources": [source], "x_cti_last_reported": ts}
    rel = lambda t, a, b: {**base, "type": "relationship", "id": StixCoreRelationship.generate_id(t, a["id"], b["id"]),
                           "relationship_type": t, "source_ref": a["id"], "target_ref": b["id"]}
    out = [obs, ind, rel("based-on", ind, obs)]
    if malware:
        mal = {**base, "type": "malware", "id": Malware.generate_id(malware), "name": malware, "is_family": True}
        out += [mal, rel("indicates", ind, mal)]
    return out


def words(*parts):
    """' microsoft exchange server ' so that product names match on whole words."""
    return " " + " ".join(re.sub(r"[^a-z0-9]+", " ", " ".join(parts).lower()).split()) + " "


def merge(old, new):
    """Combine two descriptions of one object without losing what either source knew."""
    out = {**old, **new}
    for k in ("labels", "aliases", "x_cti_sources"):
        if k in old or k in new:
            out[k] = list(dict.fromkeys([*(old.get(k) or []), *(new.get(k) or [])]))
    refs = {r.get("url") or r.get("external_id") or r.get("source_name"): r for r in [*(old.get("external_references") or []), *(new.get("external_references") or [])]}
    if refs:
        out["external_references"] = list(refs.values())[:60]
    if old.get("created") and new.get("created"):
        out["created"] = min(old["created"], new["created"])
    if len(new.get("description") or "") < 3 and old.get("description"):
        out["description"] = old["description"]
    if "confidence" in old and "confidence" in new and set(old.get("x_cti_sources") or []) - set(new.get("x_cti_sources") or []):
        out["confidence"] = max(old["confidence"], new["confidence"])
    return out


# ---------- Postgres ----------
def edges_of(o):
    if o["type"] == "relationship":
        return [(o["source_ref"], o["target_ref"], o["relationship_type"])]
    return [(o["id"], r, "mentions") for r in o.get("object_refs", []) if o["type"] == "report"]


class Store:
    @classmethod
    async def open(cls, dsn=None, size=4):
        import psycopg
        from psycopg_pool import AsyncConnectionPool
        self = cls()
        self.pool = AsyncConnectionPool(dsn or os.environ["DATABASE_URL"], min_size=1, max_size=size, open=False, check=AsyncConnectionPool.check_connection,
                                        kwargs={"autocommit": True, "row_factory": psycopg.rows.dict_row})
        await self.pool.open(wait=True, timeout=60)
        return self

    async def close(self):
        await self.pool.close()

    async def q(self, sql, args=()):
        async with self.pool.connection() as c:
            cur = await c.execute(sql, args)
            return await cur.fetchall() if cur.description else cur.rowcount

    async def many(self, sql, rows):
        if rows:
            async with self.pool.connection() as c, c.cursor() as cur:
                await cur.executemany(sql, rows)

    async def replace(self, table, columns, rows, where="true"):
        """Swap the contents of a reference table in one transaction, so readers never see it empty."""
        async with self.pool.connection() as c, c.transaction():
            await c.execute(f"DELETE FROM {table} WHERE {where}")
            async with c.cursor() as cur, cur.copy(f"COPY {table} ({columns}) FROM STDIN") as cp:
                for r in rows:
                    await cp.write_row(r)

    async def migrate(self):
        """Upgrades the database once per version. The other processes wait, then skip it: running it again beside live work could deadlock."""
        from .schema import SCHEMA
        version = hashlib.sha256(SCHEMA.encode()).hexdigest()[:16]
        async with self.pool.connection() as c, c.transaction():
            await c.execute("SELECT pg_advisory_xact_lock(4711)")
            if (await (await c.execute("SELECT to_regclass('settings') IS NOT NULL AS ok")).fetchone())["ok"]:
                done = await (await c.execute("SELECT value FROM settings WHERE key='schema'")).fetchone()
                if done and done["value"] == version:
                    return
            await c.execute(SCHEMA)
            await c.execute("INSERT INTO settings VALUES ('schema',%s) ON CONFLICT (key) DO UPDATE SET value=excluded.value", (version,))

    async def audit(self, actor, action, detail=""):
        await self.q("INSERT INTO audit(actor,action,detail) VALUES (%s,%s,%s)", (actor, action, str(detail)[:500]))

    async def domains(self, cfg):
        """Domains from config.yml plus the ones added in Settings. Both need an authorization note."""
        return owned_domains(cfg) | {r["domain"] for r in await self.q("SELECT domain FROM assets UNION SELECT domain FROM org_domains")}

    async def add_alert(self, a):
        return await self.q(
            "INSERT INTO alerts(dedupe_key,source,severity,title,detail) VALUES (%s,%s,%s,%s,%s) "
            "ON CONFLICT (dedupe_key) DO NOTHING",
            (a.dedupe_key, a.source, a.severity, a.title[:300], a.detail[:2000]))

    async def save_objects(self, objects):
        """Store a bundle. Sources that describe the same object are merged; edges and affected products are indexed."""
        new = {}
        for o in objects:
            new[o["id"]] = merge(new[o["id"]], o) if o["id"] in new else o
        old = {r["id"]: r["data"] for r in await self.q("SELECT id,data FROM stix_objects WHERE id=ANY(%s)", (list(new),))}
        rows, edges, aff = [], [], []
        for i, o in sorted(new.items()):
            o = merge(old[i], o) if i in old else o
            name = o.get("name") or o.get("value") or next(iter((o.get("hashes") or {}).values()), "") or o.get("relationship_type", "")
            rows.append((i, o["type"], name[:2000], json.dumps(o).replace("\\u0000", ""), (o.get("published") or o.get("created") or time.strftime("%Y-%m-%d"))[:10]))
            edges += edges_of(o)
            by = {}
            for vendor, product, *rng in o.get("x_cti_affected") or []:
                by.setdefault(words(vendor, product), []).append(rng)
            aff += [(i, w, json.dumps(r)) for w, r in by.items()]
        await self.many("INSERT INTO stix_objects(id,type,name,data,event_date) VALUES (%s,%s,%s,%s::jsonb,%s) ON CONFLICT (id) DO UPDATE "
                        "SET name=excluded.name,data=excluded.data,event_date=excluded.event_date,last_seen=now()", rows)
        await self.many("INSERT INTO edges VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", edges)
        await self.many("INSERT INTO affected VALUES (%s,%s,%s::jsonb) ON CONFLICT (object_id,words) DO UPDATE SET ranges=excluded.ranges", aff)

    async def purge(self, days):
        n = {}
        if os.getenv("CTI_LITE") == "1":     # knowledge (groups, malware, CVEs) stays; IOCs and reports age out
            n["stix"] = await self.q("DELETE FROM stix_objects WHERE last_seen < now()-make_interval(days=>%s) AND type NOT IN "
                                     "('attack-pattern','intrusion-set','malware','tool','campaign','vulnerability','software','relationship')",
                                     (days.get("stix", 365),))
            await self.q("DELETE FROM edges e WHERE NOT EXISTS (SELECT 1 FROM stix_objects WHERE id=e.source) "
                         "OR NOT EXISTS (SELECT 1 FROM stix_objects WHERE id=e.target)")
        n["exposures"] = await self.q("DELETE FROM exposures WHERE last_seen < now()-make_interval(days=>%s)", (days["exposures"],))
        n["alerts"] = await self.q("DELETE FROM alerts WHERE acked_at < now()-make_interval(days=>%s)", (days["alerts"],))
        n["seen"] = await self.q("DELETE FROM seen WHERE last_seen < now()-make_interval(days=>%s)", (days["seen"],))
        await self.q("DELETE FROM sessions WHERE expires < now()")
        await self.q("DELETE FROM notice_accounts a USING notices n WHERE n.id=a.notice_id AND n.status IN ('fixed','cancelled') AND n.updated_at < now()-make_interval(days=>%s)", (days.get("notices", 730),))
        await self.q("DELETE FROM enrich_cache WHERE at < now()-interval '7 days'")
        await self.q("DELETE FROM audit WHERE at < now()-make_interval(days=>%s)", (days.get("audit", 365),))
        n["runs"] = await self.q("DELETE FROM runs WHERE started_at < now()-interval '30 days'")
        return n
