"""abuse.ch ThreatFox: fresh IOCs tied to malware families. Free Auth-Key from https://auth.abuse.ch/"""
import os
import httpx
from ..common import UA, Item, indicator

API = "https://threatfox-api.abuse.ch/api/v1/"
TYPES = {"domain": "domain", "url": "url", "ip:port": "ipv4", "md5_hash": "md5", "sha1_hash": "sha1", "sha256_hash": "sha256"}


def normalize(r):
    kind = TYPES.get(r.get("ioc_type"))
    if not kind:
        return None
    value = r["ioc"].rsplit(":", 1)[0] if r["ioc_type"] == "ip:port" else r["ioc"]
    family = r.get("malware_printable") or ""
    ts = (r.get("last_seen") or r["first_seen"]).replace(" UTC", "").replace(" ", "T") + ".000Z"
    return Item(str(r["id"]), indicator(kind, value, "threatfox", ts, r.get("confidence_level") or 50, [t.lower() for t in r.get("tags") or []],
                                        f"{r.get('threat_type_desc') or r.get('threat_type') or 'Malware IOC'}. Reported as {r['ioc']}.",
                                        [{"source_name": "ThreatFox", "url": f"https://threatfox.abuse.ch/ioc/{r['id']}/"}],
                                        family if family.lower() not in ("", "unknown malware") else None), version=ts)


async def collect(conf, ctx):
    key = os.getenv("ABUSECH_AUTH_KEY")
    if not key:
        raise RuntimeError("ABUSECH_AUTH_KEY is not set (free at auth.abuse.ch)")
    async with httpx.AsyncClient(timeout=90, headers={"User-Agent": UA, "Auth-Key": key}) as c:
        r = await c.post(API, json={"query": "get_iocs", "days": conf.get("days", 3)})
        r.raise_for_status()
        d = r.json()
    if d.get("query_status") != "ok":
        raise RuntimeError(f"ThreatFox answered {d.get('query_status')}")
    for row in d["data"]:
        if item := normalize(row):
            yield item
