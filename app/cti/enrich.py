"""On-demand lookups of one IOC. Nothing is sent anywhere until an analyst presses the button."""
import asyncio, base64, json, os, socket
import httpx
from urllib.parse import quote
from .common import UA

# name: (label, kinds, env var for the key, key required, business use, what the service sees)
PROVIDERS = {
    "internetdb": ("Shodan InternetDB", ("ipv4",), "", False, "ok"),
    "hashlookup": ("CIRCL hashlookup (known files)", ("md5", "sha1", "sha256"), "", False, "ok"),
    "dns": ("DNS", ("domain",), "", False, "ok"),
    "otx": ("AlienVault OTX", ("ipv4", "domain", "url", "md5", "sha1", "sha256"), "OTX_API_KEY", True, "ok"),
    "abuseipdb": ("AbuseIPDB", ("ipv4",), "ABUSEIPDB_API_KEY", True, "check"),
    "greynoise": ("GreyNoise", ("ipv4",), "GREYNOISE_API_KEY", True, "check"),
    "virustotal": ("VirusTotal", ("ipv4", "domain", "url", "md5", "sha1", "sha256"), "VT_API_KEY", True, "no"),
}


def available(kind):
    return [p for p, (_, kinds, env, req, _) in PROVIDERS.items() if kind in kinds and (not req or os.getenv(env))]


async def ask(provider, kind, value, c):
    key = os.getenv(PROVIDERS[provider][2] or "-", "")
    if provider == "internetdb":
        r = await c.get(f"https://internetdb.shodan.io/{value}")
        if r.status_code == 404:
            return "nothing", [["Result", "No open services seen"]], ""
        d = r.raise_for_status().json()
        return "info", [["Open ports", ", ".join(map(str, d["ports"]))], ["Names", ", ".join(d["hostnames"][:8])], ["Tags", ", ".join(d["tags"])], ["Possible CVEs", ", ".join(d["vulns"][:15])]], f"https://www.shodan.io/host/{value}"
    if provider == "hashlookup":
        r = await c.get(f"https://hashlookup.circl.lu/lookup/{kind}/{value}")
        if r.status_code == 404:
            return "nothing", [["Result", "Not in the known-file database"]], ""
        d = r.raise_for_status().json()
        bad = bool(d.get("KnownMalicious"))
        return "bad" if bad else "good", [["File", str(d.get("FileName", ""))], ["Source", str(d.get("source", ""))], ["Known malicious", str(d.get("KnownMalicious") or "no")]], ""
    if provider == "dns":
        try:
            info = await asyncio.get_running_loop().getaddrinfo(value, None, type=socket.SOCK_STREAM)
            return "info", [["Addresses", ", ".join(sorted({i[4][0] for i in info})[:10])]], ""
        except OSError:
            return "nothing", [["Result", "Does not resolve"]], ""
    if provider == "abuseipdb":
        d = (await c.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": value, "maxAgeInDays": 90}, headers={"Key": key})).raise_for_status().json()["data"]
        s = d["abuseConfidenceScore"]
        return "bad" if s >= 50 else "unsure" if s >= 10 else "good", [["Abuse score", f"{s} of 100"], ["Reports", str(d["totalReports"])], ["Network", str(d.get("isp") or "")], ["Country", str(d.get("countryCode") or "")]], f"https://www.abuseipdb.com/check/{value}"
    if provider == "greynoise":
        r = await c.get(f"https://api.greynoise.io/v3/community/{value}", headers={"key": key})
        if r.status_code == 404:
            return "nothing", [["Result", "Not seen scanning the internet"]], ""
        d = r.raise_for_status().json()
        return {"malicious": "bad", "benign": "good"}.get(d.get("classification"), "unsure"), [["Class", str(d.get("classification"))], ["Name", str(d.get("name"))], ["Mass scanner", "yes" if d.get("noise") else "no"], ["Known business service", "yes" if d.get("riot") else "no"]], f"https://viz.greynoise.io/ip/{value}"
    if provider == "otx":
        t = {"ipv4": "IPv4", "domain": "domain", "url": "url"}.get(kind, "file")
        d = (await c.get(f"https://otx.alienvault.com/api/v1/indicators/{t}/{quote(value, safe='')}/general", headers={"X-OTX-API-KEY": key})).raise_for_status().json()
        p = d.get("pulse_info", {})
        return "unsure" if p.get("count") else "nothing", [["Community reports", str(p.get("count", 0))], ["Latest", "; ".join(x["name"] for x in p.get("pulses", [])[:3])]], ""
    path = {"ipv4": f"ip_addresses/{value}", "domain": f"domains/{value}", "url": "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")}.get(kind, f"files/{value}")
    r = await c.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key})
    if r.status_code == 404:
        return "nothing", [["Result", "Unknown to VirusTotal"]], ""
    a = r.raise_for_status().json()["data"]["attributes"]["last_analysis_stats"]
    return "bad" if a["malicious"] >= 3 else "unsure" if a["malicious"] or a["suspicious"] else "good", [["Engines flagging it", f"{a['malicious']} of {sum(a.values())}"]], ""


async def enrich(db, kind, value, client=None):
    async def one(p, c):
        hit = await db.q("SELECT data FROM enrich_cache WHERE provider=%s AND value=%s AND at>now()-interval '24 hours'", (p, value))
        if hit:
            return {**hit[0]["data"], "cached": True}
        try:
            v, facts, link = await ask(p, kind, value, c)
        except Exception as e:
            code = getattr(getattr(e, "response", None), "status_code", None)
            why = {401: "The API key was refused.", 403: "The API key was refused.", 429: "Daily or per-minute limit reached."}.get(code, f"Lookup failed ({code or type(e).__name__}).")
            return {"provider": PROVIDERS[p][0], "verdict": "error", "facts": [["Error", why]], "link": ""}
        d = {"provider": PROVIDERS[p][0], "verdict": v, "facts": [f for f in facts if f[1]], "link": link}
        await db.q("INSERT INTO enrich_cache VALUES (%s,%s,%s::jsonb) ON CONFLICT (provider,value) DO UPDATE SET data=excluded.data,at=now()", (p, value, json.dumps(d)))
        return d
    async with client or httpx.AsyncClient(timeout=20, headers={"User-Agent": UA}) as c:
        return await asyncio.gather(*(one(p, c) for p in available(kind)))
