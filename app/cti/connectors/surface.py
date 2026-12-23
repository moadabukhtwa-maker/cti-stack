"""What the internet can see of your own websites. Reads what Shodan already collected; sends nothing to the servers except a DNS lookup.

Without a key: open ports and possible CVEs per address from Shodan InternetDB (updated weekly).
With SHODAN_API_KEY: more subdomains (1 query credit per domain) and the product behind each port.
"""
import asyncio, ipaddress, os

import httpx
from ..common import Alert, Fetcher, in_scope
from .lookalikes import resolve

RISKY = {21: "FTP", 23: "Telnet", 445: "SMB file sharing", 1433: "SQL Server", 1521: "Oracle database", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL",
         5900: "VNC", 5985: "Windows remote management", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}


async def ask(f, url, **kw):
    """JSON, or None when the service knows nothing. Errors never contain the address, because Shodan keys travel in it."""
    try:
        return (await f.get(url, **kw)).json()
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        if code == 404:
            return None
        raise RuntimeError(f"{httpx.URL(url).host} answered {code}" + (" (check the key and its plan)" if code in (401, 402, 403) else "")) from None


async def keep(store, source, domain, host, ip, port, what, severity, detail, cves, link, alert):
    r = await store.q("INSERT INTO surface(source,domain,host,ip,port,what,severity,detail,cves,link) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                      "ON CONFLICT (source,host,ip,port,what) DO UPDATE SET last_seen=now(),severity=excluded.severity,detail=excluded.detail,cves=excluded.cves RETURNING (xmax=0) AS new",
                      (source, domain, host, ip, port, what[:120], severity, detail[:500], cves, link))
    if r[0]["new"] and severity >= 60 and alert:
        await store.add_alert(Alert(f"surface:{source}:{host}:{ip}:{port}:{what}", "surface", severity, f"{what} on {host}"[:300], f"{detail} Address {ip}, port {port}. Reported by {source}: confirm it with the owner before acting."))
    return r[0]["new"]


async def sync(conf, ctx, resolver=resolve, f=None):
    store, key, n, bad = ctx["store"], os.getenv("SHODAN_API_KEY", ""), 0, None
    f, gate = f or Fetcher(min_interval=1.1, retries=3), asyncio.Semaphore(20)
    for domain in ctx["domains"]:
        hosts = {domain, "www." + domain} | {r["key"] for r in await store.q("SELECT key FROM seen WHERE connector='crtsh' AND scope=%s", (domain,))}
        if key:
            try:
                d = await ask(f, f"https://api.shodan.io/dns/domain/{domain}", params={"key": key}) or {}
                hosts |= {f"{s}.{domain}".strip(".") for s in d.get("subdomains", [])}
            except RuntimeError as e:
                bad = e
        hosts = sorted(h for h in hosts if in_scope(h, [domain]) and "*" not in h)[:conf.get("max_hosts", 300)]
        at = {}
        for h, ip in zip(hosts, await asyncio.gather(*(resolver(h, gate) for h in hosts))):
            if ip and ipaddress.ip_address(ip).is_global:
                at.setdefault(ip, []).append(h)
        first = not await store.q("SELECT 1 FROM surface WHERE domain=%s AND source='shodan' LIMIT 1", (domain,))
        for ip, names in at.items():
            d = await ask(f, f"https://internetdb.shodan.io/{ip}") or {}
            ports, cves, products = set(d.get("ports", [])), set(d.get("vulns", [])), {}
            if key:
                try:
                    full = await ask(f, f"https://api.shodan.io/shodan/host/{ip}", params={"key": key}) or {}
                    ports |= set(full.get("ports", [])); cves |= set(full.get("vulns", []))
                    products = {s["port"]: " ".join(filter(None, (s.get("product"), s.get("version")))) for s in full.get("data", []) if s.get("port")}
                except RuntimeError as e:
                    bad = e
            kev = {r["cve"] for r in await store.q("SELECT cve FROM vuln WHERE cve=ANY(%s) AND kev", (list(cves),))} if cves else set()
            name, others = names[0], f" Also here: {', '.join(names[1:6])}." if len(names) > 1 else ""
            link = f"https://www.shodan.io/host/{ip}"
            for p in sorted(ports):
                what = f"{RISKY[p]} open to the internet" if p in RISKY else "Open port"
                await keep(store, "shodan", domain, name, ip, p, what, 65 if p in RISKY else 10, (products.get(p, "") + others).strip(), [], link, not first); n += 1
            if cves:
                what = f"{len(kev)} exploited vulnerabilities possible" if kev else f"{len(cves)} vulnerabilities possible"
                await keep(store, "shodan", domain, name, ip, 0, "Known exploited vulnerability possible" if kev else "Vulnerabilities possible", 85 if kev else 50,
                           what + ", guessed from the software version, not tested." + others, sorted(kev) + sorted(cves - kev), link, True); n += 1
    if bad:
        raise bad
    return n
