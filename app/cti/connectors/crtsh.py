"""Certificate transparency via crt.sh: new hostnames under your own domains."""
from ..common import Alert, Fetcher, Item, in_scope, sco


async def collect(conf, ctx):
    f = Fetcher(min_interval=10)
    for domain in ctx["domains"]:
        rows = (await f.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})).json()
        issuer = {}
        for r in rows:
            for n in r["name_value"].lower().splitlines():
                issuer.setdefault(n.strip().removeprefix("*."), r.get("issuer_name", ""))
        for host in sorted(h for h in issuer if in_scope(h, [domain])):
            yield Item(host, [sco("domain-name", value=host)], [Alert(
                f"ct:{host}", "crtsh", 40, f"New certificate hostname: {host}", f"Issuer: {issuer[host]}")], scope=domain)
