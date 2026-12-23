"""Lookalike domains: build likely typos of your own domains and see which ones resolve in DNS."""
import asyncio, socket
from ..common import Alert, in_scope
from ..names import variants


async def resolve(host, gate):
    async with gate:
        try:
            info = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM), 8)
            return info[0][4][0]
        except (OSError, asyncio.TimeoutError, UnicodeError):
            return None


async def sync(conf, ctx, resolver=resolve):
    store, gate, new = ctx["store"], asyncio.Semaphore(20), 0
    for asset in ctx["domains"]:
        cand = {d: h for d, h in variants(asset).items() if not in_scope(d, ctx["domains"])}
        first = not await store.q("SELECT 1 FROM lookalikes WHERE asset=%s LIMIT 1", (asset,))
        ips = await asyncio.gather(*(resolver(d, gate) for d in cand))
        for (d, how), ip in zip(cand.items(), ips):
            if ip:
                r = await store.q("INSERT INTO lookalikes(domain,asset,technique,ip) VALUES (%s,%s,%s,%s) ON CONFLICT (domain) DO UPDATE SET last_seen=now(),ip=excluded.ip RETURNING (xmax=0) AS new",
                                  (d, asset, how, ip))
                if r[0]["new"]:
                    new += 1
                    if not first:
                        await store.add_alert(Alert(f"lookalike:{d}", "lookalikes", 65, f"New lookalike of {asset}: {d}", f"{how}, resolves to {ip}. Check it before acting: it may be legitimate."))
    return new
