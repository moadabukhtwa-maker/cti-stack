"""Lookalike domains: build likely typos of your own domains and see which ones resolve in DNS."""
import asyncio, socket
from ..common import Alert, in_scope

SWAP = {"a": "4e", "b": "d", "c": "e", "d": "b", "e": "3a", "g": "q9", "i": "1l", "l": "1i", "m": "n", "n": "m", "o": "0", "q": "g", "s": "5z", "t": "7", "u": "v", "v": "u", "w": "v", "z": "s"}
TLDS = ("com", "net", "org", "co", "info", "online", "site", "shop", "app", "io", "xyz", "top")
WORDS = ("login", "secure", "support", "mail", "portal", "account", "verify", "vpn")


def variants(domain):
    """{lookalike: technique}. Works on the registered name, so example.com.ly keeps its .com.ly ending."""
    parts = domain.lower().split(".")
    cut = -3 if len(parts) > 2 and len(parts[-2]) <= 3 and len(parts[-1]) == 2 else -2
    name, tld = parts[cut], ".".join(parts[cut + 1:])
    out = {}
    put = lambda n, t, how: out.setdefault(f"{n}.{t}", how) if n and not n.startswith("-") and not n.endswith("-") else None
    for i in range(len(name)):
        put(name[:i] + name[i + 1:], tld, "missing letter") if len(name) > 3 else None
        put(name[:i] + name[i] * 2 + name[i + 1:], tld, "doubled letter")
        for c in SWAP.get(name[i], ""):
            put(name[:i] + c + name[i + 1:], tld, "similar letter")
        if i:
            put(name[:i - 1] + name[i] + name[i - 1] + name[i + 1:], tld, "swapped letters")
            put(name[:i] + "-" + name[i:], tld, "added hyphen")
    put(name.replace("m", "rn"), tld, "similar letter")
    put(name.replace("w", "vv"), tld, "similar letter")
    for t in TLDS:
        put(name, t, "other ending")
    for w in WORDS:
        put(f"{name}-{w}", tld, "added word"); put(f"{w}-{name}", tld, "added word"); put(name + w, tld, "added word")
    out.pop(f"{name}.{tld}", None)
    return out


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
