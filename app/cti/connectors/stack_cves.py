"""Full CVE history for each product in your stack, any severity."""
import re
from ..common import log
from .nvd import query

token = lambda s: re.sub(r"[^a-z0-9.+-]+", "_", s.lower()).strip("_")


async def collect(conf, ctx):
    for s in await ctx["store"].q("SELECT DISTINCT lower(vendor) AS vendor,lower(product) AS product FROM stack ORDER BY 1,2"):
        cpe, n = f"cpe:2.3:*:{token(s['vendor'])}:{token(s['product'])}", 0
        async for item in query({"virtualMatchString": cpe}, 0):
            n += 1
            item.scope = cpe
            yield item
        if not n:
            log.warning("stack: NVD knows no product called %s", cpe)
