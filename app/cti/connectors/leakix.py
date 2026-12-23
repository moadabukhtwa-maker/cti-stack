"""LeakIX: exposed files, databases and misconfigurations already found on your own domains. Needs LEAKIX_API_KEY (free account)."""
import os
from ..common import Fetcher, in_scope
from .surface import ask, keep

LEVEL = {"critical": 90, "high": 80, "medium": 60, "low": 40, "info": 20}


async def sync(conf, ctx, f=None):
    key, n = os.getenv("LEAKIX_API_KEY"), 0
    if not key:
        raise RuntimeError("LEAKIX_API_KEY is not set (free account at leakix.net)")
    f = f or Fetcher(min_interval=1.5, retries=3)
    for domain in ctx["domains"]:
        d = await ask(f, f"https://leakix.net/domain/{domain}", headers={"api-key": key, "accept": "application/json"}) or {}
        for e in d.get("Leaks") or []:
            host = (e.get("host") or "").lower()
            if not in_scope(host, [domain]):
                continue
            # The summary can hold the leaked content itself, so it is left on LeakIX and only linked.
            level = str((e.get("leak") or {}).get("severity") or e.get("severity") or "medium").lower()
            port = int(e.get("port") or 0) if str(e.get("port") or 0).isdigit() else 0
            await keep(ctx["store"], "leakix", domain, host, e.get("ip") or "", port, f"Leak found by {e.get('event_source') or 'LeakIX'}", LEVEL.get(level, 60),
                       f"Severity {level}, seen {str(e.get('time') or '')[:10] or 'on an unknown date'}.", [], f"https://leakix.net/host/{e.get('ip') or ''}", True)
            n += 1
    return n
