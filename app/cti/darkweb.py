"""Isolated .onion collector.

GET only, text only, explicit page allowlist, no link following, no forms, no logins.
It has no database, broker or internet access: results leave as JSON files in /spool.
"""
import asyncio, hashlib, json, os, re, secrets, time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup
from .common import load_config, log
from .extract import extract, match, onion_ok

SPOOL, STATE = Path(os.getenv("SPOOL", "/spool")), Path(os.getenv("STATE", "/state"))
ONION = re.compile(r"^(?:[a-z0-9-]+\.)*([a-z2-7]{56}\.onion)$")


def allowed(url):
    u = urlsplit(url)
    m = ONION.match(u.hostname or "")
    return u.scheme in ("http", "https") and not u.username and bool(m) and onion_ok(m[1])


async def fetch(url, max_bytes, client=None):
    # A random SOCKS username per visit puts each site on its own circuit (IsolateSOCKSAuth).
    proxy = f"socks5h://{secrets.token_hex(8)}:x@{os.getenv('TOR_HOST', 'tor')}:9050"
    async with client or httpx.AsyncClient(proxy=proxy, timeout=90, follow_redirects=False, trust_env=False, verify=False,
                                           headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"}) as c:
        for _ in range(4):
            async with c.stream("GET", url) as r:
                if r.is_redirect:
                    nxt = urljoin(url, r.headers.get("location", ""))
                    if not allowed(nxt) or urlsplit(nxt).hostname != urlsplit(url).hostname:
                        raise ValueError("redirect to another host refused")
                    url = nxt
                    continue
                r.raise_for_status()
                if not r.headers.get("content-type", "").lower().startswith(("text/", "application/json", "application/rss", "application/xml")):
                    raise ValueError("non-text content refused")
                body = b""
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) >= max_bytes:
                        break
                return body[:max_bytes].decode(r.encoding or "utf-8", "replace")
        raise ValueError("too many redirects")


def analyse(url, html, watchlist):
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(strip=True)[:200] if soup.title else ""
    for t in soup(["script", "style"]):
        t.decompose()
    text = soup.get_text("\n", strip=True)
    hits = match(text, watchlist)
    if not hits:
        return None                       # unmatched pages are not kept at all
    return {"url": url, "title": title, "collected_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
            "text_sha256": hashlib.sha256(text.encode()).hexdigest(), "hits": hits, "entities": extract(text)}


def emit(rec):
    """Write once per distinct set of findings, atomically."""
    fp = hashlib.sha256(json.dumps([rec["url"], rec["hits"], rec["entities"]], sort_keys=True).encode()).hexdigest()
    marker = STATE / fp
    if marker.exists():
        return False
    tmp = SPOOL / f".{fp}.tmp"
    tmp.write_text(json.dumps(rec))
    tmp.rename(SPOOL / f"{fp}.json")
    marker.touch()
    return True


async def main():
    cfg = load_config()
    dw = cfg["darkweb"]
    pages = [p for p in dw.get("pages") or [] if allowed(p) or log.error("not a valid v3 onion URL: %s", p)]
    log.info("%d onion pages configured", len(pages))
    while True:
        for p in pages:
            try:
                rec = analyse(p, await fetch(p, dw["max_bytes"]), cfg.get("watchlist") or [])
                log.info("%s…: %s", urlsplit(p).hostname[:12], "no match" if not rec else "new finding" if emit(rec) else "unchanged")
            except Exception as e:
                log.warning("%s…: %s: %s", urlsplit(p).hostname[:12], type(e).__name__, e)
            await asyncio.sleep(dw["delay_seconds"])
        await asyncio.sleep(dw["interval"])


if __name__ == "__main__":
    asyncio.run(main())
