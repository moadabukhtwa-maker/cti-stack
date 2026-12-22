"""RSS/Atom -> STIX Report linked to any CVE it mentions."""
import calendar, re
from datetime import datetime, timezone
import feedparser
from bs4 import BeautifulSoup
from pycti import Identity, Report, Vulnerability
from ..common import Fetcher, Item, log


def normalize(e, feed_title):
    link, title = e.get("link"), e.get("title", "").strip()
    t = e.get("published_parsed") or e.get("updated_parsed")
    if not (link and link.startswith(("http://", "https://")) and title and t):
        return None
    ts = datetime.fromtimestamp(calendar.timegm(t), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    text = BeautifulSoup(e.get("summary", ""), "html.parser").get_text(" ", strip=True)[:1000]
    base = {"spec_version": "2.1", "created": ts, "modified": ts}
    who = {**base, "type": "identity", "id": Identity.generate_id(feed_title, "organization"), "name": feed_title,
           "identity_class": "organization"}
    vulns = [{**base, "type": "vulnerability", "id": Vulnerability.generate_id(c), "name": c}
             for c in sorted({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", f"{title} {text}", re.I)})]
    rep = {**base, "type": "report", "id": Report.generate_id(title, ts), "name": title, "description": text, "published": ts,
           "report_types": ["threat-report"], "created_by_ref": who["id"], "object_refs": [v["id"] for v in vulns] or [who["id"]],
           "external_references": [{"source_name": feed_title, "url": link}]}
    return Item(link, [who, *vulns, rep])


async def collect(conf, ctx):
    f, ok, feeds = Fetcher(retries=2), 0, conf.get("feeds", [])
    for url in feeds:
        try:
            d = feedparser.parse((await f.get(url)).content)
        except Exception as e:      # one dead feed must not stop the others
            log.warning("feed %s: %s", url, e)
            continue
        ok += bool(d.entries)
        for e in d.entries:
            if item := normalize(e, d.feed.get("title") or url):
                yield item
    if feeds and not ok:
        raise RuntimeError("none of the feeds could be read")
