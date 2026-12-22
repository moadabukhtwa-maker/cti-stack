"""OpenPhish public feed. Their terms forbid business and threat-intelligence use without written consent, so it is off by default."""
from datetime import datetime, timezone
from ..common import Fetcher, Item, indicator

URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"


def normalize(url, ts):
    url = url.strip()
    if not url.startswith(("http://", "https://")) or len(url) > 1000:
        return None
    return Item(url, indicator("url", url, "openphish", ts, 75, ["phishing"], "Reported as an active phishing page.", [{"source_name": "OpenPhish", "url": "https://openphish.com/"}]), version=ts[:10])


async def collect(conf, ctx):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    for line in (await Fetcher().get(URL)).text.splitlines():
        if item := normalize(line, ts):
            yield item
