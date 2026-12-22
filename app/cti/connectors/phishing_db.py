"""Phishing.Database (MIT): phishing domains added today."""
import re
from datetime import datetime, timezone
from ..common import Fetcher, Item, indicator

BASE = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-NEW-today/"
HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
REF = {"source_name": "Phishing.Database", "url": "https://github.com/Phishing-Database/Phishing.Database"}


def normalize(line, day):
    host = line.strip().lower().rstrip(".")
    if not HOST.match(host):
        return None
    return Item(host, indicator("domain", host, "phishing-db", f"{day}T00:00:00.000Z", 65, ["phishing"], "Newly listed as a phishing domain.", [REF]), version=day)


async def collect(conf, ctx):
    f, day, n = Fetcher(), datetime.now(timezone.utc).strftime("%Y-%m-%d"), 0
    parts = dict.fromkeys(re.findall(r"^[\w.-]+\.txt$", (await f.get(BASE + "phishing-domains-NEW-today.manifest.txt")).text, re.M))
    for part in parts:
        for line in (await f.get(BASE + part)).text.splitlines():
            if (item := normalize(line, day)) and n < conf.get("max", 20000):
                n += 1
                yield item
