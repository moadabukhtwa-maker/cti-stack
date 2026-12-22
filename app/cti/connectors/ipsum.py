"""IPsum: IPs listed on many public blocklists at once. No key needed."""
import ipaddress
from datetime import datetime, timezone
from ..common import Fetcher, Item, indicator

URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
REF = {"source_name": "IPsum", "url": "https://github.com/stamparm/ipsum"}


def normalize(line, floor, day):
    ip, _, n = line.strip().partition("\t")
    if not n.isdigit() or int(n) < floor or not ipaddress.ip_address(ip).is_global:
        return None
    # The day is part of the version, so an IP that stays listed keeps its score.
    return Item(ip, indicator("ipv4", ip, "ipsum", f"{day}T00:00:00.000Z", min(95, 30 + 7 * int(n)), ["blocklisted-ip"], f"Listed on {n} public blocklists.", [REF]), version=f"{n}|{day}")


async def collect(conf, ctx):
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for line in (await Fetcher().get(URL)).text.splitlines():
        if not line.startswith("#") and (item := normalize(line, conf.get("min_lists", 5), day)):
            yield item
