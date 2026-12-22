"""CIRCL passive DNS (account required): historical A/AAAA records for your domains."""
import json, os
from pycti import StixCoreRelationship
from ..common import Fetcher, Item, sco


def normalize(rec, scope):
    t = {"A": "ipv4-addr", "AAAA": "ipv6-addr"}.get(rec.get("rrtype"))
    if not t:
        return None
    d, ip = sco("domain-name", value=rec["rrname"].rstrip(".").lower()), sco(t, value=rec["rdata"])
    from datetime import datetime, timezone
    iso = lambda s: datetime.fromtimestamp(int(s), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    first, last = iso(rec["time_first"]), iso(int(rec["time_last"]) + 1)   # STIX needs stop > start
    rel = {"type": "relationship", "spec_version": "2.1", "created": first, "modified": first,
           "id": StixCoreRelationship.generate_id("resolves-to", d["id"], ip["id"], first, last),
           "relationship_type": "resolves-to", "source_ref": d["id"], "target_ref": ip["id"],
           "start_time": first, "stop_time": last}
    return Item(f"{d['value']}|{ip['value']}", [d, ip, rel], scope=scope, version=last)


async def collect(conf, ctx):
    auth = (os.getenv("CIRCL_PDNS_USER", ""), os.getenv("CIRCL_PDNS_PASSWORD", ""))
    if not all(auth):
        raise RuntimeError("CIRCL_PDNS_USER / CIRCL_PDNS_PASSWORD are not set")
    f = Fetcher(min_interval=2)
    for domain in ctx["domains"]:
        for line in (await f.get(f"https://www.circl.lu/pdns/query/{domain}", auth=auth)).text.splitlines():
            if line.strip() and (item := normalize(json.loads(line), domain)):
                yield item
