"""MITRE ATT&CK Enterprise: groups, malware, tools, campaigns, techniques and how they connect."""
import os
from pycti import Malware
from ..common import Fetcher, Item, log

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
KEEP = {"intrusion-set", "malware", "tool", "campaign", "attack-pattern"}
RELS = {"uses", "attributed-to", "subtechnique-of"}


def normalize(objects):
    live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    # Name-based malware ids let ATT&CK entries merge with the same family from other feeds.
    ids = {o["id"]: Malware.generate_id(o["name"]) if o["type"] == "malware" else o["id"] for o in live if o["type"] in KEEP}
    for o in live:
        if o["type"] in KEEP:
            out = {k: v for k, v in o.items() if not k.startswith("x_mitre_") and k not in ("object_marking_refs", "created_by_ref")}
            out |= {"id": ids[o["id"]], "labels": ["mitre-attack"]}
            if o["type"] in ("malware", "tool", "campaign"):
                out["aliases"] = o.get("x_mitre_aliases") or o.get("aliases") or [o["name"]]
            if o["type"] == "attack-pattern":
                out["x_mitre_id"] = next((r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack"), "")
            yield Item(o["id"], [out], version=o["modified"])
    for o in live:
        if o["type"] == "relationship" and o["relationship_type"] in RELS and o["source_ref"] in ids and o["target_ref"] in ids:
            rel = {k: o[k] for k in ("type", "spec_version", "id", "created", "modified", "relationship_type")}
            yield Item(o["id"], [{**rel, "source_ref": ids[o["source_ref"]], "target_ref": ids[o["target_ref"]],
                                  "description": o.get("description", "")[:1000]}], version=o["modified"])


async def collect(conf, ctx):
    if os.getenv("CTI_LITE") != "1":
        log.info("mitre: skipped, OpenCTI has its own ATT&CK connector")
        return
    for item in normalize((await Fetcher().get(URL)).json()["objects"]):
        yield item
