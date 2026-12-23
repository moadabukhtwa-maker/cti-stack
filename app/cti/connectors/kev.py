"""CISA Known Exploited Vulnerabilities -> STIX Vulnerability."""
import httpx
from pycti import StixCoreRelationship, Vulnerability
from ..common import Alert, Fetcher, Item, log, sco

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA keeps the same list on its own GitHub. Some networks cannot reach cisa.gov.
MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


def normalize(v):
    cve, ransom = v["cveID"], v.get("knownRansomwareCampaignUse") == "Known"
    date = v["dateAdded"] + "T00:00:00.000Z"
    labels = ["cisa-kev"] + (["ransomware"] if ransom else [])
    obj = {"type": "vulnerability", "spec_version": "2.1", "id": Vulnerability.generate_id(cve), "created": date,
           "modified": date, "name": cve, "description": f"{v['vulnerabilityName']}. {v['shortDescription']}\n\n"
           f"Required action: {v['requiredAction']} (due {v['dueDate']})", "labels": labels, "x_opencti_cisa_kev": True,
           "x_cti_kev_added": v["dateAdded"], "x_cti_kev_due": v["dueDate"], "x_cti_ransomware": ransom, "x_cti_title": v["vulnerabilityName"],
           "x_cti_kev_products": [[v["vendorProject"], v["product"]]],
           "external_references": [{"source_name": "cve", "external_id": cve,
                                    "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}]}
    alert = Alert(f"kev:{cve}", "kev", 85 if ransom else 70, f"{cve} added to CISA KEV: {v['vendorProject']} {v['product']}",
                  v["requiredAction"])
    soft = sco("software", name=v["product"], vendor=v["vendorProject"])
    rel = {"type": "relationship", "spec_version": "2.1", "created": date, "modified": date, "relationship_type": "has",
           "id": StixCoreRelationship.generate_id("has", soft["id"], obj["id"]), "source_ref": soft["id"], "target_ref": obj["id"]}
    # The scope name is bumped when the shape changes, so a re-import is a silent baseline.
    return Item(cve, [obj, soft, rel], [alert], scope="v3", version=f"{v['dueDate']}|{ransom}|{v['shortDescription']}")


async def collect(conf, ctx):
    try:
        d = (await Fetcher(retries=2).get(conf.get("url", URL))).json()
    except (httpx.HTTPError, RuntimeError, ValueError) as e:
        log.info("kev: %s did not answer (%s), using CISA's copy on GitHub", conf.get("url", URL), type(e).__name__)
        d = (await Fetcher().get(MIRROR)).json()
    for v in d["vulnerabilities"]:
        yield normalize(v)
