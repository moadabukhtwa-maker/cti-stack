"""NVD API 2.0, recently modified CVEs above a CVSS floor."""
import os, re
from datetime import datetime, timedelta, timezone
from pycti import Vulnerability
from ..common import Fetcher, Item

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def cvss(metrics):
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in sorted(metrics.get(k, []), key=lambda m: m.get("type") != "Primary"):
            return k, m["cvssData"]
    return None, None


def affected(cve, limit=80):
    """[vendor, product, exact version, from (incl), from (excl), to (incl), to (excl)]"""
    out = {}
    for c in cve.get("configurations") or []:
        for n in c.get("nodes") or []:
            for m in n.get("cpeMatch") or []:
                p = re.split(r"(?<!\\):", m["criteria"])
                if m.get("vulnerable") and len(p) > 5:
                    row = [p[3].replace("\\", ""), p[4].replace("\\", ""), "" if p[5] in "*-" else p[5].replace("\\", ""), *(m.get(k, "") for k in (
                        "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"))]
                    out[tuple(row)] = row
    return list(out.values())[:limit]


def normalize(cve, floor=7.0):
    ver, d = cvss(cve.get("metrics", {}))
    if cve.get("vulnStatus") == "Rejected" or (floor and (not d or d["baseScore"] < floor)):
        return None
    z = lambda t: t.rstrip("Z") + "Z"
    obj = {"type": "vulnerability", "spec_version": "2.1", "id": Vulnerability.generate_id(cve["id"]), "name": cve["id"],
           "created": z(cve["published"]), "modified": z(cve["lastModified"]),
           "description": next((x["value"] for x in cve["descriptions"] if x["lang"] == "en"), ""),
           "external_references": [{"source_name": "cve", "external_id": cve["id"],
                                    "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}"}]}
    if a := affected(cve):
        obj["x_cti_affected"] = a
    if not d:
        pass
    elif ver != "cvssMetricV40":
        obj |= {"x_opencti_cvss_base_score": d["baseScore"], "x_opencti_cvss_base_severity": d["baseSeverity"],
                "x_opencti_cvss_vector_string": d["vectorString"]}
    else:
        obj |= {"x_opencti_cvss_v4_base_score": d["baseScore"], "x_opencti_cvss_v4_base_severity": d["baseSeverity"],
                "x_opencti_cvss_v4_vector_string": d["vectorString"]}
    return Item(cve["id"], [obj], version="2|" + cve["lastModified"])


async def query(params, floor):
    key = os.getenv("NVD_API_KEY")
    f, start = Fetcher(min_interval=1 if key else 6.5), 0          # 5 requests / 30 s without a key
    while True:
        d = (await f.get(URL, params={**params, "startIndex": start}, headers={"apiKey": key} if key else {})).json()
        for v in d["vulnerabilities"]:
            if item := normalize(v["cve"], floor):
                yield item
        start += d["resultsPerPage"]
        if not d["resultsPerPage"] or start >= d["totalResults"]:
            return


async def collect(conf, ctx):
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=conf.get("lookback_hours", 24))
    if ctx.get("last_ok"):       # after a holiday, catch up on everything missed (NVD allows 120 days)
        since = max(min(since, ctx["last_ok"] - timedelta(hours=2)), now - timedelta(days=119))
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    async for item in query({"lastModStartDate": since.strftime(fmt), "lastModEndDate": now.strftime(fmt)}, conf.get("min_cvss", 7.0)):
        yield item
