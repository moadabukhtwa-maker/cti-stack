"""EPSS: chance that a CVE is exploited in the next 30 days. Daily file for every CVE."""
import csv, gzip, io
from ..common import Fetcher

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def parse(raw):
    lines = (l for l in io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(raw)), "utf-8") if not l.startswith("#"))
    return [(r["cve"], float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(lines)]


async def sync(conf, ctx):
    rows = parse((await Fetcher().get(conf.get("url", URL))).content)
    if len(rows) < conf.get("min_rows", 100_000):
        raise RuntimeError(f"file looks incomplete ({len(rows)} rows), keeping the old scores")
    await ctx["store"].replace("epss", "cve,score,percentile", rows)
    return len(rows)
