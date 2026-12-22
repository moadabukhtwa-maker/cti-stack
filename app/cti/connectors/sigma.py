"""SigmaHQ detection rules, indexed by ATT&CK technique and CVE."""
import io, re, zipfile
import yaml
from ..common import Fetcher

URL = "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_all_rules.zip"


def parse(raw):
    z = zipfile.ZipFile(io.BytesIO(raw))
    for i in z.infolist():
        if not i.filename.endswith((".yml", ".yaml")) or i.file_size > 200_000:
            continue
        body = z.read(i).decode("utf-8", "replace")
        try:
            d = next(iter(yaml.load_all(body, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))))
        except yaml.YAMLError:
            continue
        if not isinstance(d, dict) or not d.get("id") or "detection" not in d:
            continue
        tags = [str(t).lower() for t in d.get("tags") or []]
        yield (str(d["id"]), str(d.get("title", ""))[:300], str(d.get("level", "")), str(d.get("status", "")), str(d.get("description", ""))[:2000], str(d.get("author", ""))[:300],
               " / ".join(str(v) for k, v in (d.get("logsource") or {}).items() if k in ("product", "category", "service")),
               sorted({t[7:].upper() for t in tags if re.match(r"attack\.t\d{4}", t)}),
               sorted({"CVE-" + m[1].replace(".", "-") for t in tags if (m := re.match(r"cve\.(\d{4}[.-]\d{4,7})$", t))}), i.filename, body)


async def sync(conf, ctx):
    rows = list({r[0]: r for r in parse((await Fetcher().get(URL)).content)}.values())
    if len(rows) < conf.get("min_rows", 1000):
        raise RuntimeError("rule package looks incomplete, keeping the old rules")
    await ctx["store"].replace("detections", "id,title,level,status,description,author,logsource,techniques,cves,path,body", rows)
    return len(rows)
