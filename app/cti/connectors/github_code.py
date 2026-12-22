"""Public GitHub code mentioning your domains. Stores the location only, never file content."""
import os
from ..common import Alert, Fetcher, Item

ALERT_ON_FIRST_RUN = True


async def collect(conf, ctx):
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("GITHUB_TOKEN is not set")
    f = Fetcher(min_interval=7)
    for domain in ctx["domains"]:
        for q in (f'"{domain}" password', f'"{domain}" api_key', f'"{domain}" filename:.env'):
            r = await f.get("https://api.github.com/search/code", params={"q": q, "per_page": 50},
                            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
            for hit in r.json()["items"]:
                loc = f"{hit['repository']['full_name']}/{hit['path']}"
                yield Item(loc, [], [Alert(f"gh:{loc}", "github_code", 65, f"Possible secret near {domain} in public code",
                                           hit["html_url"])], scope=domain, version=hit["sha"])
