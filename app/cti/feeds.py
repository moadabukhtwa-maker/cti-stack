"""Machine-readable output: plain blocklists for firewalls and DNS filters, and a read-only TAXII 2.1 server for SIEMs."""
import ipaddress, json, re

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from .auth import S, machine

feeds, taxii = APIRouter(prefix="/feeds", dependencies=[Depends(machine)]), APIRouter(prefix="/taxii2", dependencies=[Depends(machine)])
KINDS = {"ips": ("ipv4",), "domains": ("domain",), "urls": ("url",), "hashes": ("md5", "sha1", "sha256")}
# Never hand these to a firewall, whatever a feed says.
SAFE_IPS = [ipaddress.ip_network(n) for n in ("1.1.1.0/24", "1.0.0.0/24", "8.8.8.0/24", "8.8.4.0/24", "9.9.9.0/24", "149.112.112.0/24", "208.67.222.0/24", "208.67.220.0/24")]
SAFE_DOMAINS = {"google.com", "microsoft.com", "apple.com", "github.com", "cloudflare.com", "amazon.com", "facebook.com", "windowsupdate.com", "office.com", "live.com", "youtube.com", "whatsapp.com"}


async def allowed(db, kind, value):
    if kind == "ipv4":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return ip.is_global and not any(ip in n for n in SAFE_IPS)
    if kind == "domain":
        return value not in SAFE_DOMAINS and not any(value == d or value.endswith("." + d) for d in S.get("own", ()))
    return not re.search(r"\s", value)


async def blocklist(db, kinds, floor):
    S["own"] = {r["domain"] for r in await db.q("SELECT domain FROM assets")}
    rows = await db.q("SELECT name,data->>'x_cti_kind' AS kind,ioc_score(data,event_date) AS score FROM stix_objects o WHERE type='indicator' AND data->>'x_cti_kind'=ANY(%s) "
                      "AND ioc_score(data,event_date)>=%s AND NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.object_id=o.id AND v.verdict='false_positive') ORDER BY 3 DESC,1 LIMIT 100000", (list(kinds), floor))
    return [r for r in rows if await allowed(db, r["kind"], r["name"])]


@feeds.get("/{name}.txt", response_class=PlainTextResponse)
async def feed(name: str, min: int = 60):
    if name not in KINDS:
        raise HTTPException(404)
    return "".join(r["name"] + "\n" for r in await blocklist(S["db"], KINDS[name], min))


@feeds.get("/{name}.json")
async def feed_json(name: str, min: int = 60):
    if name not in KINDS:
        raise HTTPException(404)
    return [{"value": r["name"], "type": r["kind"], "score": r["score"]} for r in await blocklist(S["db"], KINDS[name], min)]


COLLECTIONS = {"5f7f9d1e-5b0c-4f0e-9f35-1d1f6a3b1c01": ("Indicators", "Current IOCs with their malware families", ("indicator", "malware", "relationship"), ("indicates",)),
               "5f7f9d1e-5b0c-4f0e-9f35-1d1f6a3b1c02": ("Knowledge", "Threat groups, malware, tools, campaigns and techniques", ("intrusion-set", "malware", "tool", "campaign", "attack-pattern", "relationship"), ("uses", "attributed-to", "subtechnique-of")),
               "5f7f9d1e-5b0c-4f0e-9f35-1d1f6a3b1c03": ("Exploited vulnerabilities", "CVEs on the CISA exploited list", ("vulnerability",), ())}


def reply(d, **headers):
    return Response(json.dumps(d), media_type="application/taxii+json;version=2.1", headers=headers)


@taxii.get("/")
async def discovery(request: Request):
    return reply({"title": "CTI desk", "default": str(request.base_url) + "taxii2/api/", "api_roots": [str(request.base_url) + "taxii2/api/"]})


@taxii.get("/api/")
async def api_root():
    return reply({"title": "CTI desk", "versions": ["application/taxii+json;version=2.1"], "max_content_length": 1})


def coll(cid):
    if cid not in COLLECTIONS:
        raise HTTPException(404, "no such collection")
    t, d, *_ = COLLECTIONS[cid]
    return {"id": cid, "title": t, "description": d, "can_read": True, "can_write": False, "media_types": ["application/stix+json;version=2.1"]}


@taxii.get("/api/collections/")
async def collections():
    return reply({"collections": [coll(c) for c in COLLECTIONS]})


@taxii.get("/api/collections/{cid}/")
async def collection(cid: str):
    return reply(coll(cid))


@taxii.get("/api/collections/{cid}/objects/")
async def objects(cid: str, request: Request):
    coll(cid)
    p, types = request.query_params, COLLECTIONS[cid][2]
    try:
        limit = max(1, min(int(p.get("limit", 1000)), 5000))
        after, last = (p["next"].split("|", 1) if "next" in p else (p.get("added_after"), ""))
        rows = await S["db"].q(
            "SELECT id,data,last_seen FROM stix_objects o WHERE type=ANY(%s) AND (%s::timestamptz IS NULL OR (last_seen,id)>(%s::timestamptz,%s)) "
            "AND (type<>'vulnerability' OR data->>'x_opencti_cisa_kev'='true') AND (type<>'relationship' OR data->>'relationship_type'=ANY(%s)) AND NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.object_id=o.id AND v.verdict='false_positive') "
            "AND (%s::text[] IS NULL OR type=ANY(%s)) AND (%s::text IS NULL OR id=%s) ORDER BY last_seen,id LIMIT %s",
            (list(types), after, after, last, list(COLLECTIONS[cid][3]), *([p["match[type]"].split(",")] * 2 if "match[type]" in p else [None, None]), *[p.get("match[id]")] * 2, limit + 1))
    except (ValueError, KeyError, psycopg.DataError):
        raise HTTPException(400, "bad parameter")
    more, rows = len(rows) > limit, rows[:limit]
    if not rows:
        return reply({"more": False, "objects": []})
    stamp = lambda r: r["last_seen"].strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return reply({"more": more, "objects": [r["data"] for r in rows], **({"next": f"{stamp(rows[-1])}|{rows[-1]['id']}"} if more else {})},
                 **{"X-TAXII-Date-Added-First": stamp(rows[0]), "X-TAXII-Date-Added-Last": stamp(rows[-1])})
