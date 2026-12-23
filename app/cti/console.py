"""Analyst dashboard: JSON API plus the static page in web/. The knowledge views need lite mode."""
import asyncio, csv, io, json, os, re, time, uuid, zipfile, zlib
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from . import VERSION, ai, auth
from .auth import S, need
from .breach import account_score, mask, summary
from .common import Store, in_scope, load_config
from .connectors import SOURCES
from .enrich import PROVIDERS, available, enrich
from .extract import iocs
from .files import Analyser, report, unzip
from .cert import api as cert_api
from .incidents import api as incidents_api
from .mailcheck import api as mail_api
from .feeds import COLLECTIONS, feeds, taxii
from .intel import brief, brief_text, match_stack

WEB = Path(__file__).parent / "web"
LITE = os.getenv("CTI_LITE") == "1"
HEADERS = {"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
           "form-action 'self'; frame-ancestors 'none'; base-uri 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
viewer, analyst, admin = need("viewer"), need("analyst"), need("admin")


@asynccontextmanager
async def life(app):
    S["db"] = await Store.open(size=8)
    await S["db"].migrate()
    await auth.bootstrap(S["db"])
    yield
    await S["db"].close()


app = FastAPI(lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(feeds)
app.include_router(taxii)
app.include_router(cert_api)
app.include_router(incidents_api)
app.include_router(mail_api)


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.method not in ("GET", "HEAD"):
        origin = request.headers.get("origin")
        if not origin or urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "cross-origin request refused"}, 403)
        big = request.url.path in ("/api/files", "/api/checks")
        if int(request.headers.get("content-length") or 0) > (2_100_000_000 if big else 41_000_000 if request.url.path == "/api/mail" else 2_000_000):
            return JSONResponse({"detail": "That file is over 2 GB. " + ("Use analyse-file.bat for it." if request.url.path == "/api/files" else "Send the web logs separately, or fewer days.") if big else f"That is too large. The limit is {40 if request.url.path == '/api/mail' else 2} MB."}, 413)
    r = await call_next(request)
    r.headers.update(HEADERS)
    if request.url.path.startswith("/api"):
        r.headers["Cache-Control"] = "no-store"
    return r


def lite(u=Depends(viewer)):
    if not LITE:
        raise HTTPException(404, "use OpenCTI for this view")
    return u


def text(b, key, limit=300, required=True):
    v = str(b.get(key) or "").strip()
    if required and not v:
        raise HTTPException(400, f"Fill in {key.replace('_', ' ')}.")
    return v[:limit]


def cfg():
    try:
        return load_config()
    except OSError:
        return {}


# ---------- account ----------
@app.post("/api/login")
async def login(request: Request, b: dict = Body()):
    # Surrounding spaces from copy and paste are ignored.
    token, device = await auth.login(S["db"], str(b.get("user", "")).strip().lower(), str(b.get("password", "")).strip(),
                                     request.client.host if request.client else "", request.cookies.get("cti_device", ""), str(b.get("code", "")))
    r = JSONResponse({"ok": True})
    safe = {"httponly": True, "samesite": "strict", "secure": request.headers.get("x-forwarded-proto") == "https"}
    r.set_cookie("cti", token, max_age=auth.TTL, **safe)
    r.set_cookie("cti_device", device, max_age=auth.DEVICE_TTL, path="/api/login", **safe)
    return r


@app.post("/api/logout")
async def logout(request: Request):
    await S["db"].q("DELETE FROM sessions WHERE hash=%s", (auth.digest(request.cookies.get("cti", "")),))
    r = JSONResponse({"ok": True})
    r.delete_cookie("cti")
    return r


@app.post("/api/password")
async def password(request: Request, b: dict = Body(), u=Depends(viewer)):
    db, new = S["db"], str(b.get("new", "")).strip()
    auth.attempt({("change", u["id"]): auth.PER_ACCOUNT})
    if not await auth.slow(auth.check_pw, str(b.get("old", "")).strip(), (await db.q("SELECT pw FROM users WHERE id=%s", (u["id"],)))[0]["pw"]):
        raise HTTPException(400, "The current password is wrong.")
    auth.FAILS.pop(("change", u["id"]), None)
    auth.valid_new(u["username"], new)
    await db.q("UPDATE users SET pw=%s WHERE id=%s", (await auth.slow(auth.hash_pw, new), u["id"]))
    await db.q("DELETE FROM sessions WHERE user_id=%s AND hash<>%s", (u["id"], auth.digest(request.cookies.get("cti", ""))))
    await db.audit(u["username"], "changed own password")
    return {"ok": True}


@app.post("/api/two-step")
async def two_step(request: Request, b: dict = Body(), u=Depends(viewer)):
    """start: returns a new secret. code: proves the app works and turns it on. off: needs a current code."""
    db = S["db"]
    r = (await db.q("SELECT totp,totp_new,totp_last FROM users WHERE id=%s", (u["id"],)))[0]
    if b.get("start"):
        if r["totp"]:
            raise HTTPException(400, "It is already on.")
        new = auth.new_totp()
        await db.q("UPDATE users SET totp_new=%s WHERE id=%s", (new, u["id"]))
        return {"secret": new, "link": f"otpauth://totp/CTI%20desk:{u['username']}?secret={new}&issuer=CTI%20desk"}
    auth.attempt({("change", u["id"]): auth.PER_ACCOUNT})
    step = auth.totp_step(r["totp"] if b.get("off") else r["totp_new"], str(b.get("code", "")), r["totp_last"])
    if not step:
        raise HTTPException(400, "That code is not right. Check that the clock on your phone and on the server are correct.")
    auth.FAILS.pop(("change", u["id"]), None)
    if b.get("off"):
        await db.q("UPDATE users SET totp=NULL,totp_new=NULL WHERE id=%s", (u["id"],))
    else:
        await db.q("UPDATE users SET totp=totp_new,totp_new=NULL,totp_last=%s WHERE id=%s", (step, u["id"]))
        await db.q("DELETE FROM sessions WHERE user_id=%s AND hash<>%s", (u["id"], auth.digest(request.cookies.get("cti", ""))))
    await db.audit(u["username"], "turned two-step sign-in " + ("off" if b.get("off") else "on"))
    return {"ok": True}


@app.get("/healthz")
async def healthz():
    await S["db"].q("SELECT 1")
    return {"ok": True}


@app.get("/api/me")
async def me(u=Depends(viewer)):
    n = await S["db"].q("SELECT count(*) n FROM alerts WHERE acked_at IS NULL")
    return {"user": u["username"], "role": u["role"], "lite": LITE, "alerts": n[0]["n"], "ai": ai.status(), "version": VERSION, "two_step": bool((await S["db"].q("SELECT totp IS NOT NULL AS t FROM users WHERE id=%s", (u["id"],)))[0]["t"])}


# ---------- alerts, exposure, sources ----------
@app.get("/api/alerts")
async def alerts(state: str = "open", _=Depends(viewer)):
    cond = "acked_at IS NULL" if state == "open" else "acked_at IS NOT NULL"
    return await S["db"].q(f"SELECT id,severity,title,detail,source,created_at,acked_at,acked_by,case_id FROM alerts WHERE {cond} "
                           "ORDER BY severity DESC,created_at DESC LIMIT 300")


@app.post("/api/alerts/ack")
async def ack(b: dict = Body(), u=Depends(analyst)):
    ids = [int(i) for i in b.get("ids", [])][:300]
    return {"acked": await S["db"].q("UPDATE alerts SET acked_at=now(),acked_by=%s WHERE id=ANY(%s) AND acked_at IS NULL", (u["username"], ids))}


@app.get("/api/exposure")
async def exposure(_=Depends(viewer)):
    acc = {}
    for r in await S["db"].q("SELECT email,kind,breach,breach_date,last_seen FROM exposures"):
        acc.setdefault(r["email"], []).append(r)
    top = sorted(({"account": mask(e), "score": account_score(v), "breaches": len({x["breach"] for x in v}),
                   "worst": max(v, key=lambda x: ("none", "hash", "plaintext", "stealer").index(x["kind"]))["kind"]} for e, v in acc.items()),
                 key=lambda x: -x["score"])[:200]
    return {"domains": await summary(S["db"]), "accounts": top, "assets": sorted(await S["db"].domains(cfg())),
            "surface": await S["db"].q("SELECT source,domain,host,ip,port,what,severity,detail,cves[1:8] AS cves,cardinality(cves) AS cve_count,link,last_seen FROM surface WHERE last_seen>now()-interval '14 days' ORDER BY severity DESC,host,port LIMIT 300"),
            "lookalikes": await S["db"].q("SELECT * FROM lookalikes ORDER BY (status='new') DESC,first_seen DESC LIMIT 300")}


@app.get("/api/exposure.csv")
async def exposure_csv(u=Depends(analyst)):
    """Full addresses for the people who reset passwords. Every download is logged."""
    f = io.StringIO(); c = csv.writer(f)
    c.writerow(["email", "type", "leak", "leak_date", "first_seen"])
    rows = await S["db"].q("SELECT email,kind,breach,breach_date,first_seen::date AS seen FROM exposures ORDER BY array_position(ARRAY['stealer','plaintext','hash','none'],kind),email")
    for r in rows:
        c.writerow(map(safe_cell, r.values()))
    await S["db"].audit(u["username"], "downloaded exposed accounts", f"{len(rows)} rows")
    return Response(f.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=exposed-accounts-{time.strftime('%Y%m%d')}.csv"})


@app.post("/api/lookalike")
async def lookalike(b: dict = Body(), u=Depends(analyst)):
    st = b.get("status")
    if st not in ("new", "ours", "harmless", "malicious"):
        raise HTTPException(400, "unknown status")
    await S["db"].q("UPDATE lookalikes SET status=%s WHERE domain=%s", (st, text(b, "domain")))
    await S["db"].audit(u["username"], f"marked lookalike {st}", b["domain"])
    return {"ok": True}


@app.get("/api/sources")
async def sources(_=Depends(viewer)):
    runs = {r["connector"]: r for r in await S["db"].q("SELECT DISTINCT ON (r.connector) r.connector,r.started_at,r.finished_at,r.new_items,r.error,"
            "(SELECT max(started_at) FROM runs o WHERE o.connector=r.connector AND o.error IS NULL AND o.finished_at IS NOT NULL) AS last_ok FROM runs r ORDER BY r.connector,r.id DESC")}
    conf, asked = cfg().get("connectors", {}), {r["connector"] for r in await S["db"].q("SELECT connector FROM run_requests")}
    return [{"id": k, "name": n, "how": how, "use": use, "licence": lic, "key": key, "key_set": bool(key and os.getenv(key)), "enabled": bool((conf.get(k) or {}).get("enabled")),
             "interval": (conf.get(k) or {}).get("interval"), "queued": k in asked, "run": runs.get(k)} for k, (n, how, use, lic, key) in SOURCES.items()]


@app.post("/api/sources/run")
async def run_now(b: dict = Body(), u=Depends(analyst)):
    k = b.get("id")
    if k not in SOURCES or not (cfg().get("connectors", {}).get(k) or {}).get("enabled"):
        raise HTTPException(400, "That source is off. Turn it on in config.yml first.")
    await S["db"].q("INSERT INTO run_requests(connector) VALUES (%s) ON CONFLICT DO NOTHING", (k,))
    await S["db"].audit(u["username"], "started source", k)
    return {"ok": True}


# ---------- knowledge ----------
CVSS = "coalesce((data->>'x_opencti_cvss_base_score')::float,(data->>'x_opencti_cvss_v4_base_score')::float)"
CARD = (f"id,type,name,event_date,{CVSS} AS cvss,data->'labels' AS labels,left(data->>'description',300) AS description,"
        "coalesce((data->>'x_opencti_cisa_kev')::bool,false) AS kev,coalesce((data->>'x_cti_ransomware')::bool,false) AS ransomware,"
        "data->>'x_cti_kev_added' AS kev_added,data->>'x_cti_kev_due' AS kev_due,data->>'vendor' AS vendor,data->>'x_cti_title' AS title,data->>'x_mitre_id' AS mitre,(data->>'confidence')::int AS confidence,"
        "CASE WHEN type='indicator' THEN ioc_score(data,event_date) END AS score")
VISIBLE = "type IN ('vulnerability','indicator','report','intrusion-set','malware','tool','campaign','attack-pattern','software')"


@app.get("/api/overview", dependencies=[Depends(lite)])
async def overview():
    q = S["db"].q
    counts = {r["type"]: r["n"] for r in await q(f"SELECT type,count(*) n FROM stix_objects WHERE {VISIBLE} GROUP BY 1")}
    one = (await q("SELECT (SELECT count(*) FROM alerts WHERE acked_at IS NULL) open_alerts,"
                   "(SELECT count(*) FROM stix_objects WHERE data->>'x_cti_kev_added' >= to_char(now()-interval '30 days','YYYY-MM-DD')) kev_30d,"
                   "(SELECT count(*) FROM stix_objects WHERE data ? 'x_cti_kev_added') kev_total,"
                   "(SELECT count(*) FROM stix_objects WHERE data->>'x_cti_ransomware'='true') kev_ransomware"))[0]
    st = await q("SELECT (SELECT count(*) FROM stack) AS products,(SELECT count(DISTINCT v.id) FROM stack_hits h JOIN vuln v ON v.id=h.object_id WHERE v.priority>=45) AS urgent")
    return {**one, "counts": counts, "stack": st[0],
            "patch": await q("SELECT v.id,v.cve,v.title,v.priority,v.kev_due,v.ransomware,string_agg(DISTINCT trim(s.vendor||' '||s.product||' '||s.version),', ') AS products,bool_or(h.state='affected') AS sure "
                             "FROM stack_hits h JOIN vuln v ON v.id=h.object_id JOIN stack s ON s.id=h.stack_id GROUP BY v.id,v.cve,v.title,v.priority,v.kev_due,v.ransomware,v.kev_added,v.published "
                             "ORDER BY bool_or(h.state='affected') DESC,v.priority DESC,coalesce(v.kev_added,v.published) DESC LIMIT 8"),
            "kev_latest": await q(f"SELECT {CARD} FROM stix_objects WHERE data ? 'x_cti_kev_added' ORDER BY data->>'x_cti_kev_added' DESC,name DESC LIMIT 8"),
            "news": await q(f"SELECT {CARD} FROM stix_objects WHERE type='report' ORDER BY data->>'published' DESC LIMIT 8"),
            "kev_months": await q("SELECT to_char(m,'YYYY-MM') AS month,(SELECT count(*) FROM stix_objects WHERE left(data->>'x_cti_kev_added',7)=to_char(m,'YYYY-MM')) AS n "
                                  "FROM generate_series(date_trunc('month',now())-interval '11 months',date_trunc('month',now()),interval '1 month') m"),
            "vendors": await q("SELECT s.data->>'vendor' AS name,count(DISTINCT v.id) AS n FROM edges e JOIN stix_objects s ON s.id=e.source AND s.type='software' "
                               "JOIN stix_objects v ON v.id=e.target WHERE v.data->>'x_cti_kev_added' >= to_char(now()-interval '365 days','YYYY-MM-DD') "
                               "GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 8")}


def filters(q="", type="", kev=0, ransomware=0, cvss=0.0):
    where, args = [VISIBLE], []
    q = q.strip()
    if q:
        # Accept defanged input: hxxp://evil[.]com
        clean = re.sub(r"^hxxp", "http", q.replace("[.]", ".").replace("[:]", ":"), flags=re.I)
        like = "%" + clean.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%"
        where.append("(name ILIKE %s OR data->>'description' ILIKE %s OR data->>'aliases' ILIKE %s OR data->>'vendor' ILIKE %s OR data->>'x_mitre_id' ILIKE %s OR data->>'labels' ILIKE %s)")
        args += [like] * 6
    if type:
        where.append("type=%s"); args.append(type)
    if kev:
        where.append("data->>'x_opencti_cisa_kev'='true'")
    if ransomware:
        where.append("data->>'x_cti_ransomware'='true'")
    if cvss:
        where.append(f"{CVSS}>=%s"); args.append(cvss)
    return " AND ".join(where), args


@app.get("/api/search", dependencies=[Depends(lite)])
async def search(q: str = "", type: str = "", kev: int = 0, ransomware: int = 0, cvss: float = 0, page: int = 0):
    w, a = filters(q, type, kev, ransomware, cvss)
    db, page = S["db"], max(0, min(page, 1000))
    total = (await db.q(f"SELECT count(*) n FROM stix_objects WHERE {w}", a))[0]["n"]
    exact = q.strip().lower()
    rows = await db.q(f"SELECT {CARD} FROM stix_objects WHERE {w} ORDER BY lower(name)=%s DESC,position(%s in lower(name))>0 DESC,event_date DESC NULLS LAST,name LIMIT 50 OFFSET %s",
                      [*a, exact, exact, page * 50])
    return {"total": total, "rows": rows}


@app.get("/api/object", dependencies=[Depends(lite)])
async def obj(id: str):
    db = S["db"]
    r = await db.q(f"SELECT {CARD},data,first_seen,last_seen FROM stix_objects WHERE id=%s", (id,))
    if not r:
        raise HTTPException(404, "not found")
    links = await db.q("SELECT e.type AS rel,e.source=%s AS outgoing,o.id,o.type,o.name FROM edges e JOIN stix_objects o ON o.id=CASE WHEN e.source=%s THEN e.target ELSE e.source END "
                       "WHERE (e.source=%s OR e.target=%s) AND o.id<>%s ORDER BY o.type,o.name LIMIT 600", (id,) * 5)
    o, extra = r[0], {}
    if o["type"] == "vulnerability":
        extra = {"vuln": (await db.q("SELECT * FROM vuln WHERE id=%s", (id,)) or [None])[0],
                 "exploits": await db.q("SELECT source,title,url FROM exploits WHERE cve=%s ORDER BY source LIMIT 20", (o["name"],)),
                 "stack": await db.q("SELECT s.vendor,s.product,s.version,h.state FROM stack_hits h JOIN stack s ON s.id=h.stack_id WHERE h.object_id=%s", (id,))}
    if o["mitre"] or o["type"] == "vulnerability":
        extra["rules"] = await db.q("SELECT id,title,level,logsource FROM detections WHERE (%s=ANY(techniques) OR %s=ANY(cves)) ORDER BY array_position(ARRAY['critical','high','medium','low'],level),title LIMIT 60", (o["mitre"], o["name"]))
    else:       # a group or malware: rules exist for its techniques, not for its name
        extra["technique_rules"] = (await db.q("SELECT count(*) n FROM detections WHERE techniques && ARRAY(SELECT DISTINCT t.data->>'x_mitre_id' FROM edges e JOIN stix_objects t ON t.id=e.target AND t.type='attack-pattern' WHERE e.source=%s)", (id,)))[0]["n"]
    return {**o, **extra, "links": links, "verdict": (await db.q("SELECT verdict,note,by,at FROM verdicts WHERE object_id=%s", (id,)) or [None])[0],
            "cases": await db.q("SELECT c.id,c.title,c.status FROM case_objects x JOIN cases c ON c.id=x.case_id WHERE x.object_id=%s", (id,))}


@app.post("/api/verdict")
async def verdict(b: dict = Body(), u=Depends(analyst)):
    db, i, v = S["db"], text(b, "id"), b.get("verdict")
    if v:
        if v not in ("false_positive", "confirmed"):
            raise HTTPException(400, "unknown verdict")
        await db.q("INSERT INTO verdicts(object_id,verdict,note,by) VALUES (%s,%s,%s,%s) ON CONFLICT (object_id) DO UPDATE SET verdict=excluded.verdict,note=excluded.note,by=excluded.by,at=now()",
                   (i, v, text(b, "note", 500, False), u["username"]))
    else:
        await db.q("DELETE FROM verdicts WHERE object_id=%s", (i,))
    await db.audit(u["username"], f"verdict {v or 'removed'}", i)
    return {"ok": True}


# ---------- vulnerabilities ----------
def vuln_filter(q, scope, exploit, kev, min):
    w, a = ["v.priority>=%s"], [min]
    if q.strip():
        like = "%" + re.sub(r"([\\%_])", r"\\\1", q.strip()) + "%"
        w.append("(v.cve ILIKE %s OR v.title ILIKE %s)"); a += [like, like]
    if scope == "stack":
        w.append("EXISTS (SELECT 1 FROM stack_hits h WHERE h.object_id=v.id)")
    if scope == "affected":
        w.append("EXISTS (SELECT 1 FROM stack_hits h WHERE h.object_id=v.id AND h.state='affected')")
    if exploit:
        w.append("v.exploits>0")
    if kev:
        w.append("v.kev")
    return " AND ".join(w), a


VCOLS = ("v.*,(SELECT json_agg(DISTINCT jsonb_build_object('name',trim(s.vendor||' '||s.product||' '||s.version),'state',h.state)) FROM stack_hits h JOIN stack s ON s.id=h.stack_id WHERE h.object_id=v.id) AS products")
VSORT = {"priority": "v.priority DESC,coalesce(v.kev_added,v.published) DESC,v.cve DESC", "date": "coalesce(v.kev_added,v.published) DESC NULLS LAST,v.priority DESC", "due": "v.kev_due ASC NULLS LAST,v.priority DESC"}


@app.get("/api/vulns", dependencies=[Depends(lite)])
async def vulns(q: str = "", scope: str = "", exploit: int = 0, kev: int = 0, min: int = 0, sort: str = "priority", page: int = 0):
    w, a = vuln_filter(q, scope, exploit, kev, min)
    db, page = S["db"], max(0, page)
    return {"total": (await db.q(f"SELECT count(*) n FROM vuln v WHERE {w}", a))[0]["n"], "stack": (await db.q("SELECT count(*) n FROM stack"))[0]["n"],
            "epss": (await db.q("SELECT count(*) n FROM epss"))[0]["n"] > 0,
            "rows": await db.q(f"SELECT {VCOLS} FROM vuln v WHERE {w} ORDER BY {VSORT.get(sort, VSORT['priority'])} LIMIT 50 OFFSET %s", [*a, page * 50])}


@app.get("/api/vulns.csv", dependencies=[Depends(lite)])
async def vulns_csv(q: str = "", scope: str = "", exploit: int = 0, kev: int = 0, min: int = 0, sort: str = "priority"):
    w, a = vuln_filter(q, scope, exploit, kev, min)
    f = io.StringIO(); c = csv.writer(f)
    c.writerow(["cve", "title", "priority", "cvss", "epss", "exploited", "ransomware", "public_exploits", "published", "patch_by", "our_products"])
    for r in await S["db"].q(f"SELECT {VCOLS} FROM vuln v WHERE {w} ORDER BY {VSORT.get(sort, VSORT['priority'])} LIMIT 20000", a):
        c.writerow(map(safe_cell, [r["cve"], r["title"], r["priority"], r["cvss"], r["epss"], r["kev"], r["ransomware"], r["exploits"], r["published"], r["kev_due"],
                                   "; ".join(f"{p['name']} ({p['state']})" for p in r["products"] or [])]))
    return Response(f.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=vulnerabilities-{time.strftime('%Y%m%d')}.csv"})


# ---------- investigate ----------
@app.post("/api/investigate", dependencies=[Depends(lite)])
async def investigate(b: dict = Body()):
    db, found, own = S["db"], iocs(str(b.get("text", ""))[:1_000_000]), await S["db"].domains(cfg())
    vals = [v for _, v in found]
    rows = {}
    for r in await db.q("SELECT o.id,o.type,o.name,CASE WHEN type='indicator' THEN ioc_score(data,event_date) END AS score,data->'x_cti_sources' AS sources,data->>'description' AS description,v.verdict,"
                        "(SELECT array_agg(DISTINCT m.name) FROM edges e JOIN stix_objects m ON m.id=e.target AND m.type='malware' WHERE e.source=o.id) AS malware "
                        "FROM stix_objects o LEFT JOIN verdicts v ON v.object_id=o.id WHERE o.type IN ('indicator','vulnerability') AND o.name=ANY(%s)", (vals,)):
        rows[r["name"]] = r
    out = []
    for k, v in found:
        r = rows.get(v)
        if not r and k == "url":      # the host may be known even if this exact link is not
            r = rows.get(urlsplit(v).hostname or "")
        prio = (await db.q("SELECT priority FROM vuln WHERE cve=%s LIMIT 1", (v,)) or [{}])[0].get("priority") if k == "cve" else None
        out.append({"kind": k, "value": v, "hit": r, "priority": prio, "ours": k in ("domain", "url") and in_scope(urlsplit(v).hostname or "" if k == "url" else v, own),
                    "providers": [PROVIDERS[p][0] for p in available(k)]})
    rank = lambda x: (x["hit"] is None or x["hit"]["verdict"] == "false_positive", -((x["hit"] or {}).get("score") or x["priority"] or 0))
    return sorted(out, key=rank)


@app.post("/api/enrich")
async def do_enrich(b: dict = Body(), u=Depends(analyst)):
    k, v = b.get("kind"), text(b, "value", 1000)
    if (k, v) not in iocs(v):       # also stops private addresses from leaving the network
        raise HTTPException(400, "That is not a public IOC.")
    await S["db"].audit(u["username"], "external lookup", f"{k} {v}")
    return await enrich(S["db"], k, v)


@app.post("/api/ask")
async def ask(b: dict = Body(), u=Depends(analyst)):
    if not LITE or not ai.status():
        raise HTTPException(400, "The AI analyst is off. Set AI_PROVIDER in .env.lite.")
    q = text(b, "question", 1000)
    await S["db"].audit(u["username"], "asked the AI analyst", q)
    try:
        return await ai.answer(S["db"], q)
    except Exception as e:
        raise HTTPException(502, str(e)[:200] if isinstance(e, RuntimeError) else f"The AI service could not be reached ({type(e).__name__}).")


# ---------- files ----------
ONE = asyncio.Semaphore(1)


@app.get("/api/files")
async def file_history(_=Depends(viewer)):
    return await S["db"].q("SELECT id,name,bytes,by,at,summary->>'kind' AS kind,summary->>'trust' AS trust,(summary->>'lines')::bigint AS lines,(summary->>'ours')::int AS ours,"
                           "(summary->>'ioc_known')::int AS ioc_known FROM file_reports ORDER BY id DESC LIMIT 50")


@app.post("/api/files")
async def analyse_file(request: Request, u=Depends(analyst)):
    """Body: one line of JSON (name, save, staff) and then the raw file. Read as a stream, never written to disk."""
    if ONE.locked():
        raise HTTPException(429, "Another file is being analysed. Try again when it is done.")
    db = S["db"]
    async with ONE:
        head, meta, a, held = b"", None, None, None
        try:
            async for chunk in request.stream():
                if meta is None:
                    head += chunk
                    if b"\n" not in head:
                        if len(head) > 1_500_000:
                            raise ValueError("bad request")
                        continue
                    line, chunk = head.split(b"\n", 1)
                    meta = json.loads(line)
                    a = Analyser(await db.domains(cfg()), re.findall(r"[^\s,;<>\"']{2,120}", str(meta.get("staff", ""))))
                if held is None and a.first and len(chunk) < 4 and b"PK\x03\x04".startswith(chunk):
                    head = line + b"\n" + chunk; meta = None      # too short to tell what it is yet
                    continue
                if held is None and a.first and chunk[:4] == b"PK\x03\x04":
                    held, a.first = io.BytesIO(), False
                if held is not None:
                    held.write(chunk); a.sha.update(chunk)
                    if held.tell() > 150_000_000:
                        raise ValueError("The zip is larger than 150 MB. Unpack it first.")
                elif chunk:
                    await asyncio.to_thread(a.feed, chunk)
            if held is not None:
                a.bytes = held.tell()
                await asyncio.to_thread(unzip, held, a)
        except (ValueError, zlib.error, zipfile.BadZipFile) as e:
            raise HTTPException(400, f"Could not read this file. {e}")
        if a is None or not a.bytes:
            raise HTTPException(400, "The file is empty.")
        name = re.sub(r"[\x00-\x1f]", "", str(meta.get("name") or "file"))[:200]
        r = await report(db, a, name, u["username"], bool(meta.get("save")))
        await db.audit(u["username"], "analysed file", f"{name}: {r['kind']}, {r['lines']} records, {len(r['ours'])} of our accounts")
        return r


# ---------- ATT&CK and detection ----------
TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "stealth", "defense-evasion", "defense-impairment", "credential-access", "discovery",
           "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]


async def matrix(groups):
    db = S["db"]
    ids = [g for g in groups.split(",") if g][:12]
    chosen = await db.q("SELECT id,name,type FROM stix_objects WHERE id=ANY(%s)", (ids,))
    # A sub-technique also counts for its parent. Techniques of a group's malware are not mixed in.
    rows = await db.q("""WITH t AS (SELECT id,name,data->>'x_mitre_id' AS mitre,data->'kill_chain_phases' AS phases FROM stix_objects WHERE type='attack-pattern'),
        used AS (SELECT split_part(t.mitre,'.',1) AS m,count(DISTINCT e.source)::int AS n,array_agg(DISTINCT g.name) AS by FROM edges e JOIN t ON t.id=e.target JOIN stix_objects g ON g.id=e.source
          WHERE e.type='uses' AND CASE WHEN %s THEN g.type='intrusion-set' ELSE e.source=ANY(%s) END GROUP BY 1),
        rules AS (SELECT split_part(x,'.',1) AS m,count(DISTINCT d.id)::int AS n FROM detections d,unnest(d.techniques) x GROUP BY 1)
        SELECT t.id,t.name,t.mitre,t.phases,coalesce(used.n,0) AS used,CASE WHEN %s THEN NULL ELSE used.by END AS by,coalesce(rules.n,0) AS rules FROM t LEFT JOIN used ON used.m=t.mitre LEFT JOIN rules ON rules.m=t.mitre
        WHERE t.mitre NOT LIKE '%%.%%' ORDER BY used DESC,t.name""", (not ids, ids, not ids))
    return chosen, rows


@app.get("/api/attack", dependencies=[Depends(lite)])
async def attack(groups: str = ""):
    chosen, rows = await matrix(groups)
    cols = {}
    for r in rows:
        for p in r["phases"] or []:
            cols.setdefault(p["phase_name"], []).append({k: r[k] for k in ("id", "name", "mitre", "used", "by", "rules")})
    order = sorted(cols, key=lambda t: TACTICS.index(t) if t in TACTICS else 99)
    return {"chosen": chosen, "groups": await S["db"].q("SELECT id,name FROM stix_objects WHERE type='intrusion-set' ORDER BY name"), "tactics": [{"name": t, "techniques": cols[t]} for t in order]}


@app.get("/api/attack/layer", dependencies=[Depends(lite)])
async def layer(groups: str = ""):
    chosen, rows = await matrix(groups)
    top = max([r["used"] for r in rows] or [1]) or 1
    return Response(json.dumps({"name": ", ".join(c["name"] for c in chosen) or "All groups", "versions": {"layer": "4.5", "navigator": "4.9.1"}, "domain": "enterprise-attack",
        "techniques": [{"techniqueID": r["mitre"], "score": r["used"], "comment": f"{r['rules']} Sigma rules"} for r in rows if r["used"]],
        "gradient": {"colors": ["#ffffff", "#0b6478"], "minValue": 0, "maxValue": top}}), media_type="application/json", headers={"Content-Disposition": "attachment; filename=attack-layer.json"})


@app.get("/api/detections", dependencies=[Depends(lite)])
async def detections(q: str = "", level: str = "", groups: str = "", page: int = 0):
    w, a = ["true"], []
    if q.strip():
        like = "%" + re.sub(r"([\\%_])", r"\\\1", q.strip()) + "%"
        w.append("(title ILIKE %s OR description ILIKE %s OR logsource ILIKE %s OR %s=ANY(techniques) OR %s=ANY(cves))"); a += [like, like, like, q.strip().upper(), q.strip().upper()]
    if level:
        w.append("level=%s"); a.append(level)
    if groups:
        w.append("techniques && ARRAY(SELECT DISTINCT o.data->>'x_mitre_id' FROM edges e JOIN stix_objects o ON o.id=e.target AND o.type='attack-pattern' WHERE e.source=ANY(%s))"); a.append(groups.split(",")[:12])
    db, w = S["db"], " AND ".join(w)
    return {"total": (await db.q(f"SELECT count(*) n FROM detections WHERE {w}", a))[0]["n"],
            "rows": await db.q(f"SELECT id,title,level,status,left(description,220) AS description,logsource,techniques,cves FROM detections WHERE {w} ORDER BY array_position(ARRAY['critical','high','medium','low'],level),title LIMIT 50 OFFSET %s", [*a, max(0, page) * 50])}


@app.get("/api/detection", dependencies=[Depends(lite)])
async def detection(id: str):
    r = await S["db"].q("SELECT * FROM detections WHERE id=%s", (id,))
    if not r:
        raise HTTPException(404, "not found")
    return r[0]


# ---------- ransomware ----------
@app.get("/api/ransomware", dependencies=[Depends(lite)])
async def ransomware(q: str = "", days: int = 30):
    db, days, like = S["db"], max(1, min(days, 365)), "%" + re.sub(r"([\\%_])", r"\\\1", q.strip()) + "%"
    w = "discovered>=now()-make_interval(days=>%s) AND (name ILIKE %s OR grp ILIKE %s OR country ILIKE %s OR sector ILIKE %s OR website ILIKE %s)"
    a = [days, *[like] * 5]
    top = lambda col: db.q(f"SELECT {col} AS name,count(*) AS n FROM victims WHERE {w} AND {col}<>'' GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 8", a)
    return {"key": bool(os.getenv("RANSOMWARE_LIVE_KEY")), "total": (await db.q(f"SELECT count(*) n FROM victims WHERE {w}", a))[0]["n"],
            "rows": await db.q(f"SELECT * FROM victims WHERE {w} ORDER BY discovered DESC LIMIT 200", a), "groups": await top("grp"), "countries": await top("country"), "sectors": await top("sector")}


# ---------- cases ----------
CASE = ("title", "status", "priority", "tlp", "assignee", "summary")


@app.get("/api/cases")
async def cases(state: str = "", _=Depends(viewer)):
    return {"rows": await S["db"].q("SELECT c.*,(SELECT count(*) FROM case_objects WHERE case_id=c.id) AS objects,(SELECT count(*) FROM case_notes WHERE case_id=c.id) AS notes FROM cases c "
                                    f"WHERE status{'=' if state == 'closed' else '<>'}'closed' ORDER BY array_position(ARRAY['critical','high','medium','low'],priority),updated_at DESC LIMIT 300"),
            "users": [r["username"] for r in await S["db"].q("SELECT username FROM users WHERE active AND role<>'viewer' ORDER BY 1")]}


@app.get("/api/case")
async def case(id: int, _=Depends(viewer)):
    db = S["db"]
    c = await db.q("SELECT * FROM cases WHERE id=%s", (id,))
    if not c:
        raise HTTPException(404, "not found")
    return {**c[0], "notes": await db.q("SELECT * FROM case_notes WHERE case_id=%s ORDER BY id", (id,)), "alerts": await db.q("SELECT id,severity,title,detail,created_at FROM alerts WHERE case_id=%s ORDER BY id", (id,)),
            "objects": await db.q("SELECT o.id,o.type,o.name,x.added_by,x.added_at FROM case_objects x JOIN stix_objects o ON o.id=x.object_id WHERE x.case_id=%s ORDER BY x.added_at", (id,)),
            "users": [r["username"] for r in await db.q("SELECT username FROM users WHERE active AND role<>'viewer' ORDER BY 1")]}


@app.post("/api/case")
async def save_case(b: dict = Body(), u=Depends(analyst)):
    """Create a case (no id) or change one. Can attach an object, an alert or a note in the same call."""
    db, i, who = S["db"], b.get("id"), u["username"]
    if not i:
        i = (await db.q("INSERT INTO cases(title,created_by,assignee) VALUES (%s,%s,%s) RETURNING id", (text(b, "title"), who, who)))[0]["id"]
        await db.audit(who, "opened case", f"#{i} {b['title']}")
    elif not await db.q("SELECT 1 FROM cases WHERE id=%s", (int(i),)):
        raise HTTPException(404, "not found")
    ch = {k: str(b[k]).strip()[:20000 if k == "summary" else 300] for k in CASE if k in b}
    allowed = {"status": ("open", "investigating", "waiting", "closed"), "priority": ("low", "medium", "high", "critical"), "tlp": ("clear", "green", "amber", "amber+strict", "red")}
    if any(ch.get(k, v[0]) not in v for k, v in allowed.items()) or ch.get("title") == "":
        raise HTTPException(400, "That value is not allowed.")
    if ch:
        await db.q(f"UPDATE cases SET {','.join(k + '=%s' for k in ch)},closed_at=CASE WHEN %s='closed' THEN now() WHEN %s<>'' THEN NULL ELSE closed_at END WHERE id=%s", (*ch.values(), ch.get("status", ""), ch.get("status", ""), i))
        if b.get("id"):
            await db.audit(who, "changed case", f"#{i} {', '.join(ch)}")
    if b.get("object"):
        await db.q("INSERT INTO case_objects(case_id,object_id,added_by) SELECT %s,id,%s FROM stix_objects WHERE id=%s ON CONFLICT DO NOTHING", (i, who, str(b["object"])))
    if b.get("remove"):
        await db.q("DELETE FROM case_objects WHERE case_id=%s AND object_id=%s", (i, str(b["remove"])))
    if b.get("alert"):
        await db.q("UPDATE alerts SET case_id=%s,acked_at=coalesce(acked_at,now()),acked_by=coalesce(acked_by,%s) WHERE id=%s", (i, who, int(b["alert"])))
    if str(b.get("note") or "").strip():
        await db.q("INSERT INTO case_notes(case_id,author,body) VALUES (%s,%s,%s)", (i, who, text(b, "note", 20000)))
    await db.q("UPDATE cases SET updated_at=now() WHERE id=%s", (i,))
    return {"id": i}


# ---------- brief ----------
@app.get("/api/brief", dependencies=[Depends(lite)])
async def get_brief(days: int = 1):
    return await brief(S["db"], days)


@app.get("/api/brief.md", dependencies=[Depends(lite)])
async def brief_md(days: int = 1):
    return Response(brief_text(await brief(S["db"], days)), media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": f"attachment; filename=brief-{time.strftime('%Y%m%d')}.md"})


# ---------- settings ----------
@app.get("/api/settings")
async def settings(u=Depends(viewer)):
    q, d = S["db"].q, {}
    d["stack"] = await q("SELECT s.*,(SELECT count(*) FROM stack_hits h WHERE h.stack_id=s.id) AS hits,(SELECT count(*) FROM stack_hits h JOIN vuln v ON v.id=h.object_id WHERE h.stack_id=s.id AND v.priority>=45) AS urgent FROM stack s ORDER BY vendor,product")
    d["watch"] = await q("SELECT * FROM watch ORDER BY kind,term")
    d["assets"] = await q("SELECT * FROM assets ORDER BY domain")
    if u["role"] == "admin":
        d["users"] = await q("SELECT id,username,role,active,last_login,totp IS NOT NULL AS two_step FROM users ORDER BY username")
        d["tokens"] = await q("SELECT id,name,created_by,created_at,last_used FROM api_tokens WHERE revoked_at IS NULL ORDER BY id")
        d["audit"] = await q("SELECT at,actor,action,detail FROM audit ORDER BY id DESC LIMIT 200")
        d["collections"] = [{"id": k, "title": v[0]} for k, v in COLLECTIONS.items()]
    return d


@app.post("/api/settings/stack")
async def set_stack(b: dict = Body(), u=Depends(analyst)):
    """Lines of 'vendor, product, version'. Matching runs straight away; full CVE history follows from NVD."""
    db, rows = S["db"], []
    if b.get("remove"):
        await db.q("DELETE FROM stack WHERE id=%s", (int(b["remove"]),))
        await db.audit(u["username"], "removed product", b["remove"])
        return {"ok": True}
    for r in csv.reader(io.StringIO(text(b, "lines", 100_000))):
        c = [x.strip()[:120] for x in r]
        if len(c) >= 2 and c[0] and c[1] and (c[0].lower(), c[1].lower()) != ("vendor", "product"):
            rows.append((c[0], c[1], c[2] if len(c) > 2 else "", c[3] if len(c) > 3 else "", u["username"]))
    if not rows:
        raise HTTPException(400, "Write one product per line, like: Fortinet, FortiOS, 7.4.3")
    await db.many("INSERT INTO stack(vendor,product,version,note,added_by) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", rows[:2000])
    await db.q("INSERT INTO run_requests(connector) VALUES ('stack_cves') ON CONFLICT DO NOTHING")
    await db.audit(u["username"], "added products", f"{len(rows)}: " + "; ".join(" ".join(r[:3]).strip() for r in rows[:8]))
    await match_stack(db)
    return {"added": len(rows)}


@app.post("/api/settings/watch")
async def set_watch(b: dict = Body(), u=Depends(analyst)):
    db = S["db"]
    if b.get("remove"):
        await db.q("DELETE FROM watch WHERE id=%s", (int(b["remove"]),))
    else:
        if b.get("kind") not in ("keyword", "country", "sector"):
            raise HTTPException(400, "unknown kind")
        term = text(b, "term", 100)
        if b["kind"] == "country" and not re.fullmatch(r"[A-Za-z]{2}", term):
            raise HTTPException(400, "Use the two-letter country code, like LY.")
        if len(term) < 2:
            raise HTTPException(400, "Use at least two characters.")
        await db.q("INSERT INTO watch(kind,term,added_by) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (b["kind"], term, u["username"]))
    await db.audit(u["username"], "changed watchlist", b.get("term") or b.get("remove"))
    return {"ok": True}


@app.post("/api/settings/asset")
async def set_asset(b: dict = Body(), u=Depends(admin)):
    db = S["db"]
    if b.get("remove"):
        await db.q("DELETE FROM assets WHERE domain=%s", (str(b["remove"]),))
        await db.q("DELETE FROM lookalikes WHERE asset=%s", (str(b["remove"]),))
        await db.audit(u["username"], "removed domain", b["remove"])
        return {"ok": True}
    d = text(b, "domain", 253).lower().rstrip(".")
    if not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}", d):
        raise HTTPException(400, "Enter a domain like example.com.")
    note = text(b, "authorization", 500)
    if len(note) < 8:
        raise HTTPException(400, "Say why you may monitor this domain, for example: company domain, approved by the IT manager.")
    await db.q("INSERT INTO assets VALUES (%s,%s,%s) ON CONFLICT (domain) DO UPDATE SET authorization_note=excluded.authorization_note", (d, note, u["username"]))
    for c in ("lookalikes", "crtsh", "surface", "leakix", "github_code", "hibp"):
        await db.q("INSERT INTO run_requests(connector) VALUES (%s) ON CONFLICT DO NOTHING", (c,))
    await db.audit(u["username"], "added domain", f"{d}: {note}")
    return {"ok": True}


@app.post("/api/settings/user")
async def set_user(b: dict = Body(), u=Depends(admin)):
    db = S["db"]
    role = b.get("role")
    if role is not None and role not in auth.ROLES:
        raise HTTPException(400, "unknown role")
    if not b.get("id"):
        name, pw = text(b, "username", 40).lower(), str(b.get("password", "")).strip()
        auth.valid_new(name, pw)
        if await db.q("SELECT 1 FROM users WHERE username=%s", (name,)):
            raise HTTPException(400, "That username is taken.")
        await db.q("INSERT INTO users(username,pw,role) VALUES (%s,%s,%s)", (name, await auth.slow(auth.hash_pw, pw), role or "analyst"))
        await db.audit(u["username"], "added user", f"{name} ({role or 'analyst'})")
        return {"ok": True}
    i = int(b["id"])
    if i == u["id"]:
        raise HTTPException(400, "You cannot change your own role or switch yourself off.")
    if role:
        await db.q("UPDATE users SET role=%s WHERE id=%s", (role, i))
    if "active" in b:
        await db.q("UPDATE users SET active=%s WHERE id=%s", (bool(b["active"]), i))
    if b.get("password"):
        auth.valid_new("ok", str(b["password"]).strip())
        await db.q("UPDATE users SET pw=%s WHERE id=%s", (await auth.slow(auth.hash_pw, str(b["password"]).strip()), i))
    if b.get("reset_two_step"):
        await db.q("UPDATE users SET totp=NULL,totp_new=NULL WHERE id=%s", (i,))
    await db.q("DELETE FROM sessions WHERE user_id=%s", (i,))
    await db.audit(u["username"], "changed user", f"{i}: " + ", ".join(k for k in ("role", "active", "password", "reset_two_step") if k in b))
    return {"ok": True}


@app.post("/api/settings/token")
async def set_token(b: dict = Body(), u=Depends(admin)):
    db = S["db"]
    if b.get("revoke"):
        await db.q("UPDATE api_tokens SET revoked_at=now() WHERE id=%s", (int(b["revoke"]),))
        await db.audit(u["username"], "revoked API token", b["revoke"])
        return {"ok": True}
    name, tok = text(b, "name", 80), "cti_" + auth.secrets.token_urlsafe(32)
    await db.q("INSERT INTO api_tokens(name,hash,created_by) VALUES (%s,%s,%s)", (name, auth.digest(tok), u["username"]))
    await db.audit(u["username"], "created API token", name)
    return {"token": tok}


@app.get("/api/graph", dependencies=[Depends(lite)])
async def graph(id: str, limit: int = 40):
    db, limit = S["db"], max(5, min(limit, 80))
    # Take turns between types, so 90 techniques do not hide the 3 malware families.
    near = await db.q("SELECT * FROM (SELECT o.id,o.type,o.name,row_number() OVER (PARTITION BY o.type ORDER BY o.event_date DESC NULLS LAST,o.name) rn,count(*) OVER () total "
                      "FROM (SELECT DISTINCT CASE WHEN source=%s THEN target ELSE source END AS id FROM edges WHERE source=%s OR target=%s) n JOIN stix_objects o USING (id) WHERE o.id<>%s) x "
                      "ORDER BY rn,type LIMIT %s", (id, id, id, id, limit))
    root = await db.q("SELECT id,type,name FROM stix_objects WHERE id=%s", (id,))
    if not root:
        raise HTTPException(404, "not found")
    nodes = root + [{k: r[k] for k in ("id", "type", "name")} for r in near]
    ids = [n["id"] for n in nodes]
    return {"nodes": nodes, "total": near[0]["total"] if near else 0,
            "edges": await db.q("SELECT source,target,type FROM edges WHERE source=ANY(%s) AND target=ANY(%s)", (ids, ids))}


@app.get("/api/timeline", dependencies=[Depends(lite)])
async def timeline(days: int = 30):
    days = max(1, min(days, 365))
    return await S["db"].q(
        f"SELECT * FROM (SELECT {CARD},CASE WHEN data ? 'x_cti_kev_added' AND data->>'x_cti_kev_added'>=to_char(now()-make_interval(days=>%s),'YYYY-MM-DD') "
        "THEN data->>'x_cti_kev_added' ELSE event_date::text END AS day FROM stix_objects WHERE type='report' OR data ? 'x_cti_kev_added') t "
        "WHERE day>=to_char(now()-make_interval(days=>%s),'YYYY-MM-DD') AND day<=to_char(now()+interval '1 day','YYYY-MM-DD') ORDER BY day DESC,type,name LIMIT 500", (days, days))


# ---------- export ----------
MISP = {"ipv4-addr:value": ("ip-dst", "Network activity"), "domain-name:value": ("domain", "Network activity"), "url:value": ("url", "Network activity"),
        "file:hashes.MD5": ("md5", "Payload delivery"), "file:hashes.'SHA-1'": ("sha1", "Payload delivery"), "file:hashes.'SHA-256'": ("sha256", "Payload delivery")}


def to_misp(objs):
    attrs = []
    for o in objs:
        if o["type"] == "indicator" and (m := re.match(r"\[([^=]+?) = ", o["pattern"])) and m[1] in MISP:
            t, cat = MISP[m[1]]
            attrs.append({"type": t, "category": cat, "value": o["name"], "to_ids": o.get("confidence", 0) >= 60, "comment": o.get("description", "")[:200]})
        elif o["type"] == "vulnerability":
            attrs.append({"type": "vulnerability", "category": "External analysis", "value": o["name"], "to_ids": False, "comment": "CISA KEV" if o.get("x_opencti_cisa_kev") else ""})
    for a in attrs:
        a["uuid"] = str(uuid.uuid4())
    return {"Event": {"uuid": str(uuid.uuid4()), "info": "CTI stack export", "date": time.strftime("%Y-%m-%d"), "threat_level_id": "2", "analysis": "1", "distribution": "0", "Attribute": attrs}}


def safe_cell(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in "=+-@\t\r" else v          # spreadsheet formula injection


@app.get("/api/export/{fmt}", dependencies=[Depends(lite)])
async def export(fmt: str, q: str = "", type: str = "", kev: int = 0, ransomware: int = 0, cvss: float = 0):
    w, a = filters(q, type, kev, ransomware, cvss)
    db = S["db"]
    objs = [r["data"] for r in await db.q(f"SELECT data FROM stix_objects WHERE {w} ORDER BY event_date DESC NULLS LAST LIMIT 20000", a)]
    name, media = {"stix": ("json", "application/json"), "misp": ("json", "application/json"), "csv": ("csv", "text/csv")}.get(fmt) or (None, None)
    if not name:
        raise HTTPException(404)
    if fmt == "stix":
        ids = [o["id"] for o in objs]
        # Bring relationships between exported objects, and whatever exported reports point to.
        rel = await db.q("SELECT data FROM stix_objects WHERE type='relationship' AND data->>'source_ref'=ANY(%s) AND data->>'target_ref'=ANY(%s)", (ids, ids))
        refs = list({r for o in objs for r in [*o.get("object_refs", []), *filter(None, [o.get("created_by_ref")])]} - set(ids))
        ref = await db.q("SELECT data FROM stix_objects WHERE id=ANY(%s)", (refs,))
        body = json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs + [r["data"] for r in rel + ref]})
    elif fmt == "misp":
        body = json.dumps(to_misp(objs))
    else:
        f = io.StringIO()
        c = csv.writer(f)
        c.writerow(["type", "name", "cvss", "cisa_kev", "kev_added", "ransomware", "confidence", "labels", "description"])
        for o in objs:
            c.writerow(map(safe_cell, [o["type"], o.get("name", ""), o.get("x_opencti_cvss_base_score", o.get("x_opencti_cvss_v4_base_score")), o.get("x_opencti_cisa_kev", False),
                                       o.get("x_cti_kev_added"), o.get("x_cti_ransomware", False), o.get("confidence"), "; ".join(o.get("labels", [])), (o.get("description") or "")[:500]]))
        body = f.getvalue()
    return Response(body, media_type=media, headers={"Content-Disposition": f"attachment; filename=cti-{fmt}-{time.strftime('%Y%m%d')}.{name}"})


@app.get("/")
async def index():
    return FileResponse(WEB / "index.html", headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=WEB), name="static")
