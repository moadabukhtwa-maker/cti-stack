"""Hacked server checks: the collection scripts, the upload, the stored result and the report. Also the warning letter for one CVE.

Only the findings are stored. The evidence itself is read once and dropped.
"""
import asyncio, json, re
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import Response

from . import worker
from .auth import S, need
from .cert import team
from .common import load_config
from .hostcheck import FIX, VERDICT, letter, say
from .mailcheck import warning as mail_warning
from .names import owner_of

api = APIRouter(prefix="/api")
viewer, analyst = need("viewer"), need("analyst")
HERE = Path(__file__).parent / "collect"
LOCK, MAIL = asyncio.Lock(), asyncio.Semaphore(2)
TLP = ("clear", "green", "amber", "amber+strict", "red")


def ref(i):
    return f"HOST-{i:05d}"


@api.get("/check/script")
async def script(os: str, u=Depends(analyst)):
    name = {"linux": ("linux.sh", "server-check-linux.sh"), "windows": ("windows.ps1", "server-check-windows.ps1")}.get(os)
    if not name:
        raise HTTPException(404, "not found")
    raw = (HERE / name[0]).read_bytes().replace(b"\r\n", b"\n")
    return Response(raw if os == "linux" else raw.replace(b"\n", b"\r\n"), media_type="text/plain", headers={"Content-Disposition": f"attachment; filename={name[1]}"})


@api.get("/checks")
async def checks(_=Depends(viewer)):
    rows = await S["db"].q("SELECT i.id,i.name,i.at,i.by,i.status,i.case_id,o.name AS org,i.data->>'verdict' AS verdict,i.data->'host'->>'host' AS host,"
                           "(SELECT count(*) FROM jsonb_array_elements(i.data->'findings') f WHERE f->>'level'='high') AS high FROM incidents i LEFT JOIN orgs o ON o.id=i.org_id ORDER BY i.id DESC LIMIT 200")
    return [{**r, "ref": ref(r["id"])} for r in rows]


async def known(names):
    """{value: score} for what our intelligence calls malicious and nobody marked as a mistake."""
    return {x["name"]: x["score"] for x in await S["db"].q("SELECT name,ioc_score(data,event_date) AS score FROM stix_objects o WHERE type='indicator' AND name=ANY(%s) AND ioc_score(data,event_date)>=30 "
                                                           "AND NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.object_id=o.id AND v.verdict='false_positive')", (names,))} if names else {}


async def org_id(v):
    if not re.fullmatch(r"\d{0,9}", str(v or "")):
        raise HTTPException(400, "That organisation is not in the register.")
    org = int(v or 0) or None
    if org and not await S["db"].q("SELECT 1 FROM orgs WHERE id=%s", (org,)):
        raise HTTPException(400, "That organisation is not in the register.")
    return org


@api.post("/checks")
async def run(request: Request, u=Depends(analyst)):
    """Body: one line of JSON (name, org) and then the raw file. The file goes straight to the worker and is never written to disk."""
    if LOCK.locked():
        raise HTTPException(429, "Another server is being checked. Try again when it is done.")
    db = S["db"]
    async with LOCK:
        body, head = request.stream(), b""
        async for c in body:
            head += c
            if b"\n" in head or len(head) > 10_000:
                break
        line, _, first = head.partition(b"\n")
        try:
            meta = json.loads(line)
            assert isinstance(meta, dict)
        except (ValueError, AssertionError):
            raise HTTPException(400, "bad request")
        org, size = await org_id(meta.get("org")), 0

        async def chunks():
            nonlocal size
            size = len(first)
            yield first
            async for c in body:
                size += len(c)
                yield c

        async def answer(names):
            return {"known": await known(names)}
        try:
            out = await worker.run("host", chunks(), answer)
        except ValueError as e:
            raise HTTPException(400, f"Could not read this file. {e}")
        name = re.sub(r"[\x00-\x1f]", "", str(meta.get("name") or "file"))[:200]
        out["file"], out["bytes"] = name, size
        # The same attacker on another server we checked is one campaign.
        top = [a["ip"] for a in out["attackers"] if a["did"]][:100]
        i = (await db.q("INSERT INTO incidents(name,org_id,by,data,attackers) VALUES (%s,%s,%s,%s::jsonb,%s) RETURNING id", (name, org, u["username"], json.dumps(out).replace("\\u0000", ""), top)))[0]["id"]
        await db.audit(u["username"], "checked a server", f"{ref(i)} {name}: {out['verdict']}, {len(out['findings'])} findings")
        return {"id": i}


@api.post("/mail")
async def check_mail(request: Request, u=Depends(analyst)):
    """Body: the raw .eml or .msg file, or the pasted source of a message. Nothing of it is stored."""
    db = S["db"]

    async def chunks():
        n = 0
        async for c in request.stream():
            n += len(c)
            if n > 40_000_000:
                raise HTTPException(413, "That email is over 40 MB.")
            yield c

    async def answer(names):
        owned = {r["domain"]: r["name"] for r in await db.q("SELECT d.domain,o.name FROM org_domains d JOIN orgs o ON o.id=d.org_id WHERE o.active")}
        try:
            conf = load_config()
        except OSError:
            conf = {}
        for d in await db.domains(conf):
            owned.setdefault(d, "your own domain")
        return {"owned": owned, "known": await known(names)}
    async with MAIL:
        try:
            r = await worker.run("mail", chunks(), answer)
        except ValueError as e:
            raise HTTPException(400, f"Could not read this email. {e}")
    who = await team(db)
    r["text"] = {k: mail_warning(r, who, k) for k in ("ar", "en")}
    await db.audit(u["username"], "checked an email", f"{r['verdict']}, {len(r['findings'])} findings")
    return r


async def one(i):
    r = await S["db"].q("SELECT i.*,o.name AS org,o.name_ar AS org_ar,o.contact,o.email,o.phone FROM incidents i LEFT JOIN orgs o ON o.id=i.org_id WHERE i.id=%s", (i,))
    if not r:
        raise HTTPException(404, "not found")
    return r[0]


@api.get("/check")
async def check(id: int, _=Depends(analyst)):
    db, r = S["db"], await one(id)
    d, who = r["data"], await team(db)
    org = {"name": r["org"] or "", "name_ar": r["org_ar"] or ""}
    same = await db.q("SELECT i.id,i.data->'host'->>'host' AS host,i.name,o.name AS org,ARRAY(SELECT unnest(i.attackers) INTERSECT SELECT unnest(%s::text[])) AS ips FROM incidents i LEFT JOIN orgs o ON o.id=i.org_id "
                      "WHERE i.id<>%s AND i.attackers && %s::text[] ORDER BY i.id DESC LIMIT 20", (r["attackers"], id, r["attackers"]))
    for f in (*d["findings"], *d["path"]):
        f["say"] = say(f)
    return {"id": id, "ref": ref(id), "name": r["name"], "at": r["at"], "by": r["by"], "org_id": r["org_id"], "org": r["org"], "contact": ", ".join(x for x in (r["contact"], r["email"], r["phone"]) if x), "status": r["status"],
            "tlp": r["tlp"], "case_id": r["case_id"], **d, "verdict_text": VERDICT[d["verdict"]][0], "fix": [FIX[k][0] for k in d["fixes"]], "same": [{**x, "ref": ref(x["id"])} for x in same],
            "text": {k: r["text_" + k] or letter(d, ref(id), org, who, r["tlp"], k) for k in ("ar", "en")}}


@api.post("/check")
async def change(b: dict = Body(), u=Depends(analyst)):
    db, i = S["db"], int(b.get("id") or 0)
    r = await one(i)
    if b.get("remove"):
        if u["role"] != "admin":
            raise HTTPException(403, "This needs the admin role.")
        await db.q("DELETE FROM incidents WHERE id=%s", (i,))
        await db.audit(u["username"], "removed a server check", ref(i))
        return {"ok": True}
    if r["status"] != "open" and any(k in b for k in ("org", "text_ar", "text_en", "tlp")):
        raise HTTPException(400, "This was already reported. Set it back to Open to change it.")
    if "org" in b:
        # The saved wording names the old organisation, so it goes too.
        await db.q("UPDATE incidents SET org_id=%s,text_ar=NULL,text_en=NULL WHERE id=%s", (await org_id(b["org"]), i))
    if "tlp" in b:
        if b["tlp"] not in TLP:
            raise HTTPException(400, "unknown sharing level")
        await db.q("UPDATE incidents SET tlp=%s WHERE id=%s", (b["tlp"], i))
    if "status" in b:
        if b["status"] not in ("open", "reported", "fixed"):
            raise HTTPException(400, "unknown state")
        if b["status"] == "reported":            # keep what was really sent
            t = (await check(i))["text"]
            await db.q("UPDATE incidents SET text_ar=%s,text_en=%s WHERE id=%s", (t["ar"], t["en"], i))
        await db.q("UPDATE incidents SET status=%s WHERE id=%s", (b["status"], i))
    for k in ("ar", "en"):
        if f"text_{k}" in b:
            await db.q(f"UPDATE incidents SET text_{k}=%s WHERE id=%s", (str(b[f"text_{k}"]).strip()[:30000] or None, i))
    if b.get("case") and not r["case_id"]:
        d = r["data"]
        body = "\n".join([f"{ref(i)}, file {r['name']}", VERDICT[d["verdict"]][0], "", "What most likely happened:", *(f"- {say(f)}" for f in d["path"][:15]), "", "To do:", *(f"- {FIX[k][0]}" for k in d["fixes"])])
        c = (await db.q("INSERT INTO cases(title,priority,tlp,summary,created_by) VALUES (%s,%s,%s,%s,%s) RETURNING id", (f"Server check: {d['host'].get('host') or r['name']}"[:200], "critical" if d["verdict"] == "broken" else "high", r["tlp"], body[:20000], u["username"])))[0]["id"]
        for x in await db.q("SELECT id FROM stix_objects WHERE type='indicator' AND name=ANY(%s) LIMIT 50", (r["attackers"],)):
            await db.q("INSERT INTO case_objects(case_id,object_id,added_by) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (c, x["id"], u["username"]))
        await db.q("UPDATE incidents SET case_id=%s WHERE id=%s", (c, i))
        return {"case": c}
    await db.audit(u["username"], "changed a server check", f"{ref(i)}: {', '.join(k for k in b if k != 'id')[:200]}")
    return {"ok": True}


# ---------- a warning about one CVE ----------
@api.get("/warning")
async def warning(cve: str, _=Depends(analyst)):
    """Who runs something that this CVE affects, and a letter to warn them. Based on what Shodan and LeakIX already saw; nothing is scanned."""
    cve, db = cve.strip().upper(), S["db"]
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        raise HTTPException(400, "Write a CVE number like CVE-2026-12345.")
    v = await db.q("SELECT v.*,o.data->>'description' AS description FROM vuln v JOIN stix_objects o ON o.id=v.id WHERE v.cve=%s", (cve,))
    v = v[0] if v else None
    owners = {x["domain"]: x["org_id"] for x in await db.q("SELECT domain,org_id FROM org_domains")}
    names = {x["id"]: x for x in await db.q("SELECT id,name,name_ar,contact,email,phone FROM orgs WHERE active")}
    hosts = {}
    for x in await db.q("SELECT DISTINCT host,ip,port,what FROM surface WHERE %s=ANY(cves) AND last_seen>now()-interval '30 days'", (cve,)):
        if (o := owner_of(x["host"], owners)) in names:
            hosts.setdefault(o, []).append(x)
    who = await team(db)
    title, used = (v or {}).get("title") or "", bool(v and v["kev"])
    links = f"https://nvd.nist.gov/vuln/detail/{cve}"
    sign = lambda k: [who.get(k) or ("[اسم الفريق]" if k == "name_ar" else "[Team name]"), *(who.get(x) for x in ("email", "phone") if who.get(x))]
    en = [f"Subject: Warning about {cve}" + (", already used in attacks" if used else ""), "Sharing level: TLP:GREEN", "", "Hello,", "",
          f"A weakness known as {cve} affects a product that you may be using. We ask you to check it and fix it.", "", "What it is:", f"- {title or 'See the link below'}"]
    en += [f"- Severity: {v['cvss']:.1f} out of 10"] if v and v["cvss"] is not None else []
    en += ["- Attackers are already using it (CISA list of exploited weaknesses)"] if used else []
    en += ["- Ransomware groups have used it"] if v and v["ransomware"] else []
    en += ["- Attack code is public"] if v and v["exploits"] else []
    en += ["", "What we ask you to do:", "1. Check whether you run this product, and which version.", "2. Install the vendor's update. If you cannot do it now, take the system off the internet or allow only your own addresses.",
           "3. Look in the logs for signs that it was already used." if used else "3. Check the logs for unusual activity since the weakness became public.", "4. Tell us what you found.", "", f"More: {links}", "", "Contact:", *sign("name")]
    ar = [f"الموضوع: تحذير من الثغرة {cve}" + ("، وهي مستغلة في هجمات فعلية" if used else ""), "درجة المشاركة: TLP:GREEN", "", "السلام عليكم،", "",
          f"توجد ثغرة تحمل الرقم {cve} في منتج قد يكون مستخدمًا لديكم. نرجو التحقق منها ومعالجتها.", "", "ما هي:", f"- {title or 'التفاصيل في الرابط أدناه'}"]
    ar += [f"- الخطورة: {v['cvss']:.1f} من 10"] if v and v["cvss"] is not None else []
    ar += ["- يستغلها المهاجمون فعلًا (قائمة CISA للثغرات المستغلة)"] if used else []
    ar += ["- استخدمتها مجموعات الفدية"] if v and v["ransomware"] else []
    ar += ["- كود الهجوم منشور للعامة"] if v and v["exploits"] else []
    ar += ["", "المطلوب منكم:", "1. تحققوا هل تستخدمون هذا المنتج وما إصداره.", "2. ثبّتوا تحديث الشركة المنتجة. إذا تعذر ذلك الآن فافصلوا النظام عن الإنترنت أو اقصروا الوصول على عناوينكم.",
           "3. ابحثوا في السجلات عن علامات استغلال سابق." if used else "3. راجعوا السجلات بحثًا عن نشاط غير معتاد منذ نشر الثغرة.", "4. أبلغونا بما وجدتموه.", "", f"للمزيد: {links}", "", "للتواصل:", *sign("name_ar")]
    return {"cve": cve, "known": bool(v), "title": title, "cvss": v and v["cvss"], "epss": v and v["epss"], "kev": used, "orgs": [{**names[o], "hosts": sorted({x["host"] + (f":{x['port']}" if x["port"] else "") for x in h})[:20]} for o, h in hosts.items()], "text": {"en": "\n".join(en), "ar": "\n".join(ar)}}
