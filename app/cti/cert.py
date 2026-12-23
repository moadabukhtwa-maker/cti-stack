"""The national CERT side: the organisations we protect, one notice per organisation for each leak, and the follow-up until it is fixed.

Nothing is ever sent from here. A notice is a draft that a person reads, sends in their own way, and marks as sent.
"""
import csv, io, re, time
from collections import Counter
from datetime import date, timedelta

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi.responses import Response

from .auth import S, need
from .common import Alert, in_scope

api = APIRouter(prefix="/api")
viewer, analyst, admin = need("viewer"), need("analyst"), need("admin")
SECTORS = ("Government", "Education", "Health", "Finance", "Telecom", "Energy", "Transport", "Security and defence", "Media", "Private company", "Other")
STATUS = ("draft", "sent", "confirmed", "fixed", "cancelled")
DAYS = {3: 3, 2: 7, 1: 14}                    # days to answer, by importance
PUBLIC = {"gov.ly", "edu.ly", "com.ly", "org.ly", "net.ly", "med.ly", "sch.ly", "plc.ly", "id.ly"}
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
HEADER = {"name", "organisation", "organization", "الجهة", "الاسم", "اسم الجهة"}


def owner_of(host, owners):
    """The organisation with the most specific registered domain that holds this host. owners = {domain: org id}"""
    host = (host or "").lower().strip(".")
    while "." in host:
        if host in owners:
            return owners[host]
        host = host.partition(".")[2]
    return None


def split(accounts, owners):
    """{org id: [account]}: an account goes to the owner of the website and to the owner of its mail domain, if they differ."""
    out = {}
    for a in accounts:
        ids = {owner_of(s, owners): "site" for s in a["sites"]}
        if "@" in a["email"]:
            ids[owner_of(a["email"].rsplit("@", 1)[1], owners)] = "staff"
        for i, why in ids.items():
            if i is not None:
                out.setdefault(i, []).append({**a, "why": why})
    return out


async def prepare(store, r, by):
    """One draft per organisation that has accounts we have not told it about, or that came back after being fixed."""
    owners = {x["domain"]: x["org_id"] for x in await store.q("SELECT domain,org_id FROM org_domains")}
    names = {x["id"]: x for x in await store.q("SELECT id,name,importance,email FROM orgs WHERE active")}
    done = []
    for org, accounts in split(r["ours"], owners).items():
        if org not in names:
            continue
        told = {x["account"]: x["fixed"] for x in await store.q(
            "SELECT a.account,bool_and(n.status='fixed') AS fixed FROM notice_accounts a JOIN notices n ON n.id=a.notice_id WHERE n.org_id=%s AND n.sha256<>%s AND n.status<>'cancelled' GROUP BY 1", (org, r["sha256"]))}
        fresh = [a for a in accounts if a["email"] not in told or told[a["email"]]]
        row = {"org": org, "name": names[org]["name"], "accounts": len(accounts), "new": sum(a["email"] not in told for a in fresh), "back": sum(a["email"] in told for a in fresh), "notice": None,
               "readable": sum(a["passwords"] > 0 for a in accounts), "contact": bool(names[org]["email"])}
        if fresh:
            n = await store.q("INSERT INTO notices(org_id,file_name,sha256,created_by,sources) VALUES (%s,%s,%s,%s,%s) ON CONFLICT (org_id,sha256) DO UPDATE SET updated_at=now() RETURNING id,status", (org, r["name"], r["sha256"], by, r["sources"]))
            row["notice"], row["status"] = n[0]["id"], n[0]["status"]
            if n[0]["status"] == "draft":
                await store.q("DELETE FROM notice_accounts WHERE notice_id=%s", (n[0]["id"],))
                await store.many("INSERT INTO notice_accounts(notice_id,account,why,readable,weak,sites,files,privileged,back) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                                 [(n[0]["id"], a["email"], a["why"], a["passwords"] > 0, a["weak"], a["sites"], a["sources"], a["admin"], a["email"] in told) for a in fresh])
        done.append(row)
    return sorted(done, key=lambda x: (-names[x["org"]]["importance"], -x["new"], -x["accounts"]))


def unregistered(accounts, owners, skip):
    """Organisations seen in the file that nobody has registered yet."""
    c = Counter(d for a in accounts if "@" in a["email"] and (d := a["email"].rsplit("@", 1)[1]) not in skip and owner_of(d, owners) is None)
    c.update(s for a in accounts for s in a["sites"][:1] if owner_of(s, owners) is None and s not in skip)
    return c.most_common(40)


async def overdue(store):
    """Raises one alert when an organisation has not fixed a notice by its date."""
    n = 0
    for r in await store.q("SELECT n.id,n.due,n.status,o.name,o.importance FROM notices n JOIN orgs o ON o.id=n.org_id WHERE n.status IN ('sent','confirmed') AND n.due<current_date"):
        n += await store.add_alert(Alert(f"overdue:{r['id']}:{r['due']}", "notices", {3: 80, 2: 65, 1: 50}[r["importance"]], f"Overdue: {ref(r['id'])}, {r['name']}",
                                         f"Due {r['due']}. " + ("The organisation confirmed it but has not reported a fix." if r["status"] == "confirmed" else "The organisation has not answered. Call the contact.")))
    return n


def ref(i):
    return f"LEAK-{i:05d}"


# ---------- the notice text ----------
def notice_text(n, accounts, who, lang):
    """The letter. It holds counts only: the account list is a separate file, so that it can be sent protected."""
    ar, total = lang == "ar", len(accounts)
    sites, staff = sum(a["why"] == "site" for a in accounts), sum(a["why"] == "staff" for a in accounts)
    readable, pin, adm, back = (sum(bool(x) for x in v) for v in ([a["readable"] for a in accounts], [a["weak"] == "short number" for a in accounts], [a["privileged"] for a in accounts], [a["back"] for a in accounts]))
    us = who.get("name_ar" if ar else "name") or ("[اسم الفريق]" if ar else "[Team name]")
    due = n["due"] or date.today() + timedelta(days=DAYS[n["importance"]])
    if ar:
        t = [f"الموضوع: [{ref(n['id'])}] بيانات دخول مسرّبة تخص {n['name_ar'] or n['name']}", f"درجة المشاركة: TLP:{n['tlp'].upper()}", "", f"السادة / {n['name_ar'] or n['name']}،", "",
             f"رصد {us} بيانات دخول تخص جهتكم ضمن ملفات متداولة بين مجرمي الإنترنت. نكتب إليكم لحماية الحسابات قبل إساءة استخدامها.", "", "ما وجدناه:", f"- عدد الحسابات: {total}"]
        t += [f"- حسابات على مواقعكم: {sites}"] if sites else []
        t += [f"- عناوين بريد تابعة لنطاقكم: {staff}"] if staff else []
        t += [f"- حسابات كلمة مرورها مكشوفة: {readable}"] if readable else []
        t += [f"- حسابات يبدو أنها إدارية أو مشتركة: {adm}، نرجو البدء بها"] if adm else []
        t += [f"- حسابات ظهرت من جديد بعد معالجتها سابقًا: {back}"] if back else []
        t += ["", "تبيّن هذه الملفات أن البيانات سُرقت غالبًا من أجهزة المستخدمين. لا يوجد فيها ما يثبت اختراق أنظمتكم، ولم نجرّب أي كلمة مرور.", "", "المطلوب منكم:",
              "1. تغيير كلمات مرور الحسابات المذكورة وإنهاء جلساتها المفتوحة.", "2. مراجعة سجلات الدخول لهذه الحسابات بحثًا عن أي نشاط غير معتاد.", "3. فحص أجهزة أصحاب الحسابات وتنظيفها قبل استخدام كلمة المرور الجديدة.", "4. تفعيل التحقق بخطوتين حيثما أمكن."]
        t += [f"5. منع كلمات المرور القصيرة: {pin} حسابًا يستخدم رقمًا من ست خانات أو أقل، ويمكن تخمينه بسرعة. نرجو أيضًا تحديد عدد المحاولات الخاطئة."] if pin else []
        t += ["", f"نرجو تأكيد الاستلام، وإبلاغنا بما تم قبل {due.day}/{due.month}/{due.year}. قائمة الحسابات تصلكم في ملف منفصل ومحمي.", "", "للتواصل:"]
    else:
        t = [f"Subject: [{ref(n['id'])}] Leaked logins that belong to {n['name']}", f"Sharing level: TLP:{n['tlp'].upper()}", "", f"To {n['name']},", "",
             f"{us} found logins that belong to your organisation in files shared between criminals. We are writing so that you can protect these accounts before they are misused.", "", "What we found:", f"- Accounts: {total}"]
        t += [f"- Accounts on your websites: {sites}"] if sites else []
        t += [f"- Email addresses on your domain: {staff}"] if staff else []
        t += [f"- Accounts whose password is readable: {readable}"] if readable else []
        t += [f"- Accounts that look administrative or shared: {adm}. Please start with these"] if adm else []
        t += [f"- Accounts that appeared again after an earlier fix: {back}"] if back else []
        t += ["", "The files suggest that the logins were stolen from users' own devices. Nothing in them proves that your systems were broken into. We did not try any password.", "", "What we ask you to do:",
              "1. Reset the passwords of these accounts and end their open sessions.", "2. Check the sign-in records of these accounts for unusual activity.", "3. Check and clean the owners' devices before they use the new password.", "4. Turn on two-step sign-in where you can."]
        t += [f"5. Stop accepting short passwords: {pin} accounts use a number of six digits or fewer, which can be guessed quickly. Please also limit wrong attempts."] if pin else []
        t += ["", f"Please confirm that you received this, and tell us what was done by {due}. The account list reaches you as a separate, protected file.", "", "Contact:"]
    return "\n".join(t + [us, *(who.get(k) for k in ("email", "phone") if who.get(k))])


async def team(db):
    return {r["key"][5:]: r["value"] for r in await db.q("SELECT key,value FROM settings WHERE key LIKE 'team_%%'", ())}


# ---------- organisations ----------
def clean_domains(v):
    out = []
    for d in re.split(r"[\s,;]+", v.lower()):
        d = re.sub(r"^https?://|/.*$", "", d).removeprefix("www.").strip(".")
        if not d:
            continue
        if not DOMAIN.fullmatch(d) or d in PUBLIC:
            raise HTTPException(400, f"{d[:80]} is not a domain that one organisation can own.")
        out.append(d)
    return out


def importance(v):
    v = str(v or "").strip().lower()
    return 3 if v in ("3", "critical", "high", "حرجة", "عالية") else 1 if v in ("1", "low", "منخفضة") else 2


async def store_org(db, o, by):
    v = [str(o.get(k) or "").strip()[:200] for k in ("name", "name_ar", "sector", "contact", "email", "phone")]
    if not v[0]:
        raise HTTPException(400, "Fill in the organisation's name.")
    if v[4] and not re.fullmatch(r"[^@\s]+@[^@\s]+\.\w+", v[4]):
        raise HTTPException(400, f"The contact email of {v[0]} is not an address.")
    v[2] = next((s for s in SECTORS if s.lower() == v[2].lower()), "Other")
    doms, imp = clean_domains(str(o.get("domains") or "")), importance(o.get("importance"))
    taken = await db.q("SELECT d.domain,o.name FROM org_domains d JOIN orgs o ON o.id=d.org_id WHERE d.domain=ANY(%s) AND o.id<>%s AND lower(o.name)<>lower(%s)", (doms, int(o.get("id") or 0), v[0]))
    if taken:
        raise HTTPException(400, f"{taken[0]['domain']} already belongs to {taken[0]['name']}.")
    if o.get("id"):
        i = int(o["id"])
        if not await db.q("UPDATE orgs SET name=%s,name_ar=%s,sector=%s,contact=%s,email=%s,phone=%s,importance=%s WHERE id=%s", (*v, imp, i)):
            raise HTTPException(404, "not found")
        await db.q("DELETE FROM org_domains WHERE org_id=%s AND NOT domain=ANY(%s)", (i, doms))
    else:
        i = (await db.q("INSERT INTO orgs(name,name_ar,sector,contact,email,phone,importance,added_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (lower(name)) DO UPDATE SET "
                        "name_ar=coalesce(nullif(excluded.name_ar,''),orgs.name_ar),sector=excluded.sector,contact=coalesce(nullif(excluded.contact,''),orgs.contact),email=coalesce(nullif(excluded.email,''),orgs.email),"
                        "phone=coalesce(nullif(excluded.phone,''),orgs.phone),importance=excluded.importance,active=true RETURNING id", (*v, imp, by)))[0]["id"]
    await db.many("INSERT INTO org_domains(domain,org_id) VALUES (%s,%s) ON CONFLICT (domain) DO UPDATE SET org_id=excluded.org_id", [(d, i) for d in doms])
    return i


@api.get("/orgs")
async def orgs(_=Depends(viewer)):
    db = S["db"]
    rows = await db.q("SELECT o.*,ARRAY(SELECT domain FROM org_domains d WHERE d.org_id=o.id ORDER BY 1) AS domains,"
                      "(SELECT count(*) FROM notices n WHERE n.org_id=o.id AND n.status IN ('sent','confirmed')) AS waiting,(SELECT count(*) FROM notices n WHERE n.org_id=o.id AND n.status IN ('sent','confirmed') AND n.due<current_date) AS late,"
                      "(SELECT count(DISTINCT account) FROM notice_accounts a JOIN notices n ON n.id=a.notice_id WHERE n.org_id=o.id AND n.status NOT IN ('fixed','cancelled')) AS accounts FROM orgs o WHERE active ORDER BY importance DESC,name")
    owners = {d: r["id"] for r in rows for d in r["domains"]}
    seen = {}
    for s in await db.q("SELECT domain,host,severity,what,cves FROM surface WHERE last_seen>now()-interval '14 days'"):
        i = owner_of(s["host"], owners) or owner_of(s["domain"], owners)
        x = seen.setdefault(i, {"worst": 0, "what": "", "exploited": False})
        if s["severity"] > x["worst"]:
            x["worst"], x["what"] = s["severity"], s["what"]
        x["exploited"] |= s["severity"] >= 85 and bool(s["cves"])
    return {"rows": [{**r, **seen.get(r["id"], {"worst": 0, "what": "", "exploited": False})} for r in rows], "sectors": SECTORS, "team": await team(db)}


@api.post("/org")
async def save_org(b: dict = Body(), u=Depends(analyst)):
    db = S["db"]
    if b.get("remove"):
        if u["role"] != "admin":
            raise HTTPException(403, "This needs the admin role.")
        await db.q("UPDATE orgs SET active=false WHERE id=%s", (int(b["remove"]),))
        await db.q("DELETE FROM org_domains WHERE org_id=%s", (int(b["remove"]),))
        await db.audit(u["username"], "removed organisation", b["remove"])
        return {"ok": True}
    i = await store_org(db, b, u["username"])
    await db.audit(u["username"], "changed organisation" if b.get("id") else "added organisation", b["name"])
    await watch_now(db)
    return {"id": i}


@api.post("/orgs/import")
async def import_orgs(b: dict = Body(), u=Depends(analyst)):
    """Rows pasted from Excel, or CSV: name, Arabic name, sector, domains, contact, email, phone, importance."""
    raw, db, n, bad = str(b.get("text") or "").lstrip("\ufeff"), S["db"], 0, []
    delim = "\t" if "\t" in raw else ";" if raw.split("\n")[0].count(";") > raw.split("\n")[0].count(",") else ","
    for line, r in enumerate(csv.reader(io.StringIO(raw), delimiter=delim), 1):
        r = [x.strip() for x in r] + [""] * 8
        if not any(r) or r[0].lower() in HEADER:
            continue
        if line > 5000:
            break
        try:
            await store_org(db, dict(zip(("name", "name_ar", "sector", "domains", "contact", "email", "phone", "importance"), r)), u["username"]); n += 1
        except HTTPException as e:
            bad.append(f"Row {line}: {e.detail}")
    if not n and not bad:
        raise HTTPException(400, "Paste at least one row.")
    await db.audit(u["username"], "imported organisations", f"{n} rows")
    await watch_now(db)
    return {"added": n, "problems": bad[:50]}


async def watch_now(db):
    for c in ("crtsh", "surface", "leakix", "lookalikes"):
        await db.q("INSERT INTO run_requests(connector) VALUES (%s) ON CONFLICT DO NOTHING", (c,))


@api.get("/orgs/find")
async def find(q: str, _=Depends(viewer)):
    """Who does this domain, address or CVE concern?"""
    q, db = q.strip()[:200], S["db"]
    owners = {x["domain"]: x["org_id"] for x in await db.q("SELECT domain,org_id FROM org_domains")}
    names = {x["id"]: x for x in await db.q("SELECT id,name,sector,contact,email,phone,importance FROM orgs WHERE active")}
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", q, re.I):
        rows = await db.q("SELECT host,ip,port,source,last_seen FROM surface WHERE %s=ANY(cves)", (q.upper(),))
    elif re.fullmatch(r"[\d.]{7,15}", q):
        rows = await db.q("SELECT DISTINCT ON (host) host,ip,port,source,last_seen FROM surface WHERE ip=%s", (q,))
    else:
        rows = [{"host": re.sub(r"^\w+://|[/:].*$", "", q.rsplit("@", 1)[-1]).lower(), "ip": "", "port": 0, "source": "", "last_seen": None}]
    return [{**r, "org": names.get(owner_of(r["host"], owners))} for r in rows][:500]


# ---------- notices ----------
@api.get("/notices")
async def notices(state: str = "open", _=Depends(viewer)):
    where = {"open": "n.status IN ('draft','sent','confirmed')", "late": "n.status IN ('sent','confirmed') AND n.due<current_date", "done": "n.status IN ('fixed','cancelled')"}.get(state, "true")
    rows = await S["db"].q(f"SELECT n.id,n.org_id,n.file_name,n.status,n.tlp,n.due,n.created_at,n.sent_at,n.confirmed_at,n.fixed_at,o.name,o.importance,o.sector,(n.status IN ('sent','confirmed') AND n.due<current_date) AS late,"
                           "(SELECT count(*) FROM notice_accounts a WHERE a.notice_id=n.id) AS accounts,(SELECT count(*) FROM notice_accounts a WHERE a.notice_id=n.id AND readable) AS readable "
                           f"FROM notices n JOIN orgs o ON o.id=n.org_id WHERE {where} ORDER BY late DESC,n.status='draft' DESC,o.importance DESC,n.due NULLS LAST,n.id DESC LIMIT 500")
    return [{**r, "ref": ref(r["id"])} for r in rows]


async def one_notice(i):
    r = await S["db"].q("SELECT n.*,o.name,o.name_ar,o.contact,o.email,o.phone,o.importance,o.sector FROM notices n JOIN orgs o ON o.id=n.org_id WHERE n.id=%s", (i,))
    if not r:
        raise HTTPException(404, "not found")
    return r[0], await S["db"].q("SELECT account,why,readable,weak,sites,files,privileged,back FROM notice_accounts WHERE notice_id=%s ORDER BY privileged DESC,readable DESC,weak='',account", (i,))


@api.get("/notice")
async def notice(id: int, _=Depends(analyst)):
    n, accounts = await one_notice(id)
    who = await team(S["db"])
    return {**n, "ref": ref(id), "accounts": accounts, "log": await S["db"].q("SELECT at,by,action,note FROM notice_log WHERE notice_id=%s ORDER BY id DESC", (id,)), "team_ready": bool(who.get("name")),
            "text": {"ar": n["text_ar"] or notice_text(n, accounts, who, "ar"), "en": n["text_en"] or notice_text(n, accounts, who, "en")}, "edited": bool(n["text_ar"] or n["text_en"])}


@api.get("/notice.csv")
async def notice_csv(id: int, u=Depends(analyst)):
    """The account list for one organisation. It never holds a password."""
    from .console import safe_cell
    n, accounts = await one_notice(id)
    f = io.StringIO(); c = csv.writer(f)
    c.writerow(["account", "belongs to", "website", "password readable", "weak because", "administrator or shared", "came back after a fix"])
    yes = lambda x: "yes" if x else ""
    for a in accounts:
        c.writerow(map(safe_cell, (a["account"], "your website" if a["why"] == "site" else "your mail domain", " ".join(a["sites"]), yes(a["readable"]), a["weak"], yes(a["privileged"]), yes(a["back"]))))
    await S["db"].audit(u["username"], "downloaded notice accounts", f"{ref(id)} {n['name']}: {len(accounts)} rows")
    return Response("\ufeff" + f.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename={ref(id)}.csv", "Cache-Control": "no-store"})


@api.post("/notice")
async def change_notice(b: dict = Body(), u=Depends(analyst)):
    db, i = S["db"], int(b.get("id") or 0)
    n, accounts = await one_notice(i)
    st, note = b.get("status"), str(b.get("note") or "").strip()[:5000]
    if st:
        nxt = {"draft": ("sent", "cancelled"), "sent": ("confirmed", "fixed", "cancelled"), "confirmed": ("fixed", "cancelled"), "fixed": ("confirmed",), "cancelled": ("draft",)}
        if st not in nxt[n["status"]]:
            raise HTTPException(400, f"A notice that is {n['status']} cannot become {str(st)[:20]}.")
        if st == "sent":
            who = await team(db)
            if not who.get("name"):
                raise HTTPException(400, "Fill in your team's name and contact first, on the Organisations page.")
            await db.q("UPDATE notices SET due=coalesce(due,%s) WHERE id=%s", (date.today() + timedelta(days=DAYS[n["importance"]]), i))
            n, _ = await one_notice(i)
            # Freeze the wording, so the record shows what was really sent.
            await db.q("UPDATE notices SET text_ar=coalesce(text_ar,%s),text_en=coalesce(text_en,%s) WHERE id=%s", (notice_text(n, accounts, who, "ar"), notice_text(n, accounts, who, "en"), i))
        stamp = {"sent": "sent_at", "confirmed": "confirmed_at", "fixed": "fixed_at"}.get(st)
        await db.q(f"UPDATE notices SET status=%s{f',{stamp}=coalesce({stamp},now())' if stamp else ''}{',fixed_at=NULL' if n['status'] == 'fixed' else ''} WHERE id=%s", (st, i))
    if b.get("due"):
        try:
            await db.q("UPDATE notices SET due=%s WHERE id=%s", (date.fromisoformat(str(b["due"])), i))
        except ValueError:
            raise HTTPException(400, "That date is not valid.")
    if b.get("tlp"):
        if b["tlp"] not in ("clear", "green", "amber", "amber+strict", "red"):
            raise HTTPException(400, "unknown sharing level")
        await db.q("UPDATE notices SET tlp=%s WHERE id=%s", (b["tlp"], i))
    for k in ("ar", "en"):
        if f"text_{k}" in b:
            if n["status"] != "draft":
                raise HTTPException(400, "The wording cannot change after sending.")
            await db.q(f"UPDATE notices SET text_{k}=%s WHERE id=%s", (str(b[f"text_{k}"]).strip()[:20000] or None, i))
    did = f"marked {st}" if st else "added a note" if note else "changed " + ", ".join(k.replace("_", " ") for k in ("due", "tlp", "text_ar", "text_en") if k in b)
    await db.q("INSERT INTO notice_log(notice_id,by,action,note) VALUES (%s,%s,%s,%s)", (i, u["username"], did, note))
    await db.q("UPDATE notices SET updated_at=now() WHERE id=%s", (i,))
    await db.audit(u["username"], "notice: " + did, f"{ref(i)} {n['name']}")
    return {"ok": True}


@api.post("/team")
async def set_team(b: dict = Body(), u=Depends(admin)):
    for k in ("name", "name_ar", "email", "phone"):
        if k in b:
            await S["db"].q("INSERT INTO settings VALUES (%s,%s) ON CONFLICT (key) DO UPDATE SET value=excluded.value", ("team_" + k, str(b[k]).strip()[:200]))
    await S["db"].audit(u["username"], "changed team details")
    return {"ok": True}


# ---------- monthly report ----------
@api.get("/report")
async def report(month: str = "", _=Depends(viewer)):
    month = month or time.strftime("%Y-%m")
    if not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", month):
        raise HTTPException(400, "Use a month like 2026-12.")
    a, q = date.fromisoformat(month + "-01"), S["db"].q
    z = (a.replace(day=28) + timedelta(days=4)).replace(day=1)
    n = await q("SELECT o.name,o.sector,n.status,n.sent_at,n.confirmed_at,n.fixed_at,n.due,(SELECT count(*) FROM notice_accounts x WHERE x.notice_id=n.id) AS accounts,(SELECT count(*) FROM notice_accounts x WHERE x.notice_id=n.id AND weak='short number') AS pins "
                "FROM notices n JOIN orgs o ON o.id=n.org_id WHERE n.sent_at>=%s AND n.sent_at<%s", (a, z))
    mid = lambda v: round(sorted(v)[len(v) // 2], 1) if v else None
    days = lambda k: mid([(r[k] - r["sent_at"]).total_seconds() / 86400 for r in n if r[k]])
    sec = {}
    for r in n:
        x = sec.setdefault(r["sector"], {"sector": r["sector"], "notices": 0, "accounts": 0, "fixed": 0})
        x["notices"] += 1; x["accounts"] += r["accounts"]; x["fixed"] += r["status"] == "fixed"
    late = await q("SELECT n.id,o.name,n.due,n.status,current_date-n.due AS days FROM notices n JOIN orgs o ON o.id=n.org_id WHERE n.status IN ('sent','confirmed') AND n.due<current_date ORDER BY n.due LIMIT 100")
    top = Counter()
    for r in n:
        top[r["name"]] += r["accounts"]
    return {"month": month, "files": (await q("SELECT count(*) c FROM file_reports WHERE at>=%s AND at<%s", (a, z)))[0]["c"], "notices": len(n), "organisations": len({r["name"] for r in n}), "accounts": sum(r["accounts"] for r in n),
            "pins": sum(r["pins"] for r in n), "confirmed": sum(bool(r["confirmed_at"] or r["fixed_at"]) for r in n), "fixed": sum(r["status"] == "fixed" for r in n), "days_confirm": days("confirmed_at"), "days_fix": days("fixed_at"),
            "sectors": sorted(sec.values(), key=lambda x: -x["accounts"]), "top": top.most_common(10), "late": [{**r, "ref": ref(r["id"])} for r in late], "team": await team(S["db"])}
