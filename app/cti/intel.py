"""Turns collected data into decisions: links, priorities, stack matches, watch alerts and the daily brief."""
import json, re
from .common import Alert, words

COMMON = {"Carbon", "Chaos", "Flame", "Action", "Agent", "Prime", "Shark", "Bisonal", "Mongall", "Pillow", "Proton", "Explosive", "Orion", "Matrix"}

# Priority is a plain sum so an analyst can explain it: 45 exploited, 10 ransomware, 15 public exploit, up to 20 EPSS, up to 10 CVSS.
PRIORITY = "(CASE WHEN {kev} THEN 45 ELSE 0 END + CASE WHEN {ransom} THEN 10 ELSE 0 END + CASE WHEN {expl}>0 THEN 15 ELSE 0 END + 20*coalesce({epss},0) + coalesce({cvss},0))"


async def link_news(store):
    """Link news reports to ATT&CK groups and malware they name. Exact, case-sensitive names of 5+ letters."""
    reports = await store.q("SELECT id,name,data->>'description' AS d FROM stix_objects WHERE type='report' AND NOT data ? 'x_cti_correlated' LIMIT 500")
    known = await store.q("SELECT id,name,data->'aliases' AS a FROM stix_objects WHERE type IN ('intrusion-set','malware','campaign')")
    if not reports or not any(k["a"] for k in known):
        return 0
    names = {n: k["id"] for k in known for n in [k["name"], *(k["a"] or [])] if len(n) >= 5 and n not in COMMON and n[0].isupper()}
    rx = re.compile(r"(?<!\w)(" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + r")(?!\w)")
    n = 0
    for r in reports:
        for hit in {names[m] for m in rx.findall(f"{r['name']} {r['d'] or ''}")}:
            await store.q("INSERT INTO edges VALUES (%s,%s,'mentions (name match)') ON CONFLICT DO NOTHING", (r["id"], hit))
            n += 1
        await store.q("UPDATE stix_objects SET data=data||'{\"x_cti_correlated\":true}' WHERE id=%s", (r["id"],))
    return n


async def watch_news(store):
    """Alert when a new headline or summary contains a watched keyword."""
    for w in await store.q("SELECT * FROM watch WHERE kind='keyword'"):
        rx = r"\y" + re.sub(r"([^\w\s])", r"\\\1", w["term"]) + r"\y"
        for r in await store.q("SELECT id,name,data->'external_references'->0->>'url' AS url FROM stix_objects WHERE type='report' AND first_seen>=greatest(%s,now()-interval '3 days') "
                               "AND (name ~* %s OR data->>'description' ~* %s) LIMIT 50", (w["added_at"], rx, rx)):
            await store.add_alert(Alert(f"news:{w['id']}:{r['id']}", "news", w["severity"], f"News about {w['term']}: {r['name']}", r["url"] or ""))


async def rescore(store):
    p = PRIORITY.format(kev="kev", ransom="ransom", expl="expl", epss="epss", cvss="cvss")
    await store.q(f"""INSERT INTO vuln SELECT id,cve,title,cvss,epss,kev,ransom,expl,published,kev_added,kev_due,least(100,round({p}))::int FROM (
        SELECT o.id, o.name cve, coalesce(o.data->>'x_cti_title', left(o.data->>'description',160)) title,
          coalesce((o.data->>'x_opencti_cvss_base_score')::real,(o.data->>'x_opencti_cvss_v4_base_score')::real) cvss, e.score epss,
          coalesce((o.data->>'x_opencti_cisa_kev')::bool,false) kev, coalesce((o.data->>'x_cti_ransomware')::bool,false) ransom, coalesce(x.n,0)::int expl,
          o.event_date published, (o.data->>'x_cti_kev_added')::date kev_added, (o.data->>'x_cti_kev_due')::date kev_due
        FROM stix_objects o LEFT JOIN epss e ON e.cve=o.name LEFT JOIN (SELECT cve,count(*) n FROM exploits GROUP BY 1) x ON x.cve=o.name WHERE o.type='vulnerability') s
      ON CONFLICT (id) DO UPDATE SET cve=excluded.cve,title=excluded.title,cvss=excluded.cvss,epss=excluded.epss,kev=excluded.kev,ransomware=excluded.ransomware,exploits=excluded.exploits,
        published=excluded.published,kev_added=excluded.kev_added,kev_due=excluded.kev_due,priority=excluded.priority
      WHERE (vuln.title,vuln.cvss,vuln.epss,vuln.kev,vuln.ransomware,vuln.exploits,vuln.published,vuln.kev_added,vuln.kev_due,vuln.priority) IS DISTINCT FROM
        (excluded.title,excluded.cvss,excluded.epss,excluded.kev,excluded.ransomware,excluded.exploits,excluded.published,excluded.kev_added,excluded.kev_due,excluded.priority)""")


def ver(v):
    """Comparable version: numbers compare as numbers, '10.0' equals '10', and a letter suffix sorts after none."""
    out = [(int(n), "") if n else (-1, t) for n, t in re.findall(r"(\d+)|([a-z]+)", v.lower())]
    while out and out[-1] == (0, ""):
        out.pop()
    return out


def check(version, ranges):
    """'affected', 'check' (cannot tell) or None (this version is outside every range)."""
    if not version or not ver(version):
        return "check"
    mine, unsure = ver(version), False
    for exact, si, se, ei, ee in ranges:
        if exact:
            if ver(exact) == mine:
                return "affected"
            unsure |= not ver(exact)
        elif any((si, se, ei, ee)):
            if (not si or mine >= ver(si)) and (not se or mine > ver(se)) and (not ei or mine <= ver(ei)) and (not ee or mine < ver(ee)):
                return "affected"
        else:
            unsure = True           # NVD lists the product without versions
    return "check" if unsure else None


async def match_stack(store):
    """Match the team's products against NVD version ranges, then against KEV's vendor and product names."""
    for s in await store.q("SELECT * FROM stack"):
        hits = {}
        like = lambda w: "%" + w.replace("%", "") + "%"
        v, p = words(s["vendor"]), words(s["product"])
        for a in await store.q("SELECT object_id,ranges FROM affected WHERE words LIKE %s AND words LIKE %s", (like(v), like(p))):
            st = check(s["version"], a["ranges"])
            hits[a["object_id"]] = "affected" if "affected" in (st, hits.get(a["object_id"])) else st or hits.get(a["object_id"], "")
        for o in await store.q("SELECT id,data->'x_cti_kev_products' AS kp FROM stix_objects WHERE type='vulnerability' AND data ? 'x_cti_kev_products'"):
            if o["id"] not in hits and any(v in words(a) and p in words(a, b) for a, b in o["kp"]):
                hits[o["id"]] = "check"
        rows = [(s["id"], o, st) for o, st in hits.items() if st]
        await store.many("INSERT INTO stack_hits VALUES (%s,%s,%s) ON CONFLICT (stack_id,object_id) DO UPDATE SET state=excluded.state WHERE stack_hits.state<>excluded.state", rows)
        await store.q("DELETE FROM stack_hits WHERE stack_id=%s AND NOT object_id=ANY(%s)", (s["id"], [r[1] for r in rows]))
    for r in await store.q("""SELECT v.cve,v.title,v.kev,v.priority,s.vendor,s.product,s.version,h.state,v.kev_due FROM stack_hits h JOIN vuln v ON v.id=h.object_id JOIN stack s ON s.id=h.stack_id
          WHERE (v.kev AND v.kev_added>=current_date-30) OR (v.published>=current_date-14 AND (v.priority>=35 OR v.cvss>=9)) ORDER BY v.priority DESC LIMIT 300"""):
        what = f"{r['vendor']} {r['product']} {r['version']}".strip()
        sure = "Your version is affected." if r["state"] == "affected" else "Check whether your version is affected."
        await store.add_alert(Alert(f"stack:{r['cve']}:{what}", "stack", (95 if r["state"] == "affected" else 85) if r["kev"] else 75, f"{r['cve']} hits your {what}",
                                    f"{(r['title'] or '').rstrip('.')}. {'Exploited in the wild, patch by ' + str(r['kev_due']) + '.' if r['kev'] else ''} {sure}"))


async def changed(store, state):
    """Cheap check so the matching below runs within a minute of new data, and not at all when nothing moved."""
    now = (await store.q("SELECT (SELECT max(last_seen) FROM stix_objects) AS o,(SELECT max(finished_at) FROM runs WHERE new_items>0) AS r,(SELECT coalesce(sum(id),0) FROM stack) AS s,"
                         "(SELECT coalesce(sum(id),0) FROM watch) AS w,current_date AS d"))[0]
    if state.get("last") == now:
        return False
    state["last"] = now
    return True


async def correlate(store):
    n = await link_news(store)
    await rescore(store)
    await match_stack(store)
    await watch_news(store)
    return n


async def brief(store, days=1):
    """The facts for a daily or weekly brief. Public intelligence plus counts; no account names."""
    d = max(1, min(int(days), 31))
    q = store.q
    return {
        "days": d,
        "stack": await q("""SELECT v.id,v.cve,v.title,v.priority,v.kev,v.kev_due,string_agg(DISTINCT trim(s.vendor||' '||s.product||' '||s.version),', ') AS products,bool_or(h.state='affected') AS sure
              FROM stack_hits h JOIN vuln v ON v.id=h.object_id JOIN stack s ON s.id=h.stack_id WHERE greatest(v.kev_added,v.published)>=current_date-%s AND v.priority>=20
              GROUP BY v.id,v.cve,v.title,v.priority,v.kev,v.kev_due ORDER BY v.priority DESC LIMIT 15""", (d,)),
        "kev": await q("SELECT id,cve,title,priority,ransomware,exploits,kev_due FROM vuln WHERE kev_added>=current_date-%s ORDER BY priority DESC,cve LIMIT 20", (d,)),
        "victims": await q("SELECT name,grp,country,sector,discovered FROM victims WHERE discovered>=now()-make_interval(days=>%s) ORDER BY discovered DESC LIMIT 15", (d,)),
        "victim_groups": await q("SELECT grp,count(*) AS n FROM victims WHERE discovered>=now()-make_interval(days=>%s) GROUP BY 1 ORDER BY 2 DESC LIMIT 5", (d,)),
        "lookalikes": await q("SELECT domain,asset,technique FROM lookalikes WHERE status='new' AND first_seen>=now()-make_interval(days=>%s) ORDER BY first_seen DESC LIMIT 15", (d,)),
        "news": await q("""SELECT o.id,o.name,o.data->'external_references'->0->>'url' AS url,o.data->'external_references'->0->>'source_name' AS source,
              (SELECT array_agg(DISTINCT t.name) FROM edges e JOIN stix_objects t ON t.id=e.target AND t.type IN ('intrusion-set','malware','vulnerability') WHERE e.source=o.id) AS about
              FROM stix_objects o WHERE type='report' AND event_date>=current_date-%s ORDER BY (SELECT count(*) FROM edges e WHERE e.source=o.id AND e.type LIKE '%%match%%') DESC,o.data->>'published' DESC LIMIT 12""", (d,)),
        "counts": (await q("""SELECT (SELECT count(*) FROM alerts WHERE created_at>=now()-make_interval(days=>%s)) AS new_alerts,(SELECT count(*) FROM alerts WHERE acked_at IS NULL) AS open_alerts,
              (SELECT count(*) FROM cases WHERE status<>'closed') AS open_cases,(SELECT count(*) FROM stix_objects WHERE type='indicator' AND first_seen>=now()-make_interval(days=>%s)) AS new_iocs""", (d, d)))[0],
    }


def brief_text(b):
    """Plain Markdown for chat, email and download."""
    c = b["counts"]
    out = [f"# Threat brief, last {b['days']} day{'s' if b['days'] > 1 else ''}", "",
           f"{c['open_alerts']} open alerts ({c['new_alerts']} new), {c['open_cases']} open cases, {c['new_iocs']} new IOCs.", ""]
    def part(title, rows, f, none=None):
        if rows or none:
            out.extend([f"## {title}", *([f"- {f(r)}" for r in rows] or [none]), ""])
    part("Affects our products", b["stack"], lambda r: f"{r['cve']} ({r['products']}): {(r['title'] or '')[:140]}. Priority {r['priority']}." + (f" Patch by {r['kev_due']}." if r["kev_due"] else "") + ("" if r["sure"] else " Check our version."),
         "Nothing new for the products in our stack.")
    part("Newly exploited vulnerabilities", b["kev"], lambda r: f"{r['cve']}: {r['title']}. Patch by {r['kev_due']}." + (" Used in ransomware." if r["ransomware"] else ""))
    part("Ransomware claims", b["victims"], lambda r: f"{r['name']} ({r['country'] or 'country unknown'}, {r['sector'] or 'sector unknown'}), claimed by {r['grp']}")
    part("New lookalike domains", b["lookalikes"], lambda r: f"{r['domain'].replace('.', '[.]')} ({r['technique']} of {r['asset']})")
    part("News", b["news"], lambda r: f"[{r['name']}]({r['url']})" + (f" about {', '.join(r['about'][:4])}" if r["about"] else ""))
    return "\n".join(out)
