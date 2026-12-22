"""Needs DATABASE_URL and AMQP_URL pointing at throwaway instances."""
import asyncio, io, json, os
from pathlib import Path
from types import SimpleNamespace

import httpx, psycopg, pytest
from cti import breach, collector, darkweb, ingester
from cti.common import Alert, Fetcher, Item, Store, sco
from tests.test_unit import onion

pytestmark = pytest.mark.skipif(not (os.getenv("DATABASE_URL") and os.getenv("AMQP_URL")), reason="no services")


@pytest.fixture(autouse=True)
def clean():
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
        c.execute((Path(__file__).parents[2] / "sql/schema.sql").read_text())
        from cti.schema import SCHEMA
        c.execute(SCHEMA)


async def broker():
    from cti.queue import Queue
    q = await Queue().connect()
    await q.queue.purge()
    return q


def mod(items, fail=False):
    async def collect(conf, ctx):
        for i in items:
            yield i
        if fail:
            raise RuntimeError("boom")
    return SimpleNamespace(collect=collect)


def test_collector_dedupes_baselines_and_survives_errors():
    async def go():
        s, q = await Store.open(), await broker()
        it = lambda h: Item(h, [sco("domain-name", value=h)], [Alert(h, "t", 50, h)], scope="a.tld")
        assert await collector.run_once("t", mod([it("1.a.tld")]), {}, {}, s, q) == (1, None)
        assert not await s.q("SELECT * FROM alerts")                      # baseline is silent
        assert await collector.run_once("t", mod([it("1.a.tld"), it("2.a.tld")]), {}, {}, s, q) == (1, None)
        assert len(await s.q("SELECT * FROM alerts")) == 1
        assert await collector.run_once("t", mod([it("1.a.tld")]), {}, {}, s, q) == (0, None)
        assert (await collector.run_once("t", mod([], True), {}, {}, s, q))[1] == "RuntimeError: boom"
        for _ in range(2):
            m = await q.queue.get(timeout=5); await m.ack()
            assert len(json.loads(m.body)["objects"]) == 1
        assert await q.queue.get(fail=False) is None
        await q.conn.close(); await s.close()
    asyncio.run(go())


def test_breach_never_stores_secrets(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "k")
    def h(r):
        if r.url.path.endswith("/breaches"):
            return httpx.Response(200, json=[{"Name": "Logs", "BreachDate": "2026-12-01", "DataClasses": ["Passwords"], "IsStealerLog": True}])
        assert r.headers["hibp-api-key"] == "k"
        return httpx.Response(200, json={"admin": ["Logs"]}) if "a.tld" in r.url.path else httpx.Response(403)
    async def go():
        s = await Store.open()
        res = await breach.import_stream(s, {"a.tld"}, io.StringIO("bob@a.tld:TopSecret1\nbob@a.tld:TopSecret1\neve@x.tld:TopSecret2\njunk\n"), "combo")
        assert res == {"in_scope": 2, "new": 1, "discarded": 2}
        assert [a["title"] for a in await s.q("SELECT title FROM alerts")] == ["1 accounts of a.tld found in local-dump"]
        f = Fetcher(0, client=httpx.AsyncClient(transport=httpx.MockTransport(h)))
        assert await breach.hibp(s, {"a.tld", "b.tld"}, f) == 1
        dump = json.dumps([await s.q(f"SELECT * FROM {t}") for t in ("exposures", "alerts")], default=str)
        assert "TopSecret" not in dump and "eve@" not in dump
        sm = await breach.summary(s)
        assert sm[0]["accounts"] == 2 and sm[0]["high_risk"] == 1
        await s.q("UPDATE exposures SET last_seen=now()-interval '181 days'")
        assert (await s.purge({"exposures": 180, "alerts": 90, "seen": 365}))["exposures"] == 2
        await s.close()
    asyncio.run(go())


def test_spool_to_alert_and_notification(tmp_path, monkeypatch):
    spool, state = tmp_path / "s", tmp_path / "st"
    spool.mkdir(); state.mkdir()
    monkeypatch.setattr(darkweb, "SPOOL", spool); monkeypatch.setattr(darkweb, "STATE", state); monkeypatch.setattr(ingester, "SPOOL", spool)
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.tld/x")
    rec = darkweb.analyse(f"http://{onion()}/", "<p>Acme bob@acme.tld:pw123</p>", [{"term": "Acme", "label": "Co", "severity": 70}])
    assert darkweb.emit(rec) and not darkweb.emit(rec)
    (spool / "bad.json").write_text('{"url": "http://evil.com"}'); (spool / "bad2.json").write_text("[]")
    sent = []
    async def go():
        s, q = await Store.open(), await broker()
        await ingester.drain_spool(s, q)
        assert not list(spool.glob("*.json"))
        m = await q.queue.get(timeout=5); await m.ack()
        assert b"pw123" not in m.body
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: sent.append(r.content) or httpx.Response(200))) as c:
            assert await ingester.notify(s, 60, c) == 1 and await ingester.notify(s, 60, c) == 0
        assert b".onion" not in sent[0]
        await q.conn.close(); await s.close()
    asyncio.run(go())


def test_forward_acks_and_dead_letters(monkeypatch):
    import pycti
    calls = []
    class Api:
        def __init__(self, *a): self.stix2 = self
        def import_bundle_from_json(self, body, update):
            calls.append(body)
            if "bad" in body: raise ValueError("rejected")
            return [], [{"id": "x--1", "type": "x"}] if "part" in body else []
    monkeypatch.setattr(pycti, "OpenCTIApiClient", Api)
    monkeypatch.setenv("OPENCTI_URL", "x"); monkeypatch.setenv("OPENCTI_TOKEN", "x")
    real = asyncio.sleep
    monkeypatch.setattr(ingester.asyncio, "sleep", lambda s: real(0))
    async def go():
        q = await broker()
        dead = await q.ch.get_queue("cti.bundles.dead"); await dead.purge()
        await q.publish({"id": "good"}); await q.publish({"id": "part"}); await q.publish({"id": "bad"})
        t = asyncio.create_task(ingester.forward(q))
        got = []
        for _ in range(200):
            await real(0.05)
            if (m := await dead.get(fail=False)):
                got.append(json.loads(m.body)); await m.ack()
            if len(got) == 2: break
        t.cancel()
        assert got[0]["objects"][0]["id"] == "x--1" and got[1] == {"id": "bad"} and len(calls) == 7
        await q.conn.close()
    asyncio.run(go())


@pytest.fixture
def web(monkeypatch, tmp_path):
    for k, v in {"CONSOLE_USER": "analyst", "CONSOLE_PASSWORD": "pw", "CTI_LITE": "1", "CTI_CONFIG": str(tmp_path / "c.yml")}.items():
        monkeypatch.setenv(k, v)
    (tmp_path / "c.yml").write_text("connectors: {kev: {enabled: true, interval: 60}}\nassets: []\n")
    from fastapi.testclient import TestClient
    from cti import auth, console
    monkeypatch.setattr(console, "LITE", True); auth.FAILS.clear()
    return lambda: TestClient(console.app, headers={"origin": "http://testserver"})


def signin(t, user="analyst", pw="pw"):
    return t.post("/api/login", json={"user": user, "password": pw})


class As:
    """A second person using the same running app, with their own cookies."""
    def __init__(self, t): self.t, self.jar = t, {}
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def _do(self, m, *a, **k):
        c = self.t.cookies
        mine = dict(c); c.clear(); c.update(self.jar)
        try:
            return getattr(self.t, m)(*a, **k)
        finally:
            self.jar = dict(c); c.clear(); c.update(mine)
    def get(self, *a, **k): return self._do("get", *a, **k)
    def post(self, *a, **k): return self._do("post", *a, **k)


def sql(q, a=()):
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
        r = c.execute(q, a)
        return r.fetchall() if r.description else None


def fill(objects):
    async def go():
        s, q = await Store.open(), await broker()
        await s.migrate(); await s.migrate()            # idempotent
        await q.publish({"nope": 1}); await q.publish({"objects": objects})
        t = asyncio.create_task(ingester.store_locally(s, q))
        for _ in range(200):
            await asyncio.sleep(0.05)
            if len(await s.q("SELECT 1 FROM stix_objects")) == len({o["id"] for o in objects}): break
        await asyncio.sleep(0.3)
        t.cancel(); await asyncio.gather(t, return_exceptions=True)
        n = await ingester.correlate(s); assert await ingester.correlate(s) == 0
        await q.conn.close(); await s.close()
        return n
    return asyncio.run(go())


def test_login_roles_and_audit(web):
    with web() as t:
        for p in ("me", "alerts", "overview", "search", "export/stix", "graph?id=x", "vulns", "cases", "settings", "brief", "detections", "attack", "ransomware", "sources", "exposure", "vulns.csv", "brief.md", "attack/layer"):
            assert t.get("/api/" + p).status_code == 401, p
        for p in ("investigate", "enrich", "verdict", "case", "settings/user", "settings/token", "settings/stack", "ask", "sources/run", "password"):
            assert t.post("/api/" + p, json={}).status_code == 401, p
        assert "script-src 'self'" in t.get("/").headers["content-security-policy"]
        assert signin(t, pw="no").status_code == 401 and signin(t, "ghost").status_code == 401
        assert t.post("/api/login", json={"user": "analyst", "password": "pw"}, headers={"origin": "https://evil.tld"}).status_code == 403
        assert signin(t, " Analyst ", "pw\n").status_code == 200 and t.get("/api/me").json()["role"] == "admin"
        assert t.post("/api/settings/user", json={"username": "sara", "password": "short"}).status_code == 400
        for n, r in (("sara", "viewer"), ("omar", "analyst")):
            assert t.post("/api/settings/user", json={"username": n, "password": "long enough 123", "role": r}).status_code == 200
        assert t.post("/api/settings/user", json={"id": 1, "role": "viewer"}).status_code == 400          # cannot lock yourself out
        with As(t) as v, As(t) as o:
            assert signin(v, "sara", "long enough 123").status_code == 200 and signin(o, "omar", "long enough 123").status_code == 200
            assert v.post("/api/case", json={"title": "x"}).status_code == 403 and v.post("/api/alerts/ack", json={"ids": [1]}).status_code == 403
            assert "users" not in v.get("/api/settings").json() and "tokens" not in o.get("/api/settings").json()
            assert o.post("/api/settings/user", json={"username": "x", "password": "long enough 123"}).status_code == 403
            assert o.post("/api/settings/asset", json={"domain": "a.tld", "authorization": "company domain"}).status_code == 403
            assert o.post("/api/password", json={"old": "bad", "new": "another long 456"}).status_code == 400
            assert o.post("/api/password", json={"old": "long enough 123", "new": "another long 456"}).status_code == 200 and o.get("/api/me").status_code == 200
            sid = sql("SELECT id FROM users WHERE username='sara'")[0][0]
            t.post("/api/settings/user", json={"id": sid, "active": False})
            assert v.get("/api/me").status_code == 401 and signin(v, "sara", "long enough 123").status_code == 401     # switched off at once
        acts = {a["action"] for a in t.get("/api/settings").json()["audit"]}
        assert {"signed in", "login failed", "added user", "changed user", "changed own password"} <= acts
        assert "long enough" not in json.dumps(sql("SELECT pw FROM users")) and t.cookies["cti"] not in json.dumps(sql("SELECT hash FROM sessions"))
        t.post("/api/logout"); assert t.get("/api/me").status_code == 401
        for _ in range(9): r = signin(t, "omar", "x")
        assert r.status_code == 429 and signin(t).status_code == 200                                     # one account under attack does not block the others


def test_env_password_reapplied_only_when_changed(web, monkeypatch):
    with web() as t:
        signin(t); assert t.post("/api/password", json={"old": "pw", "new": "my own password"}).status_code == 200
    with web() as t:
        assert signin(t).status_code == 401 and signin(t, pw="my own password").status_code == 200
    monkeypatch.setenv("CONSOLE_PASSWORD", "reset")
    with web() as t:
        assert signin(t, pw="reset").status_code == 200


TODAY = __import__("datetime").date.today().isoformat()


def nvd_item(cve, vendor, product, rng, score=9.8, day=TODAY):
    from cti.connectors import nvd
    keys = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
    return nvd.normalize({"id": cve, "published": f"{day}T00:00:00.000", "lastModified": f"{day}T01:00:00.000", "descriptions": [{"lang": "en", "value": f"Bug in {product}"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "X", "vectorString": "v"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:o:{vendor}:{product}:*:*:*:*:*:*:*:*", **{k: v for k, v in zip(keys, rng) if v}}]}]}]})


def seed():
    from cti.connectors import kev, mitre, phishing_db, ipsum, rss, threatfox
    from tests.test_unit import KEV
    grp = {"type": "intrusion-set", "spec_version": "2.1", "id": "intrusion-set--11111111-1111-4111-8111-111111111111", "created": "2020-01-01T00:00:00Z", "modified": "2020-01-01T00:00:00Z", "name": "Sandworm Team", "aliases": ["Sandworm Team", "Voodoo Bear"], "external_references": []}
    mal = {**grp, "type": "malware", "id": "malware--11111111-1111-4111-8111-111111111112", "name": "Industroyer", "x_mitre_aliases": ["Industroyer"]}
    tech = {**grp, "type": "attack-pattern", "id": "attack-pattern--11111111-1111-4111-8111-111111111113", "name": "Web Protocols", "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "command-and-control"}], "external_references": [{"source_name": "mitre-attack", "external_id": "T1071"}]}
    rel = lambda n, a, b: {**grp, "type": "relationship", "id": f"relationship--11111111-1111-4111-8111-1111111111{n}", "relationship_type": "uses", "source_ref": a["id"], "target_ref": b["id"]}
    items = [*mitre.normalize([grp, mal, tech, rel(21, grp, mal), rel(22, grp, tech), {**mal, "id": "malware--2", "revoked": True}]), kev.normalize({**KEV, "dateAdded": TODAY}),
             nvd_item("CVE-2026-1111", "fortinet", "fortios", ("7.4.0", "", "", "7.4.5")), nvd_item("CVE-2026-2222", "fortinet", "fortios", ("7.0.0", "", "", "7.0.9")),
             nvd_item("CVE-2021-44228", "apache", "log4j", ("2.0", "", "", "2.15.0"), 10.0, "2021-12-10"),
             ipsum.normalize("45.155.205.233\t9", 6, TODAY), phishing_db.normalize("login-bank.example", TODAY),
             threatfox.normalize({"id": "7", "ioc": "45.155.205.233:443", "ioc_type": "ip:port", "malware_printable": "Industroyer", "first_seen": f"{TODAY} 01:00:00 UTC", "confidence_level": 90, "tags": None}),
             rss.normalize({"link": "https://x.tld/1", "title": "Voodoo Bear returns, CVE-2021-44228", "summary": "<script>x</script> Acme Bank", "published_parsed": __import__("time").gmtime()}, "Feed")]
    sql("INSERT INTO epss VALUES ('CVE-2021-44228',0.95,0.99)"); sql("INSERT INTO exploits VALUES ('CVE-2021-44228','Metasploit','x','Log4Shell','https://x.tld')")
    sql("INSERT INTO detections VALUES ('r1','Evil web beacon','high','test','d','Ann','proxy',%s,%s,'rules/x.yml','title: x')", (["T1071.001", "T1071"], ["CVE-2021-44228"]))
    sql("INSERT INTO stack(vendor,product,version) VALUES ('Fortinet','FortiOS','7.4.3'),('Apache','Log4j2','')")
    sql("INSERT INTO watch(kind,term,added_at) VALUES ('keyword','Acme Bank',now()-interval '1 hour')")
    objects = [o for i in items for o in i.objects]
    from cti.common import bundle
    from tests.test_unit import valid
    valid(bundle([o for i in items[5:] for o in i.objects]))
    return fill(objects)


def test_intelligence_end_to_end(web):
    assert seed() == 1                                                 # news linked to the group through its alias
    with web() as t:
        signin(t); get = lambda p, **k: t.get("/api/" + p, params=k).json()
        o = get("overview")
        assert o["kev_30d"] == 1 and o["vendors"] == [{"name": "Apache", "n": 1}] and o["kev_months"][-1]["n"] == 1 and o["patch"][0]["cve"] == "CVE-2026-1111"
        # priority: 45 + 10 + 15 + 19 + 10
        v = {r["cve"]: r for r in get("vulns")["rows"]}
        assert v["CVE-2021-44228"]["priority"] == 99 and v["CVE-2026-1111"]["priority"] == 10
        assert v["CVE-2026-1111"]["products"] == [{"name": "Fortinet FortiOS 7.4.3", "state": "affected"}] and v["CVE-2026-2222"]["products"] is None
        assert [r["cve"] for r in get("vulns", scope="affected")["rows"]] == ["CVE-2026-1111"] and "CVE-2021-44228" in t.get("/api/vulns.csv?scope=stack").text
        titles = [a["title"] for a in get("alerts")]
        assert any("hits your Apache Log4j2" in x for x in titles) and any("hits your Fortinet" in x for x in titles) and any(x.startswith("News about Acme Bank") for x in titles)
        find = lambda **q: get("search", **q)
        assert find(q="voodoo bear", type="intrusion-set")["total"] == 1 and find(q="login-bank[.]example")["total"] == 1 and find(q="%")["total"] == 0
        ip = find(q="45.155.205.233")["rows"][0]
        ob = get("object", id=ip["id"])
        assert ob["data"]["x_cti_sources"] == ["ipsum", "threatfox"] and ip["score"] == 100 and len(ob["data"]["external_references"]) == 2      # two feeds merged, both credited
        assert any(l["name"] == "Industroyer" for l in ob["links"])
        cve = get("object", id=v["CVE-2021-44228"]["id"])
        assert cve["data"]["created"].startswith("2021") and cve["kev"] and cve["exploits"] and cve["rules"][0]["id"] == "r1" and cve["cvss"] == 10
        g = get("graph", id="intrusion-set--11111111-1111-4111-8111-111111111111")
        assert {n["name"] for n in g["nodes"]} >= {"Industroyer", "Web Protocols"} and get("object", id="intrusion-set--11111111-1111-4111-8111-111111111111")["technique_rules"] == 1
        m = get("attack", groups="intrusion-set--11111111-1111-4111-8111-111111111111")
        assert m["tactics"][0]["techniques"][0]["used"] == 1 and m["tactics"][0]["techniques"][0]["rules"] == 1 and get("attack")["tactics"]
        assert get("attack/layer")["techniques"][0]["techniqueID"] == "T1071"
        assert get("detections", q="t1071.001")["total"] == 1 and get("detections", groups="intrusion-set--11111111-1111-4111-8111-111111111111")["total"] == 1 and get("detection", id="r1")["body"] == "title: x"
        r = t.post("/api/investigate", json={"text": "from hxxp://login-bank[.]example/a.php by 45.155.205[.]233 and 10.0.0.5, cve-2021-44228, invoice.pdf ok.example"}).json()
        k = {x["value"]: x for x in r}
        assert k["45.155.205.233"]["hit"]["malware"] == ["Industroyer"] and k["http://login-bank.example/a.php"]["hit"] and k["CVE-2021-44228"]["priority"] == 99
        assert "10.0.0.5" not in k and "invoice.pdf" not in k and k["ok.example"]["hit"] is None
        assert t.post("/api/enrich", json={"kind": "ipv4", "value": "10.0.0.5"}).status_code == 400
        b = get("brief", days=1)
        assert b["stack"][0]["cve"] == "CVE-2021-44228" and "Voodoo Bear" in t.get("/api/brief.md").text
        assert get("ransomware")["key"] is False and t.post("/api/ask", json={"question": "x"}).status_code == 400
        assert get("timeline") and get("object", id="nope")["detail"] == "not found"
        misp = get("export/misp")["Event"]["Attribute"]; assert {"ip-dst", "domain", "vulnerability"} <= {a["type"] for a in misp}
        s = get("export/stix"); ids = {x["id"] for x in s["objects"]}
        assert all(x["source_ref"] in ids and x["target_ref"] in ids for x in s["objects"] if x["type"] == "relationship") and t.get("/api/export/zip").status_code == 404


def test_cases_and_verdicts_and_feeds(web):
    import base64
    seed()
    with web() as t:
        signin(t); post = lambda p, **b: t.post("/api/" + p, json=b)
        ip = t.get("/api/search?q=45.155.205.233").json()["rows"][0]["id"]
        al = t.get("/api/alerts").json()[0]["id"]
        c = post("case", title="Beacon seen", alert=al, object=ip, note="checking").json()["id"]
        assert post("case", id=c, status="closed", summary="done").status_code == 200 and post("case", id=c, status="weird").status_code == 400 and post("case", id=999, note="x").status_code == 404
        d = t.get(f"/api/case?id={c}").json()
        assert d["status"] == "closed" and d["closed_at"] and d["objects"][0]["id"] == ip and d["alerts"][0]["id"] == al and d["notes"][0]["author"] == "analyst"
        assert al not in [a["id"] for a in t.get("/api/alerts").json()] and t.get("/api/cases?state=closed").json()["rows"]
        tok = post("settings/token", name="fw").json()["token"]
        assert tok not in json.dumps(t.get("/api/settings").json(), default=str)
        with As(t) as m:
            assert m.get("/feeds/ips.txt").status_code == 401 and m.get("/taxii2/").status_code == 401
            H = {"authorization": "Bearer " + tok}; B = {"authorization": "Basic " + base64.b64encode(f"fw:{tok}".encode()).decode()}
            assert m.get("/feeds/ips.txt", headers=H).text == "45.155.205.233\n" == m.get("/feeds/ips.txt", headers=B).text
            assert m.get("/feeds/domains.txt?min=99", headers=H).text == "" and m.get("/feeds/x.txt", headers=H).status_code == 404 and m.get("/api/me", headers=H).status_code == 401
            cs = m.get("/taxii2/api/collections/", headers=H).json()["collections"]
            seen, nxt = [], None
            while True:
                r = m.get(f"/taxii2/api/collections/{cs[1]['id']}/objects/", headers=H, params={"limit": 2, **({"next": nxt} if nxt else {})})
                seen += [o["id"] for o in r.json()["objects"]]; nxt = r.json().get("next")
                if not r.json()["more"]: break
            assert r.headers["content-type"] == "application/taxii+json;version=2.1" and len(seen) == len(set(seen)) == 5
            assert m.get(f"/taxii2/api/collections/{cs[0]['id']}/objects/?added_after=2999-01-01T00:00:00Z", headers=H).json()["objects"] == []
            assert m.get(f"/taxii2/api/collections/{cs[0]['id']}/objects/?added_after=junk", headers=H).status_code == 400
            post("verdict", id=ip, verdict="false_positive"); assert m.get("/feeds/ips.txt", headers=H).text == ""
            post("verdict", id=ip); assert m.get("/feeds/ips.txt", headers=H).text
            sql("UPDATE stix_objects SET data=data||jsonb_build_object('x_cti_last_reported',(current_date-28)::text) WHERE id=%s", (ip,))
            assert t.get("/api/object", params={"id": ip}).json()["score"] == 26                       # (93 + 10) halved twice
            post("settings/token", revoke=t.get("/api/settings").json()["tokens"][0]["id"]); assert m.get("/feeds/ips.txt", headers=H).status_code == 401


def test_settings_validation(web):
    with web() as t:
        signin(t); post = lambda p, **b: t.post("/api/settings/" + p, json=b).status_code
        assert post("asset", domain="acme.com.ly", authorization="x") == 400 and post("asset", domain="not a domain", authorization="company domain") == 400
        assert post("asset", domain="acme.com.ly", authorization="company domain") == 200 and sql("SELECT count(*) FROM run_requests")[0][0] == 4
        assert post("stack", lines="nonsense") == 400 and post("stack", lines="vendor,product\nMicrosoft, Exchange Server, 2019") == 200
        assert post("watch", kind="country", term="Libya") == 400 and post("watch", kind="country", term="LY") == 200
        assert t.post("/api/sources/run", json={"id": "kev"}).status_code == 200 and t.post("/api/sources/run", json={"id": "nvd"}).status_code == 400
        k = next(s for s in t.get("/api/sources").json() if s["id"] == "kev"); assert k["queued"] and k["enabled"]


def test_ransomware_lookalikes_and_brief(monkeypatch):
    from cti.connectors import lookalikes, ransomware
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.tld/x"); sent = []
    async def go():
        from datetime import datetime, timezone
        s = await Store.open()
        await s.q("INSERT INTO watch(kind,term) VALUES ('country','LY'),('sector','bank')")
        rows = [ransomware.normalize(r) for r in ({"victim": "Desert Co", "group": "qilin", "country": "LY", "discovered": "2026-12-20 10:00:00.123", "url": "javascript:alert(1)"}, {"post_title": "Other", "group_name": "play", "activity": "Retail"})]
        assert rows[0][8] == "" and ransomware.normalize({"x": 1}) is None
        await ransomware.alerts_for(s, rows, ["acme.tld"])
        assert [a["title"] for a in await s.q("SELECT title FROM alerts")] == ["Ransomware claim: Desert Co by qilin"]
        live = {"acne.tld"}
        async def fake(d, gate): return "192.0.2.1" if d in live else None
        ctx = {"store": s, "domains": ["acme.tld"]}
        assert await lookalikes.sync({}, ctx, fake) == 1 and len(await s.q("SELECT 1 FROM alerts")) == 1     # first scan is a silent baseline
        live.add("acme-login.tld")
        assert await lookalikes.sync({}, ctx, fake) == 1 and "acme-login.tld" in (await s.q("SELECT title FROM alerts WHERE source='lookalikes'"))[0]["title"]
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: sent.append(r.content) or httpx.Response(200))) as c:
            at = lambda h: datetime(2026, 12, 22, h, tzinfo=timezone.utc)
            assert not await ingester.daily_brief(s, {"enabled": True, "hour": 6}, c, at(5)) and await ingester.daily_brief(s, {"enabled": True, "hour": 6}, c, at(7)) and not await ingester.daily_brief(s, {"enabled": True, "hour": 6}, c, at(8))
        assert len(sent) == 1 and b"Threat brief" in sent[0]
        await s.close()
    asyncio.run(go())


def test_sync_connectors_keep_old_data_on_bad_file(monkeypatch):
    import gzip
    from cti.connectors import epss
    async def go():
        s = await Store.open()
        f = lambda n: gzip.compress(("#model\ncve,epss,percentile\n" + "".join(f"CVE-2026-{i:04},0.5,0.9\n" for i in range(n))).encode())
        size = 5
        monkeypatch.setattr(epss, "Fetcher", lambda: Fetcher(0, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=f(size))))))
        q = SimpleNamespace()
        assert await collector.run_once("epss", epss, {"min_rows": 5}, {}, s, q) == (5, None)
        size = 1
        n, err = await collector.run_once("epss", epss, {"min_rows": 5}, {}, s, q)
        assert "incomplete" in err and (await s.q("SELECT count(*) n FROM epss"))[0]["n"] == 5
        await s.close()
    asyncio.run(go())


def test_ai_uses_only_our_records(web, monkeypatch):
    from cti import ai
    seed(); asked = {}
    def h(r):
        asked.update(json.loads(r.content), key=r.headers.get("x-api-key"))
        return httpx.Response(200, json={"content": [{"type": "text", "text": "They use Industroyer [1]."}]})
    monkeypatch.setenv("AI_PROVIDER", "anthropic"); assert ai.status() is None
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    async def go():
        s = await Store.open()
        r = await ai.answer(s, "What malware does Voodoo Bear use?", httpx.AsyncClient(transport=httpx.MockTransport(h)))
        assert r["records"][0]["name"] == "Sandworm Team" and "Industroyer" in asked["messages"][0]["content"] and "tools" not in asked
        await s.close()
    asyncio.run(go())


def test_files_page(web):
    seed()
    with web() as t:
        send = lambda data, **m: t.post("/api/files", content=json.dumps({"name": "x.txt", **m}).encode() + b"\n" + data)
        assert send(b"x").status_code == 401
        signin(t)
        t.post("/api/settings/asset", json={"domain": "acme.test", "authorization": "company domain"})
        leak = b"\n".join(b"https://vpn.acme.test:p%c@acme.test:TopSecret%d" % (97 + i, i) for i in range(6)) + b"\nstranger@other.tld:TopSecret9\n"
        r = send(leak, name="leak.txt", save=True, staff="Pa <pa@acme.test>; pb@acme.test").json()
        assert r["kind"] == "Infostealer log" and len(r["ours"]) == 6 and r["saved"] == 6 and r["ours"][0]["staff"] is True and r["ours"][0]["sites"] == ["vpn.acme.test"] and r["seen_before"] is None
        assert "stranger" not in json.dumps(r) and "TopSecret" not in json.dumps(r)
        everything = json.dumps([sql(f"SELECT * FROM {x}") for x in ("exposures", "alerts", "file_reports", "audit")], default=str)
        assert "TopSecret" not in everything and "stranger" not in everything
        assert "pa@acme" not in json.dumps(sql("SELECT summary FROM file_reports")) and sql("SELECT count(*) FROM alerts WHERE source='breach'")[0][0] == 1
        again = send(leak, name="copy.txt").json()
        assert again["seen_before"]["by"] == "analyst" and again["saved"] == 0 and all(o["known"] for o in again["ours"])
        log = send(b"deny 45.155.205.233 login-bank.example CVE-2021-44228\nallow 93.184.216.34\n").json()
        assert log["ioc_known"] == 3 and log["iocs"][0]["score"] >= 90 and log["ours"] == [] and log["iocs"][-1]["id"] is None
        assert send(b"").status_code == 400 and send(b"PK\x03\x04junk").status_code == 400
        assert "pa@acme.test" in t.get("/api/exposure.csv").text and "pa@acme" not in t.get("/api/exposure").text and len(t.get("/api/files").json()) == 3
        with As(t) as v:
            t.post("/api/settings/user", json={"username": "sara", "password": "long enough 123", "role": "viewer"}); signin(v, "sara", "long enough 123")
            assert v.get("/api/exposure.csv").status_code == 403 and v.post("/api/files", content=b"{}\nx").status_code == 403 and v.get("/api/files").status_code == 200
