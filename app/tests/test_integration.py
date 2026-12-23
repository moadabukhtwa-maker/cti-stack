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


def test_guessing_cannot_lock_out_the_owner_or_the_team(web):
    from cti import auth
    with web() as t, As(t) as thief, As(t) as new_pc:
        assert signin(t).status_code == 200                                                              # this browser is now known for "analyst"
        got = [signin(thief, pw=f"guess{i}").status_code for i in range(12)]
        assert got == [401] * 8 + [429] * 4 and "Try again in 5 minutes" in signin(thief, pw="x").json()["detail"]
        assert signin(new_pc).status_code == 429 and signin(t).status_code == 200                        # unknown browsers wait, the owner's does not
        assert signin(t, "sara").status_code == 401                                                      # the device cookie counts for one account only
    auth.FAILS.clear()
    with web() as t:
        got = [signin(t, f"user{i}", "Winter2026!!").status_code for i in range(33)]                     # one password against many names
        assert got == [401] * 30 + [429] * 3


def test_parallel_guesses_are_all_counted():
    from cti import auth
    async def go():
        s = await Store.open(); await s.migrate(); auth.FAILS.clear()
        os.environ.setdefault("CONSOLE_USER", "analyst"); os.environ.setdefault("CONSOLE_PASSWORD", "pw")
        await auth.bootstrap(s)
        r = await asyncio.gather(*(auth.login(s, "analyst", f"g{i}", "10.0.0.9") for i in range(40)), return_exceptions=True)
        await s.close(); auth.FAILS.clear()
        return [x.status_code for x in r]
    r = asyncio.run(go())
    assert r.count(401) == 8 and r.count(429) == 32


def test_old_password_hashes_still_work_and_are_upgraded(web):
    import base64, hashlib
    with web() as t:
        old = base64.b64encode(b"s" * 16 + hashlib.scrypt(b"pw", salt=b"s" * 16, n=2 ** 14, r=8, p=1, dklen=32)).decode()
        sql("UPDATE users SET pw=%s WHERE username='analyst'", (old,))
        assert signin(t, pw="no").status_code == 401 and signin(t).status_code == 200
        assert sql("SELECT pw FROM users WHERE username='analyst'")[0][0].startswith("5$") and signin(t).status_code == 200


def test_upgrade_runs_once_and_does_not_touch_tables_in_use(web):
    async def go():
        s = await Store.open(); await s.migrate()
        with psycopg.connect(os.environ["DATABASE_URL"]) as busy:                                        # another part of the app is reading
            busy.execute("SELECT count(*) FROM alerts, stix_objects")
            await asyncio.wait_for(s.migrate(), 3)
        await s.close()
    asyncio.run(go())
    with web(): pass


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
        assert post("asset", domain="acme.com.ly", authorization="company domain") == 200 and sql("SELECT count(*) FROM run_requests")[0][0] == 6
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


def test_own_websites_in_shodan_and_leakix(web, monkeypatch):
    from cti.connectors import leakix, surface
    monkeypatch.setenv("SHODAN_API_KEY", "sekret"); monkeypatch.setenv("LEAKIX_API_KEY", "k2")
    asked, deny = [], []
    def h(r):
        asked.append(str(r.url)); host, path = r.url.host, r.url.path
        if host == "internetdb.shodan.io":
            return httpx.Response(200, json={"ip": "8.8.8.8", "ports": [443, 3389], "vulns": ["CVE-2020-0001"], "hostnames": [], "cpes": [], "tags": []})
        if host == "api.shodan.io":
            if deny: return httpx.Response(403)
            return httpx.Response(200, json={"subdomains": ["vpn", "*.x"]} if "/dns/" in path else {"ports": [22], "data": [{"port": 22, "product": "OpenSSH", "version": "8"}]})
        assert r.headers["api-key"] == "k2"
        leak = {"event_source": "GitConfigHttpPlugin", "ip": "8.8.8.8", "port": "443", "summary": "password=topsecret", "leak": {"severity": "high"}, "time": "2026-12-01T00:00:00Z"}
        return httpx.Response(200, json={"Services": None, "Leaks": [{**leak, "host": "www.acme.test"}, {**leak, "host": "other.tld"}]})
    async def dns(host, gate): return {"acme.test": "8.8.8.8", "vpn.acme.test": "8.8.8.8", "www.acme.test": "10.0.0.1"}.get(host)
    async def go():
        s = await Store.open(); await s.migrate()
        f = lambda: Fetcher(0, 0, httpx.AsyncClient(transport=httpx.MockTransport(h))); ctx = {"store": s, "domains": ["acme.test"]}
        assert await surface.sync({}, ctx, dns, f()) == 4 and await surface.sync({}, ctx, dns, f()) == 4 and await leakix.sync({}, ctx, f()) == 1
        deny.append(1)
        with pytest.raises(RuntimeError) as e: await surface.sync({}, ctx, dns, f())
        assert "sekret" not in str(e.value) and "403" in str(e.value)
        rows = await s.q("SELECT * FROM surface"); await s.close(); return rows
    rows = asyncio.run(go())
    assert len(rows) == 5 and "topsecret" not in repr(rows) and not any("other.tld" in repr(r) or "10.0.0.1" in repr(r) for r in rows)
    assert any("Remote Desktop" in r["what"] and r["severity"] == 65 for r in rows) and all("acme.test" in u or "8.8.8.8" in u for u in asked)
    with web() as t:
        signin(t); t.post("/api/settings/asset", json={"domain": "acme.test", "authorization": "company domain"})
        assert t.get("/api/exposure").json()["surface"][0]["source"] == "leakix"
        raw = b"\n".join(b"m.txt:1: c.txt:2: https://acme.test/in:20%02d:12%02d" % (i, i) for i in range(20))
        r = t.post("/api/files", content=b'{"name":"x.txt","save":true,"staff":"2001 2002, 2003"}\n' + raw).json()
        assert len(r["ours"]) == 20 and r["saved"] == 20 and sum(o["staff"] for o in r["ours"]) == 3 and r["findings"] and "1205" not in json.dumps(r["findings"])
        d = t.get("/api/exposure").json(); assert d["domains"][0]["domain"] == "acme.test" and d["accounts"][0]["account"].endswith("***")
        assert "1205" not in json.dumps(sql("SELECT row_to_json(e) FROM exposures e")) + json.dumps(sql("SELECT summary FROM file_reports"))


def test_cert_flow_from_leak_to_report(web, monkeypatch):
    from datetime import date
    with web() as t:
        signin(t); post = lambda p, **b: t.post("/api/" + p, json=b)
        rows = "Name\tArabic\tSector\tDomains\tContact\tEmail\tPhone\tImportance\nPortal Ministry\tوزارة\tGovernment\tportal.test\tAli\tali@portal.test\t1\tcritical\nUni One\tجامعة\tEducation\tuni1.test www.uni1b.test\nBad\t\t\tgov.ly\nThief\t\t\tuni1.test"
        r = post("orgs/import", text=rows).json(); assert r["added"] == 2 and len(r["problems"]) == 2 and "gov.ly" in r["problems"][0] and "Uni One" in r["problems"][1]
        post("orgs/import", text="uni one,,Education,,Sara,sara@uni1.test"); o = {x["name"]: x for x in t.get("/api/orgs").json()["rows"]}
        assert len(o) == 2 and o["Uni One"]["domains"] == ["uni1.test", "uni1b.test"] and o["Uni One"]["email"] and o["Portal Ministry"]["importance"] == 3
        line = lambda i, u, p: f"m.txt:{i}: c{i % 4}.txt:9: https://portal.test/login:{u}:{p}"
        L = [line(i, f"p{i}x@uni1.test", f"Zq{i}!longer") for i in range(10)] + [line(i, 2050000 + i, 7000 + i) for i in range(10)] + [line(i, f"z{i}@uni2.test", "Decryption failed.") for i in range(5)] + [line(1, "admin", "Secr3t!Word")]
        send = lambda L, name: t.post("/api/files", content=json.dumps({"name": name, "save": True}).encode() + b"\n" + "\n".join(L).encode()).json()
        r = send(L, "a.txt"); s = {x["name"]: x for x in r["split"]}
        assert s["Portal Ministry"]["accounts"] == 26 and s["Uni One"]["accounts"] == 10 and r["split"][0]["name"] == "Portal Ministry" and ["uni2.test", 5] in r["unregistered"]
        assert send(L, "a.txt")["split"][0]["notice"] == s["Portal Ministry"]["notice"] and len(t.get("/api/notices").json()) == 2                    # same file, same drafts
        i = s["Portal Ministry"]["notice"]; n = t.get(f"/api/notice?id={i}").json(); en, ar = n["text"]["en"], n["text"]["ar"]
        assert "Accounts: 26" in en and "10 accounts use a number of six digits" in en and "عدد الحسابات: 26" in ar and n["accounts"][0]["account"] == "admin" and "2050001" not in en + ar
        everything = json.dumps(sql("SELECT row_to_json(a) FROM notice_accounts a")) + json.dumps(n) + t.get(f"/api/notice.csv?id={i}").text
        assert "Secr3t" not in everything and "7003" not in everything and "longer" not in everything and "admin" in everything
        assert post("notice", id=i, status="sent").status_code == 400                                                                            # nobody to sign it yet
        post("team", name="Test CERT", name_ar="فريق", email="cert@cert.test"); assert "Test CERT found" in t.get(f"/api/notice?id={i}").json()["text"]["en"]
        assert post("notice", id=i, text_en="My own words").status_code == 200 and post("notice", id=i, status="fixed").status_code == 400 and post("notice", id=i, status="sent").status_code == 200
        n = t.get(f"/api/notice?id={i}").json(); assert n["text"]["en"] == "My own words" and (date.fromisoformat(n["due"]) - date.today()).days == 3 and post("notice", id=i, text_en="x").status_code == 400
        r2 = send(L[:20] + [line(2, "newone@uni1.test", "Gh7!kkkkk")], "b.txt"); s2 = {x["name"]: x for x in r2["split"]}
        assert s2["Portal Ministry"]["new"] == 1 and s2["Uni One"]["new"] == 1                                                                   # only what was not reported yet
        post("notice", id=i, status="fixed", note="done"); s3 = {x["name"]: x for x in send(L[:12], "c.txt")["split"]}
        assert s3["Portal Ministry"]["back"] == 12 and "again after an earlier fix: 12" in t.get(f"/api/notice?id={s3['Portal Ministry']['notice']}").json()["text"]["en"]
        u = s["Uni One"]["notice"]; post("notice", id=u, status="sent"); post("notice", id=u, due="2026-01-01")
        async def late():
            from cti.cert import overdue
            st = await Store.open(); a, b = await overdue(st), await overdue(st); await st.close(); return a, b
        assert asyncio.run(late()) == (1, 0) and t.get("/api/notices?state=late").json()[0]["late"]
        rep = t.get("/api/report").json(); assert rep["notices"] == 2 and rep["accounts"] == 36 and rep["fixed"] == 1 and rep["pins"] == 10 and rep["late"][0]["name"] == "Uni One" and t.get("/api/report?month=x").status_code == 400
        assert t.get("/api/orgs/find?q=https://www.uni1.test/a").json()[0]["org"]["name"] == "Uni One" and t.get("/api/orgs/find?q=x@nobody.test").json()[0]["org"] is None
        sql("INSERT INTO surface(source,domain,host,ip,port,what,severity,cves) VALUES ('shodan','uni1.test','vpn.uni1.test','8.8.8.8',443,'x',85,'{CVE-2020-0001}')")
        assert t.get("/api/orgs/find?q=cve-2020-0001").json()[0]["org"]["name"] == "Uni One" and any(x["exploited"] for x in t.get("/api/orgs").json()["rows"])
        with As(t) as v:
            post("settings/user", username="sara", password="long enough 123", role="viewer"); signin(v, "sara", "long enough 123")
            assert v.get(f"/api/notice?id={i}").status_code == 403 == v.get(f"/api/notice.csv?id={i}").status_code and v.post("/api/org", json={"name": "x"}).status_code == 403 and v.get("/api/report").status_code == 200


def test_two_step_sign_in(web):
    import time
    from cti import auth
    assert auth.totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1) == "287082"                                                                     # RFC 6238 test value
    with web() as t:
        signin(t); s = t.post("/api/two-step", json={"start": True}).json()["secret"]; now = int(time.time() // 30)
        assert t.post("/api/two-step", json={"code": "000000"}).status_code == 400 and not t.get("/api/me").json()["two_step"]
        assert t.post("/api/two-step", json={"code": auth.totp_code(s, now - 1)}).status_code == 200 and t.get("/api/me").json()["two_step"]
        inn = lambda c, pw="pw": t.post("/api/login", json={"user": "analyst", "password": pw, "code": c})
        for _ in range(12): r = signin(t); assert r.status_code == 401 and "authenticator" in r.json()["detail"]                                 # asking for the code is not a wrong attempt
        assert "authenticator" not in inn("", "bad").json()["detail"] and inn(auth.totp_code(s, now - 1)).status_code == 401                     # used codes are refused
        c = auth.totp_code(s, int(time.time() // 30)); assert inn(c).status_code == 200 and inn(c).status_code == 401
        for _ in range(9): r = inn("123456")
        assert r.status_code == 429
        assert s not in json.dumps(t.get("/api/settings").json(), default=str)


def test_hacked_server_flow():
    from cti import console
    from fastapi.testclient import TestClient
    from tests.test_hostcheck import pack, story
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
        c.execute("INSERT INTO stix_objects(id,type,name,data,event_date) VALUES ('indicator--1','indicator','6.6.6.6','{\"confidence\":90,\"x_cti_kind\":\"ipv4\"}',current_date)")
    with TestClient(console.app, base_url="http://desk", headers={"origin": "http://desk"}) as t:
        assert t.post("/api/login", json={"user": "analyst", "password": "pw"}).status_code == 200
        assert t.get("/api/check/script?os=linux").text.startswith("#!/bin/sh") and b"\r\n" in t.get("/api/check/script?os=windows").content
        org = t.post("/api/org", json={"name": "Uni One", "name_ar": "الجامعة", "domains": "uni-one.example", "sector": "Education"}).json()["id"]
        send = lambda body, **m: t.post("/api/checks", content=json.dumps({"name": "x.tar.gz", **m}).encode() + b"\n" + body)
        raw = pack(story()).getvalue()
        i = send(raw, org=str(org)).json()["id"]
        d = t.get(f"/api/check?id={i}").json()
        assert d["verdict"] == "broken" and d["org"] == "Uni One" and "الجامعة" in d["text"]["ar"] and any(f["key"] == "knownip" for f in d["findings"]) and not d["same"]
        j = send(raw).json()["id"]
        assert t.get(f"/api/check?id={j}").json()["same"][0]["id"] == i                      # the same attacker on two servers
        assert send(b"").status_code == 400 and send(b"\x1f\x8bbroken").status_code == 400 and send(b"PK\x03\x04bad").status_code == 400 and send(b"hello\n" * 9).status_code == 400
        assert send(raw[:len(raw) // 2]).status_code == 400 and send(raw, org="999").status_code == 400
        assert t.post("/api/check", json={"id": i, "text_en": "Edited"}).status_code == 200 and t.post("/api/check", json={"id": i, "status": "reported"}).status_code == 200
        d = t.get(f"/api/check?id={i}").json(); assert d["text"]["en"] == "Edited" and d["status"] == "reported"
        assert t.post("/api/check", json={"id": i, "text_en": "Later"}).status_code == 400 and t.post("/api/check", json={"id": i, "org": ""}).status_code == 400     # what was reported stays
        assert t.post("/api/check", json={"id": j, "text_en": "To Uni"}).status_code == 200 and t.post("/api/check", json={"id": j, "org": org}).status_code == 200
        assert t.get(f"/api/check?id={j}").json()["text"]["en"] != "To Uni" and send(raw, org="abc").status_code == 400 and t.post("/api/checks", content=b"[]\nx").status_code == 400
        case = t.post("/api/check", json={"id": i, "case": True}).json()["case"]
        assert "What most likely happened" in t.get(f"/api/case?id={case}").json()["summary"]
        assert len(t.get("/api/checks").json()) == 2 and t.post("/api/check", json={"id": j, "remove": True}).status_code == 200 and len(t.get("/api/checks").json()) == 1
        with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
            c.execute("INSERT INTO surface(source,domain,host,ip,port,what,severity,cves) VALUES ('shodan','uni-one.example','www.uni-one.example','5.6.7.8',443,'x',90,'{CVE-2026-1111}')")
        w = t.get("/api/warning?cve=cve-2026-1111").json()
        assert [o["name"] for o in w["orgs"]] == ["Uni One"] and "CVE-2026-1111" in w["text"]["ar"] and t.get("/api/warning?cve=x").status_code == 400
        t.post("/api/settings/user", json={"username": "view", "password": "long-enough-password", "role": "viewer"})
    with TestClient(console.app, base_url="http://desk", headers={"origin": "http://desk"}) as t:
        assert t.post("/api/login", json={"user": "view", "password": "long-enough-password"}).status_code == 200
        assert t.get("/api/checks").status_code == 200 and t.get(f"/api/check?id={i}").status_code == 403 and t.get("/api/check/script?os=linux").status_code == 403 and send_viewer(t) == 403


def send_viewer(t):
    return t.post("/api/checks", content=b'{"name":"x"}\nhello').status_code


def test_phishing_email_page():
    from cti import console
    from fastapi.testclient import TestClient
    from tests.test_mailcheck import make
    with TestClient(console.app, base_url="http://desk", headers={"origin": "http://desk"}) as t:
        assert t.post("/api/mail", content=make()).status_code == 401
        assert t.post("/api/login", json={"user": "analyst", "password": "pw"}).status_code == 200
        t.post("/api/org", json={"name": "Bank One", "domains": "bank-one.example"})
        r = t.post("/api/mail", content=make("Bank One <a@bank-0ne.example>")).json()
        assert r["verdict"] == "bad" and r["imitates"] == ["Bank One"] and "TLP:GREEN" in r["text"]["en"]
        assert t.post("/api/mail", content=b"hello").status_code == 400 and t.post("/api/mail", content=make(files=[("a.bin", b"x" * 3_000_000)])).status_code == 200


def test_an_organisation_sees_only_its_own_websites():
    from cti.cert import split
    a = {"email": "x@gov.example", "sites": ["mail.gov.example", "my.bank.example", "clinic.example"]}
    r = split([a], {"gov.example": 1, "bank.example": 2, "clinic.example": 3})
    assert r[1][0]["sites"] == ["mail.gov.example"] and r[2][0]["sites"] == ["my.bank.example"] and r[3][0]["sites"] == ["clinic.example"]
