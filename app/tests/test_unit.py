import asyncio, base64, hashlib, json
from datetime import date

import httpx, pytest, stix2
from cti import breach, darkweb, extract as ex
from cti.common import Fetcher, bundle, in_scope, owned_domains
from cti.connectors import circl_pdns, kev, nvd, rss
from cti.ingester import mention_to_stix

KEV = {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Apache Log4j2 RCE",
       "dateAdded": "2021-12-10", "shortDescription": "JNDI", "requiredAction": "Patch", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"}


def onion(seed=b"a"):
    pk = hashlib.sha256(seed).digest()
    c = hashlib.sha3_256(b".onion checksum" + pk + b"\x03").digest()[:2]
    return base64.b32encode(pk + c + b"\x03").decode().lower() + ".onion"


def valid(b):
    from pycti import OpenCTIStix2Splitter
    n, incompatible, _ = OpenCTIStix2Splitter().split_bundle_with_expectations(json.loads(json.dumps(b)), False, None)
    assert not incompatible and n == len(b["objects"])
    stix2.parse(json.dumps(b), allow_custom=True)


def test_scope_needs_authorization():
    cfg = {"assets": [{"domain": "a.tld", "authorization": "owner"}, {"domain": "b.tld", "authorization": "CHANGE ME: x"}, {"domain": "c.tld"}]}
    assert owned_domains(cfg) == {"a.tld"}
    assert in_scope("x.a.tld", {"a.tld"}) and not in_scope("nota.tld", {"a.tld"})


def test_connectors_emit_valid_stix():
    k = kev.normalize(KEV)
    assert k.alerts[0].severity == 85
    n = nvd.normalize({"id": "CVE-2026-1", "published": "2026-01-01T00:00:00.000", "lastModified": "2026-01-02T00:00:00.000", "descriptions": [{"lang": "en", "value": "x"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "v"}}]}})
    r = rss.normalize({"link": "https://x.tld/1", "title": "Bug cve-2026-1234", "summary": "<b>hi</b>", "published_parsed": (2026, 1, 1, 0, 0, 0, 0, 1, 0)}, "Feed")
    p = circl_pdns.normalize({"rrtype": "A", "rrname": "a.tld.", "rdata": "8.8.8.8", "time_first": 1700000000, "time_last": 1700000000}, "a.tld")
    for i in (k, n, r, p):
        valid(bundle(i.objects))
    assert rss.normalize({"link": "javascript:alert(1)", "title": "x", "published_parsed": (2026, 1, 1, 0, 0, 0, 0, 1, 0)}, "F") is None


def test_fetcher_retries_and_honours_retry_after():
    calls = []
    def h(req):
        calls.append(1)
        return httpx.Response(429, headers={"Retry-After": "0"}) if len(calls) == 1 else httpx.Response(503) if len(calls) == 2 else httpx.Response(200, json=1)
    f = Fetcher(0, 5, httpx.AsyncClient(transport=httpx.MockTransport(h)), base_delay=0.01)
    assert asyncio.run(f.get("https://x.tld")).json() == 1 and len(calls) == 3
    g = Fetcher(0, 1, httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500))), base_delay=0.01)
    with pytest.raises(RuntimeError):
        asyncio.run(g.get("https://x.tld/?key=SECRET"))


def test_breach_parsing_drops_secret_and_scope():
    d = {"a.tld"}
    x = breach.parse_leaker(json.dumps({"source": "Hudson Rock", "email": "Bob@a.tld", "password": "hunter2"}), d)
    assert x.kind == "stealer" and "hunter2" not in repr(x)
    assert breach.parse_leaker(json.dumps({"source": "leakcheck", "email": "bob@other.tld", "password": "x"}), d) is None
    assert breach.parse_combo("bob@a.tld:p:w;1", d).kind == "plaintext"
    assert breach.parse_combo("bob@a.tld:5f4dcc3b5aa765d61d8327deb882cf99", d).kind == "hash"
    assert breach.parse_combo("bob@a.tld:$2b$12$abcdefghijklmnopqrstuv", d).kind == "hash"
    k = lambda line: breach.parse_combo(line, d).kind
    assert k("https://shop.tld/login:bob@a.tld:Pw1") == "stealer" == k("shop.tld:bob@a.tld:Pw1") and k("bob@a.tld") == "none"
    assert k("7,bob@a.tld,Bob,Tripoli") == "none" and k("7,bob@a.tld,Bob,5f4dcc3b5aa765d61d8327deb882cf99") == "hash" and k('"bob@a.tld","Pw1"') == "plaintext"
    assert breach.parse_combo("bob@a.tld.evil.com:x", d) is None and breach.parse_combo("garbage", d) is None


def test_scores():
    r = lambda k, d=None, e="bob@a.tld": {"email": e, "kind": k, "breach_date": d}
    t = date(2026, 12, 22)
    fresh, old = breach.account_score([r("stealer", date(2026, 12, 1))], t), breach.account_score([r("stealer", date(2015, 1, 1))], t)
    assert fresh == 80 and old == 24
    assert breach.account_score([r("none", None, "admin@a.tld")], t) > breach.account_score([r("none")], t)
    assert 0 == breach.domain_score([]) < breach.domain_score([80]) < breach.domain_score([80] * 20) <= 100


def test_entities_checksums():
    good = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    e = ex.extract(good + " 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5 hxxps://evil[.]example/x 10.0.0.1 8.8.8[.]8 " + onion() + " " + "a" * 56 + ".onion Telegram: @bad_actor")
    assert len(e["btc"]) == 3 and e["ipv4"] == ["8.8.8.8"] and e["domain"] == ["evil.example"] and e["onion"] == [onion()] and e["alias"] == ["telegram:bad_actor"]


def test_match_redacts():
    s = ex.match("sale bob@acme.tld:Winter2026! and carol@acme.tld:pw end", [{"term": "acme.tld", "label": "d", "severity": 80}])[0]["snippet"]
    assert "Winter2026" not in s and "bob@" not in s and ":pw" not in s, s
    pad = "x " * 57
    s = ex.match(f"bob@acme.tld:SuperSecret9 {pad}Acme Corp", [{"term": "Acme Corp", "label": "d"}])[0]["snippet"]
    assert "Secret9" not in s, s
    s = ex.match("https://acme.tld:8443/login:bob:Pw77 ok", [{"term": "acme.tld", "label": "d"}])[0]["snippet"]
    assert "Pw77" not in s and "bob" not in s and "8443/login" in s, s
    assert "redacted value" in ex.match("bob@acme.tld:Acme", [{"term": "bob@acme.tld", "label": "d"}])[0]["snippet"]
    assert not ex.match("megacme.tld", [{"term": "acme.tld", "label": "d"}])


def test_onion_allowlist():
    assert darkweb.allowed(f"http://{onion()}/x")
    for bad in ("http://example.com", f"http://{'a'*56}.onion", f"ftp://{onion()}", f"http://{onion()}.evil.com", f"http://u:p@{onion()}/"):
        assert not darkweb.allowed(bad), bad


def test_onion_fetch_limits():
    a, b = onion(), onion(b"b")
    def h(r):
        p = r.url.path
        if p == "/off": return httpx.Response(302, headers={"location": f"http://{b}/"})
        if p == "/img": return httpx.Response(200, headers={"content-type": "image/png"}, content=b"x")
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"y" * 5000)
    run = lambda p: asyncio.run(darkweb.fetch(f"http://{a}{p}", 1000, httpx.AsyncClient(transport=httpx.MockTransport(h))))
    assert len(run("/")) == 1000
    for p in ("/off", "/img"):
        with pytest.raises(ValueError):
            run(p)


def test_mention_is_valid_stix():
    wl = [{"term": "Acme", "label": "Co", "severity": 70}]
    assert darkweb.analyse(f"http://{onion()}/", "<p>nothing</p>", wl) is None
    rec = darkweb.analyse(f"http://{onion()}/", "<title>t</title><p>Acme 8.8.8.8 CVE-2026-1234 " + "a" * 64 + " 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa</p>", wl)
    b = mention_to_stix(rec)
    valid(b)
    assert {"report", "file", "cryptocurrency-wallet", "vulnerability", "ipv4-addr", "url"} == {o["type"] for o in b["objects"]}


def test_socks_gets_hostname_and_fresh_identity(monkeypatch):
    """No local DNS lookup, and a new username (so a new Tor circuit) per visit."""
    seen = []
    async def socks(r, w):
        await r.readexactly((await r.readexactly(2))[1]); w.write(b"\x05\x02")
        u = await r.readexactly((await r.readexactly(2))[1]); await r.readexactly((await r.readexactly(1))[0]); w.write(b"\x01\x00")
        atyp = (await r.readexactly(4))[3]; h = await r.readexactly((await r.readexactly(1))[0]); await r.readexactly(2)
        seen.append((atyp, h.decode(), u)); w.write(b"\x05\x00\x00\x01" + bytes(6))
        await r.readuntil(b"\r\n\r\n"); w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nhi"); await w.drain(); w.close()
    monkeypatch.setenv("TOR_HOST", "127.0.0.1")
    async def go():
        async with await asyncio.start_server(socks, "127.0.0.1", 9050):
            for _ in range(2):
                assert await darkweb.fetch(f"http://{onion()}/", 100) == "hi"
    asyncio.run(go())
    assert [x[:2] for x in seen] == [(3, onion())] * 2 and seen[0][2] != seen[1][2]


def test_versions():
    from cti.intel import check, ver
    assert ver("10.0") == ver("10") and ver("7.4.10") > ver("7.4.9") and ver("1.0a") != ver("1.0")
    r = [["", "7.4.0", "", "", "7.4.5"]]
    assert check("7.4.3", r) == "affected" and check("7.4.5", r) is None and check("", r) == "check" and check("7.4.3", [[""] * 5]) == "check"
    assert check("7.6.1", [["7.6.1", "", "", "", ""]]) == "affected" and check("7.6.2", [["7.6.1", "", "", "", ""]]) is None


def test_words_match_whole_products():
    from cti.common import words
    assert words("exchange_server") in words("microsoft", "exchange_server") and words("ios") not in words("fortinet", "fortios")


def test_merge_keeps_both_sources():
    from cti.common import merge
    a = {"labels": ["x"], "x_cti_sources": ["a"], "confidence": 90, "created": "2020", "description": "long text"}
    m = merge(a, {"labels": ["y"], "x_cti_sources": ["b"], "confidence": 50, "created": "2024", "description": ""})
    assert m["labels"] == ["x", "y"] and m["confidence"] == 90 and m["created"] == "2020" and m["description"] == "long text"
    assert merge(a, {"x_cti_sources": ["a"], "confidence": 40})["confidence"] == 40          # the same source may lower its own score


def test_ioc_paste():
    e = dict((v, k) for k, v in ex.iocs("mail from x@bad.example via hxxps://a[.]example/p.exe), hash " + "a" * 64 + " run setup.exe on srv.local C:\\x\\evil.dll 192.168.1.1 8.8.4[.]4"))
    assert e == {"https://a.example/p.exe": "url", "8.8.4.4": "ipv4", "a.example": "domain", "bad.example": "domain", "a" * 64: "sha256"}


def test_lookalike_variants():
    from cti.connectors.lookalikes import variants
    v = variants("acme.com.ly")
    assert v["acne.com.ly"] == "similar letter" and "acme-login.com.ly" in v and "acme.com" in v and "acme.com.ly" not in v and all(not d.startswith("-") for d in v)


def test_blocklist_never_contains_big_providers():
    from cti import feeds
    feeds.S["own"] = {"acme.tld"}
    ok = lambda k, v: asyncio.run(feeds.allowed(None, k, v))
    assert not ok("ipv4", "8.8.8.8") and not ok("ipv4", "10.0.0.1") and ok("ipv4", "45.155.205.233") and not ok("domain", "google.com") and not ok("domain", "x.acme.tld") and ok("domain", "evil.example")


def test_enrichment_errors_are_plain(monkeypatch):
    from cti import enrich
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    class Db:
        async def q(self, *a): return []
    def h(r): return httpx.Response(429) if "abuseipdb" in r.url.host else httpx.Response(200, json={"ports": [22], "hostnames": [], "tags": [], "vulns": []})
    d = asyncio.run(enrich.enrich(Db(), "ipv4", "8.8.8.8", httpx.AsyncClient(transport=httpx.MockTransport(h))))
    assert d[0]["facts"] == [["Open ports", "22"]] and d[1]["verdict"] == "error" and "limit" in d[1]["facts"][0][1]


def test_kev_falls_back_to_the_copy_on_github(monkeypatch):
    import asyncio
    asked = []

    class Fake:
        def __init__(self, **k): pass

        async def get(self, url):
            asked.append(url)
            if "cisa.gov/" in url:
                raise RuntimeError("giving up")
            return type("R", (), {"json": lambda s: {"vulnerabilities": [KEV]}})()
    monkeypatch.setattr(kev, "Fetcher", Fake)

    async def run():
        return [i async for i in kev.collect({}, {})]
    assert len(asyncio.run(run())) == 1 and asked[1] == kev.MIRROR
