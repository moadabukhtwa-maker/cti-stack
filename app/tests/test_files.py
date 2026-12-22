import asyncio, gzip, io, json, zipfile

import pytest
from cti.breach import classify
from cti.files import Analyser, as_text, ioc_kind, unzip


def run(data, domains=("acme.test",), staff=(), step=7777):
    a = Analyser(domains, staff)
    for i in range(0, len(data), step):
        a.feed(data[i:i + step])
    return a.close()


def test_classify_formats():
    k = lambda s: classify(s)[:3]
    assert k("bob@a.tld:Pw1") == ("bob@a.tld", "plaintext", "") and k("https://vpn.a.tld:8443/login:bob@a.tld:Pw1") == ("bob@a.tld", "stealer", "vpn.a.tld")
    assert k('{"email": "bob@a.tld", "password": "Pw1"') == ("bob@a.tld", "plaintext", "") and k('"password":"5f4dcc3b5aa765d61d8327deb882cf99","email":"bob@a.tld"')[1] == "hash"
    assert k("(7,'bob@a.tld','Bob','5f4dcc3b5aa765d61d8327deb882cf99'")[1] == "hash"
    assert k("bob@a.tld") == ("bob@a.tld", "none", "") and classify("no address here") is None


def test_combo_list_is_sorted_and_strangers_are_only_counted():
    rows = [f"user.{chr(97 + i % 26)}{chr(97 + i // 26 % 26)}{chr(97 + i // 676)}@{d}:Secret{i}" for i in range(3000) for d in [["gmail.com", "yahoo.com", "mail.ru", "shop.tld"][i % 4]]]
    a = run("\n".join(rows + ["boss@acme.test:Hunter2!"] + rows[:2500]).encode())
    kind, trust, signs, dup, _ = a.judge()
    assert kind == "Combo list" and trust == "Probably recycled" and 40 <= dup <= 50 and a.lines == 5501
    assert list(a.ours) == ["boss@acme.test"] and a.kinds["plaintext"] == 5501 and a.mail_domains["gmail.com"] > 700
    left = repr({k: v for k, v in vars(a).items() if k not in ("bitmap", "head")})
    assert "Hunter2" not in left and "Secret1" not in left and "user.aaa" not in left


def test_stealer_log_and_staff_check():
    a = run("\n".join(f"https://vpn.acme.test/login:p{chr(97 + i)}x@acme.test:Pw{i}" for i in range(20)).encode(), staff=[f"p{chr(97 + i)}x@acme.test" for i in range(12)])
    kind, trust, signs, *_ = a.judge()
    assert kind == "Infostealer log" and trust == "Probably genuine" and any("12 of 20" in t for _, t in signs) and a.ours["pax@acme.test"]["sites"]["vpn.acme.test"] == 1


def test_a_recent_date_alone_proves_nothing():
    from datetime import date
    rows = [f"https://vpn.acme.test:n{chr(97 + i % 26)}{chr(97 + i // 26)}@acme.test:Pw{i}" for i in range(60)] + [str(date.today())]
    kind, trust, signs, *_ = run("\n".join(rows).encode()).judge()
    assert trust == "Cannot tell" and any("newest date" in t for _, t in signs) and any("staff list" in t for _, t in signs)


def test_made_up_file_is_flagged():
    a = run("\n".join(f"user{i}@acme.test:123456" for i in range(500)).encode())
    kind, trust, signs, *_ = a.judge()
    assert kind.startswith("Accounts of one organisation") and trust == "Probably made up or padded"


def test_sql_json_and_giant_lines():
    sql = "INSERT INTO u VALUES " + ",".join(f"({i},'n{chr(97 + i % 26)}@corp.tld','{i:032x}','2019-03-04')" for i in range(900)) + ";"
    a = run(sql.encode())
    assert a.lines == 900 and a.kinds["hash"] == 900 and a.newest == "2019-03-04" and a.judge()[0].endswith("corp.tld")
    j = json.dumps([{"email": f"n{i}@corp.tld", "password": "x" + str(i)} for i in range(300)])
    assert run(j.encode()).kinds["plaintext"] == 300
    assert run(b"A" * 3_000_000 + b"\nbob@acme.test:x").lines >= 2


def test_log_iocs_and_table():
    a = run(b"GET hxxp://evil[.]example/a.php from 45.155.205.233\n10.0.0.1 ok setup.exe 45.155.205.233 CVE-2021-44228\n" * 50)
    assert not a.leaky and a.iocs[("ipv4", "45.155.205.233")] == 100 and a.iocs[("url", "http://evil.example/a.php")] == 50 and ("ipv4", "10.0.0.1") not in a.iocs
    assert ioc_kind("setup.exe") is None and ioc_kind("999.1.1.1") is None
    t = run(("name;ip;when\n" + "".join(f"host{i};8.8.{i}.1;2026-01-{i % 28 + 1:02}\n" for i in range(60))).encode())
    assert [(c["name"], c["type"]) for c in t.columns()] == [("name", "text"), ("ip", "IP address"), ("when", "date")] and t.judge()[0] == "Table"


def test_gzip_zip_and_office_files():
    raw = b"\n".join(b"bob%d@acme.test:pw%d" % (i, i) for i in range(5000))
    assert run(gzip.compress(raw), step=100).lines == 5000
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a/leak.txt", raw); z.writestr("pic.png", b"x")
    a = Analyser(["acme.test"]); assert unzip(b.getvalue(), a) == 1 and a.close().lines == 5000
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("xl/workbook.xml", "x")
    with pytest.raises(ValueError, match="CSV"):
        unzip(b.getvalue(), Analyser())


def test_empty_and_binary_do_not_crash():
    for d in (b"\n\n", bytes(range(256)) * 50, b"\x1f\x8b"):
        assert isinstance(run(d).judge()[0], str)
