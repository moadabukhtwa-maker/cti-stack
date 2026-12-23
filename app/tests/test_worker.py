"""Files made to hang or fill the desk. Each one was found by a review and proven before it was fixed."""
import asyncio, io, struct, tarfile, time, gzip

import pytest
from cti import worker
from tests.test_hostcheck import pack, story
from tests.test_mailcheck import make, zipped


def go(kind, raw, extra=None):
    async def chunks():
        for i in range(0, len(raw), 65536):
            yield raw[i:i + 65536]

    async def answer(names):
        return {"known": {}, "owned": {}, **(extra or {})}
    t = time.time()
    return asyncio.run(worker.run(kind, chunks(), answer)), time.time() - t


def test_normal_files():
    assert go("host", pack(story()).getvalue())[0]["verdict"] == "broken" and go("mail", make())[0]["verdict"] == "clear"
    for raw in (b"", b"hello", b"PK\x03\x04x", b"\x1f\x8bxx"):
        with pytest.raises(ValueError):
            go("host", raw)
        with pytest.raises(ValueError):
            go("mail", raw)


@pytest.mark.parametrize("name,body", [("a.php", "<?php ev" + "al(" + " " * 20_000), ("a.php", "<?php ev" + "al(" + "@ " * 100_000), ("a.jsp", "<%" * 20_000), ("a.php", "<?php $a=$_GET[1];" * 9000), ("a.aspx", "<%@ Request " + "Assembly " * 60_000), ("a.php", "$_SESSION[ base64_decode " * 20_000)])
def test_slow_scripts_are_stopped(name, body):
    r, t = go("host", pack([("files/www/" + name, body)]).getvalue())
    assert t < 9 and r["verdict"]


@pytest.mark.parametrize("raw", [make(html='<meta content="' + "url=" * 20_000 + ' ">'), make(files=[("a.docx", zipped(**{"[Content_Types]__xml": b"", "word/_rels/x__rels": b'Type="/frame"' * 16_000}))]), make(html="<a href='" * 50_000)])
def test_slow_emails_are_stopped(raw):
    assert go("mail", raw)[1] < 12


def test_memory_bombs():
    h = tarfile.TarInfo("x"); h.type, h.size = tarfile.GNUTYPE_LONGNAME, 400_000_000
    f = io.BytesIO()
    with gzip.open(f, "wb", 1) as g:
        g.write(h.tobuf(tarfile.GNU_FORMAT))
        for _ in range(400):
            g.write(b"a" * 1_000_000)
    with pytest.raises(ValueError):
        go("host", f.getvalue())
    lines = "#CTI-CHECK 1 linux\n### web\n" + "".join(f"1|1|1|u|/w/{i}.php\n" for i in range(600_000))
    assert go("host", pack([("report.txt", lines)]).getvalue())[0]["verdict"] == "nothing"


def test_the_worker_gets_no_secrets(monkeypatch):
    monkeypatch.setenv("CONSOLE_PASSWORD", "x")
    seen = {}
    real = asyncio.create_subprocess_exec

    async def spy(*a, **k):
        seen.update(k["env"]); return await real(*a, **k)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    go("mail", make())
    assert "CONSOLE_PASSWORD" not in seen and "DATABASE_URL" not in seen


def test_a_lost_connection_ends_the_worker():
    async def run():
        async def chunks():
            yield b"a" * 1000
            raise ConnectionError("gone")
        with pytest.raises(ConnectionError):
            await worker.run("host", chunks(), None)
    asyncio.run(run())
