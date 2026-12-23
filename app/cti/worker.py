"""Reads hostile files in a process of its own, with a limit on time and memory and without any key or password in its environment.

Parent and worker talk over pipes: the file in pieces (length, then bytes, length 0 ends it), a line of JSON with the names to look up,
a line of JSON with the answers, and then the result. If a file is made to hang or fill the memory, only this process dies.
"""
import asyncio, io, json, os, signal, struct, sys

MEMORY, SECONDS = 420_000_000, 600


class Pieces(io.RawIOBase):
    def __init__(self, f):
        self.f, self.left, self.done = f, 0, False

    def readable(self):
        return True

    def readinto(self, b):
        if self.done:
            return 0
        if not self.left:
            self.left = struct.unpack(">I", self.f.read(4))[0]
            if not self.left:
                self.done = True
                return 0
        d = self.f.read(min(len(b), self.left))
        if not d:
            raise EOFError("The upload stopped.")
        self.left -= len(d)
        b[:len(d)] = d
        return len(d)


def host(f):
    from .hostcheck import Check
    c = Check()
    if f.peek(4)[:4] == b"PK\x03\x04":
        z = io.BytesIO()
        while d := f.read(1 << 20):
            z.write(d)
            if z.tell() > 150_000_000:
                raise ValueError("The zip is larger than 150 MB. Send the web logs separately as .gz.")
        c.read_zip(z)
    else:
        c.read(f)
    while f.read(1 << 20):                      # a tar can end before the upload does
        pass
    if not (c.lines or c.auth_lines or c.sections or c.count["scripts"]):
        raise ValueError("It holds no web log, sign-in log, website file or report from our script.")
    return list({*c.attack_ips, *c.fails, *c.peers, *(k[0] for k in c.accepted)})[:100_000], lambda a: c.finish(a["known"])


def mail(f):
    from .mailcheck import Mail
    m = Mail(f.read())
    names = [*(x for l in m.links.values() for x in (l["url"], l["host"])), *(x["sha256"] for x in m.files), *(p["ip"] for p in m.path() if p["ip"])]
    return list(dict.fromkeys(names))[:3000], lambda a: m.judge(a["owned"], a["known"])


def main(kind):
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (SECONDS, SECONDS))
    raw, out = sys.stdin.buffer, sys.stdout.buffer
    say = lambda d: (out.write(json.dumps(d).encode() + b"\n"), out.flush())
    try:
        if kind == "mail":
            signal.alarm(30)
        ask, finish = {"host": host, "mail": mail}[kind](io.BufferedReader(Pieces(raw), 1 << 16))
        signal.alarm(0)
        say({"ask": ask})
        a = json.loads(raw.readline())
        signal.alarm(60)
        say({"result": finish(a)})
    except MemoryError:
        os.write(1, b'{"error": "It needs too much memory to read. Send it in smaller parts."}\n')
    except RecursionError:
        say({"error": "It is nested too deeply."})
    except (ValueError, EOFError, OSError) as e:
        say({"error": str(e)[:300]})
    except Exception as e:
        say({"error": f"It may be damaged ({type(e).__name__})."})


async def run(kind, chunks, answer):
    """chunks: async iterator of bytes. answer(names) returns what the worker needs to finish. Raises ValueError with a text for the person."""
    env = {k: os.environ[k] for k in ("PATH", "PYTHONPATH", "LANG", "SYSTEMROOT") if k in os.environ}
    from pathlib import Path
    p = await asyncio.create_subprocess_exec(sys.executable, "-m", "cti.worker", kind, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                                             env=env, cwd=Path(__file__).parent.parent, limit=80_000_000)

    async def line():
        try:
            raw = await asyncio.wait_for(p.stdout.readline(), SECONDS)
        except asyncio.TimeoutError:
            raise ValueError("It took too long to read. It may be made to block the check. Send it in smaller parts.")
        if not raw:
            raise ValueError("Reading it had to be stopped, because it took too long or too much memory. It may be made to block the check.")
        d = json.loads(raw)
        if "error" in d:
            raise ValueError(d["error"])
        return d
    try:
        try:
            async for c in chunks:
                if c:
                    p.stdin.write(struct.pack(">I", len(c)) + c)
                    await p.stdin.drain()
            p.stdin.write(struct.pack(">I", 0))
            await p.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass                                # it gave up early; its reason is waiting in the other pipe
        ask = (await line())["ask"]
        p.stdin.write(json.dumps(await answer(ask)).encode() + b"\n")
        await p.stdin.drain()
        return (await line())["result"]
    except (BrokenPipeError, ConnectionResetError):
        raise ValueError("Reading it had to be stopped.")
    finally:
        if p.returncode is None:
            try:
                p.kill()
            except ProcessLookupError:
                pass
        await p.wait()


if __name__ == "__main__":
    main(sys.argv[1])
