"""Runs every enabled clearnet connector on its own schedule."""
import asyncio, contextlib, ctypes, gc, importlib, random
from .common import Store, bundle, load_config, log

BATCH = 200
HEAVY, TURN = {"mitre", "sigma", "exploits", "epss", "phishing_db"}, asyncio.Lock()     # large files are read one at a time


def give_back():
    """Python keeps freed memory for itself. Return it to the computer after each run."""
    gc.collect()
    with contextlib.suppress(OSError, AttributeError):
        ctypes.CDLL("libc.so.6").malloc_trim(0)


async def run_once(name, module, conf, ctx, store, queue):
    run_id = (await store.q("INSERT INTO runs(connector) VALUES (%s) RETURNING id", (name,)))[0]["id"]
    ok = await store.q("SELECT max(started_at) AS at FROM runs WHERE connector=%s AND error IS NULL AND finished_at IS NOT NULL", (name,))
    ctx = {**ctx, "store": store, "last_ok": ok[0]["at"]}
    if hasattr(module, "sync"):
        n, err = 0, None
        try:
            n = await module.sync(conf, ctx)
        except Exception as e:
            err = f"{type(e).__name__}: {e}"[:500]
            log.error("%s failed: %s", name, err)
        await store.q("UPDATE runs SET finished_at=now(),new_items=%s,error=%s WHERE id=%s", (n, err, run_id))
        log.info("%s: %d rows", name, n)
        return n, err
    known = {(r["scope"], r["key"]): r["fingerprint"] for r in await store.q(
        "SELECT scope,key,fingerprint FROM seen WHERE connector=%s", (name,))}
    baselined = {scope for scope, _ in known}
    new, batch, err = 0, [], None

    async def flush():
        nonlocal new
        objects = [o for i in batch if known.get((i.scope, i.key)) != i.fingerprint for o in i.objects]
        if objects:
            await queue.publish(bundle(objects))
        for i in batch:   # state is written only after the broker confirmed the bundle
            if known.get((i.scope, i.key)) != i.fingerprint:
                new += 1
                if i.scope in baselined or getattr(module, "ALERT_ON_FIRST_RUN", False):
                    for a in i.alerts:
                        await store.add_alert(a)
            await store.q("INSERT INTO seen(connector,scope,key,fingerprint) VALUES (%s,%s,%s,%s) "
                          "ON CONFLICT (connector,scope,key) DO UPDATE SET fingerprint=excluded.fingerprint,last_seen=now()",
                          (name, i.scope, i.key, i.fingerprint))
        batch.clear()

    try:
        async for item in module.collect(conf, ctx):
            batch.append(item)
            if len(batch) >= BATCH:
                await flush()
        await flush()
    except Exception as e:
        err = f"{type(e).__name__}: {e}"[:500]
        log.error("%s failed: %s", name, err)
    await store.q("UPDATE runs SET finished_at=now(),new_items=%s,error=%s WHERE id=%s", (new, err, run_id))
    log.info("%s: %d new", name, new)
    return new, err


async def loop(name, conf, cfg, store, queue, first_delay=0):
    module = importlib.import_module(f"cti.connectors.{name}")
    await asyncio.sleep(first_delay)
    while True:
        try:
            await store.q("DELETE FROM run_requests WHERE connector=%s", (name,))
            async with TURN if name in HEAVY else contextlib.nullcontext():
                _, err = await run_once(name, module, conf, {"domains": sorted(await store.domains(cfg))}, store, queue)
        except Exception:
            log.exception("%s: storage or queue unavailable", name)
            err = True
        give_back()
        interval = conf.get("interval", 3600)
        left = (min(interval, 900) if err and "is not set" not in str(err) else interval) * random.uniform(0.95, 1.05)
        while left > 0:                       # "Run now" in the console ends the wait early
            await asyncio.sleep(min(10, left))
            left -= 10
            try:
                if await store.q("SELECT 1 FROM run_requests WHERE connector=%s", (name,)):
                    break
            except Exception:
                pass


async def main():
    from .queue import Queue
    cfg = load_config()
    store, queue = await Store.open(), await Queue().connect()
    await store.migrate()
    enabled = {n: c for n, c in cfg["connectors"].items() if c.get("enabled")}
    log.info("enabled connectors: %s", ", ".join(enabled) or "none")
    # Runs cut short by a restart would otherwise show as "running" forever.
    await store.q("UPDATE runs SET finished_at=now(),error='interrupted by a restart' WHERE finished_at IS NULL")
    await asyncio.gather(*(loop(n, c, cfg, store, queue, i * 2) for i, (n, c) in enumerate(enabled.items())), asyncio.Event().wait())


if __name__ == "__main__":
    asyncio.run(main())
