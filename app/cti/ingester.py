"""Queue -> OpenCTI, spool -> queue + alerts, notifications, daily retention purge."""
import asyncio, json, os, smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

import httpx
from .cert import overdue
from .common import Alert, Store, bundle, load_config, log, sco
from .darkweb import allowed
from .intel import brief, brief_text, changed, correlate

SPOOL = Path(os.getenv("SPOOL", "/spool"))
WALLET = ("btc", "eth", "xmr")


def mention_to_stix(rec):
    from pycti import Report, Vulnerability
    ts, ent = rec["collected_at"], rec["entities"]
    base = {"spec_version": "2.1", "created": ts, "modified": ts}
    objs = [sco("url", value=rec["url"])]
    objs += [sco("ipv4-addr", value=v) for v in ent.get("ipv4", [])]
    objs += [sco("domain-name", value=v) for v in ent.get("domain", []) + ent.get("onion", [])]
    for k, alg in (("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256")):
        objs += [sco("file", hashes={alg: v}) for v in ent.get(k, [])]
    objs += [sco("cryptocurrency-wallet", value=v) for k in WALLET for v in ent.get(k, [])]
    objs += [{**base, "type": "vulnerability", "id": Vulnerability.generate_id(c), "name": c} for c in ent.get("cve", [])]
    labels = sorted({h["label"] for h in rec["hits"]})
    name = f"Dark web mention: {', '.join(labels)} ({rec['text_sha256'][:8]})"
    extra = "\n".join(f"{k}: {', '.join(ent[k])}" for k in ("alias", "pgp_fingerprint", "pgp_key_sha256") if k in ent)
    desc = "\n".join(h["snippet"] for h in rec["hits"]) + ("\n\n" + extra if extra else "")
    return bundle(objs + [{**base, "type": "report", "id": Report.generate_id(name, ts), "name": name, "published": ts,
                           "description": desc + "\n\nCo-occurrence only. Nothing here is a verdict that an entity is malicious.",
                           "report_types": ["dark-web-mention"], "labels": ["dark-web"], "confidence": 30,
                           "object_refs": [o["id"] for o in objs]}])


async def drain_spool(store, queue):
    for p in sorted(SPOOL.glob("*.json")):
        try:      # the collector handles hostile input, so treat its output as untrusted too
            if p.is_symlink() or p.stat().st_size > 2_000_000:
                raise ValueError("bad spool file")
            rec = json.loads(p.read_text())
            if not allowed(rec["url"]):
                raise ValueError("bad url")
            b = mention_to_stix(rec)
            alerts = [Alert(f"dw:{p.stem}:{h['label']}", "darkweb", max(0, min(100, int(h["severity"]))),
                            f"Dark web mention: {h['label']}", f"{h['snippet']}\n{rec['url'].replace('.onion', '[.]onion')}") for h in rec["hits"]]
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            log.error("dropping %s: %s", p.name, e)
            p.unlink(missing_ok=True)
            continue
        await queue.publish(b)
        for a in alerts:
            await store.add_alert(a)
        p.unlink()


def send_email(subject, body):
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, os.environ["ALERT_SMTP_FROM"], os.environ["ALERT_SMTP_TO"]
    m.set_content(body)
    with smtplib.SMTP(os.environ["ALERT_SMTP_HOST"], int(os.getenv("ALERT_SMTP_PORT") or 587), timeout=30) as s:
        s.starttls()
        if os.getenv("ALERT_SMTP_USER"):
            s.login(os.environ["ALERT_SMTP_USER"], os.environ["ALERT_SMTP_PASSWORD"])
        s.send_message(m)


async def deliver(client, subject, body):
    """Send to every configured channel. True if at least one worked."""
    slack, discord, smtp = (os.getenv(k) for k in ("SLACK_WEBHOOK_URL", "DISCORD_WEBHOOK_URL", "ALERT_SMTP_HOST"))
    ok = 0
    for name, call in (("slack", slack and (lambda: client.post(slack, json={"text": body[:30000].replace("&", "&amp;").replace("<", "&lt;")}))),
                       ("discord", discord and (lambda: client.post(discord, json={"content": body[:1900], "allowed_mentions": {"parse": []}}))),
                       ("email", smtp and (lambda: asyncio.to_thread(send_email, subject, body)))):
        if call:
            try:
                r = await call()
                if r is not None:
                    r.raise_for_status()
                ok += 1
            except Exception as e:
                log.error("%s notification failed: %s", name, type(e).__name__)   # never log webhook URLs
    return ok > 0


async def notify(store, floor, client):
    rows = await store.q("SELECT id,severity,title,source FROM alerts WHERE notified_at IS NULL AND acked_at IS NULL "
                         "AND severity>=%s ORDER BY severity DESC,id LIMIT 15", (floor,))
    # Titles only: snippets and addresses stay on your own server.
    body = "\n".join(f"[{r['severity']}] {r['title']} ({r['source']}, #{r['id']})" for r in rows)
    if not rows or not await deliver(client, f"CTI: {len(rows)} alerts", body):
        return 0
    await store.q("UPDATE alerts SET notified_at=now() WHERE id=ANY(%s)", ([r["id"] for r in rows],))
    return len(rows)


async def forward(queue):
    from pycti import OpenCTIApiClient
    from .queue import DEAD
    api = None
    async for msg in queue.queue.iterator():
        for attempt in range(5):
            try:
                if api is None:
                    api = await asyncio.to_thread(OpenCTIApiClient, os.environ["OPENCTI_URL"], os.environ["OPENCTI_TOKEN"], "error")
                _, failed = await asyncio.to_thread(api.stix2.import_bundle_from_json, msg.body.decode(), True)
                if failed:                      # pycti reports per-item failures instead of raising
                    log.error("%d items rejected by OpenCTI, moved to %s", len(failed), DEAD)
                    await queue.publish(bundle(failed), DEAD)
                await msg.ack()
                break
            except Exception as e:
                log.warning("import attempt %d failed: %s", attempt + 1, str(e)[:300])
                await asyncio.sleep(10 * 2 ** attempt)
        else:
            await msg.reject(requeue=False)     # lands in cti.bundles.dead for inspection


async def store_locally(store, queue):
    """Lite mode: no OpenCTI, objects go to PostgreSQL and the console searches them."""
    async for msg in queue.queue.iterator():
        try:
            await store.save_objects(json.loads(msg.body)["objects"])
            await msg.ack()
        except (KeyError, ValueError, TypeError) as e:
            log.error("bad bundle: %s", e)
            await msg.reject(requeue=False)
        except Exception:
            log.exception("storage unavailable, retrying")
            await msg.reject(requeue=True)
            await asyncio.sleep(10)


async def daily_brief(store, conf, client, now=None):
    """Send the brief once a day at conf['hour'] UTC to the chat or email channels that are set up."""
    now = now or datetime.now(timezone.utc)
    if not conf.get("enabled") or now.hour < int(conf.get("hour", 6)):
        return False
    if (await store.q("SELECT value FROM settings WHERE key='brief_sent'") or [{"value": ""}])[0]["value"] == str(now.date()):
        return False
    text = brief_text(await brief(store, 1))
    if not await deliver(client, "CTI daily brief", text):
        return False
    await store.q("INSERT INTO settings VALUES ('brief_sent',%s) ON CONFLICT (key) DO UPDATE SET value=excluded.value", (str(now.date()),))
    return True


MOVED = {}


async def correlate_if_changed(store):
    if await changed(store, MOVED):
        try:
            await correlate(store)
        except Exception:
            MOVED.clear()          # try again on the next round
            raise


async def every(seconds, fn):
    while True:
        try:
            await fn()
        except Exception:
            log.exception("%s failed", getattr(fn, "__name__", "task"))
        await asyncio.sleep(seconds)


async def main():
    from .queue import Queue
    cfg = load_config()
    store, queue = await Store.open(), await Queue().connect()
    lite = not os.getenv("OPENCTI_URL")
    await store.migrate()
    if lite and not (cfg["connectors"].get("openphish") or {}).get("enabled"):
        # OpenPhish does not allow business use, so switching it off also removes what it delivered.
        gone = await store.q("DELETE FROM stix_objects WHERE type='indicator' AND data->'labels' ? 'openphish'")
        if gone:
            await store.q("DELETE FROM stix_objects o WHERE type='url' AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.target=o.id)")
            await store.q("DELETE FROM seen WHERE connector='openphish'")
            log.info("removed %d OpenPhish entries", gone)
    async with httpx.AsyncClient(timeout=30) as client:
        await asyncio.gather(
            store_locally(store, queue) if lite else forward(queue), every(30, lambda: drain_spool(store, queue)),
            every(60, lambda: notify(store, cfg["notify"]["min_severity"], client)),
            every(86400, lambda: store.purge(cfg["retention_days"])),
            every(3600, lambda: overdue(store)),
            *([every(60, lambda: correlate_if_changed(store)), every(600, lambda: daily_brief(store, cfg.get("brief") or {}, client))] if lite else []))


if __name__ == "__main__":
    asyncio.run(main())
