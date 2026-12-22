"""Analyse and sort a data file: leaked data, logs, CSV, JSON or SQL dumps.

  python -m cti.files --name leak.txt [--save] - < leak.txt

What it does: works out what the file is, sorts it, picks out your own accounts, compares IOCs with the platform's intelligence,
and lists signs that a leak is real, recycled or made up.
What it does not do: try any password anywhere, or show or store other people's addresses. Those are counted per domain and dropped.
The file is read as a stream and never written to disk.
"""
import argparse, asyncio, csv, hashlib, io, json, math, re, sys, zipfile, zlib
from collections import Counter
from datetime import date

from .breach import HASH, announce, classify, save, Exposure
from .common import Store, in_scope, load_config
from .extract import FILES, refang

MAIL = set("gmail.com googlemail.com yahoo.com hotmail.com outlook.com live.com msn.com icloud.com me.com aol.com mail.ru yandex.ru yandex.com gmx.com gmx.de gmx.net web.de proton.me protonmail.com "
           "mail.com zoho.com qq.com 163.com 126.com hotmail.fr yahoo.fr orange.fr wanadoo.fr free.fr laposte.net libero.it yahoo.it hotmail.it yahoo.co.uk hotmail.co.uk rambler.ru bk.ru list.ru inbox.ru".split())
LIMIT = 5_000_000_000           # bytes after unpacking
SPLIT = re.compile(rb"\r?\n|\r|\),\s*\(|\},\s*\{")      # also cuts SQL inserts and JSON arrays into records
BITS = 1 << 27                  # 16 MB bitmap for estimating duplicates in files of any size
IOC = re.compile(r"\bhttps?://[^\s\"'<>\]]{4,1000}|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])|\bCVE-\d{4}-\d{4,7}\b|\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b"
                 r"|(?<![\w@./\\-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w/\\@-])", re.I)
DATE = re.compile(rb"\b(20[0-3]\d)[-/](0[1-9]|1[0-2])[-/]([0-2]\d|3[01])\b")


class TooBig(ValueError):
    pass


def ioc_kind(v):
    import ipaddress
    low = v.lower()
    if low.startswith("http"):
        return "url", v.rstrip(".,;)")
    if low.startswith("cve-"):
        return "cve", v.upper()
    if re.fullmatch(r"[a-f0-9]+", low) and len(low) in (32, 40, 64):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(low)], low
    if re.fullmatch(r"[\d.]+", v):
        try:
            return ("ipv4", v) if ipaddress.ip_address(v).is_global else None
        except ValueError:
            return None
    return ("domain", low) if low.rsplit(".", 1)[1] not in FILES else None


class Analyser:
    def __init__(self, domains=(), staff=()):
        self.domains, self.staff = set(domains), {s.lower() for s in staff}
        self.bytes = self.lines = self.creds = 0
        self.kinds, self.mail_domains, self.sites, self.iocs, self.hashes = Counter(), Counter(), Counter(), Counter(), Counter()
        self.ours, self.head, self.newest = {}, [], ""
        self.shapes, self.secrets, self.sampled = Counter(), Counter(), 0
        self.bitmap, self.sha, self.tail, self.out, self.gz, self.first = bytearray(BITS // 8), hashlib.sha256(), b"", 0, None, True

    # ---- input ----
    def feed(self, data):
        """Raw bytes as they arrive. Gzip is unpacked on the way."""
        self.sha.update(data)
        self.bytes += len(data)
        if self.first and data:
            self.first = False
            if data[:2] == b"\x1f\x8b":
                self.gz = zlib.decompressobj(47)
        if not self.gz:
            return self.text(data)
        while data:
            self.text(self.gz.decompress(data, 1 << 20))
            data = self.gz.unconsumed_tail
            if self.gz.eof:
                break

    def text(self, data):
        self.out += len(data)
        if self.out > LIMIT:
            raise TooBig("The file is larger than 5 GB when unpacked. Split it first.")
        parts = SPLIT.split(self.tail + data)
        self.tail = parts.pop()
        if len(self.tail) > 1 << 20:
            parts.append(self.tail); self.tail = b""
        self.block(parts)

    def close(self):
        if self.tail:
            self.block([self.tail]); self.tail = b""
        return self

    # ---- counting ----
    @property
    def leaky(self):
        return self.creds > max(3, self.lines * 0.2)

    def block(self, parts):
        for raw in parts:
            if not raw.strip():
                continue
            self.lines += 1
            h = hash(raw.strip()) % BITS
            self.bitmap[h >> 3] |= 1 << (h & 7)
            line = raw[:20000].decode("utf-8", "replace")
            if len(self.head) < 3000:
                self.head.append(line)
            if "@" in line and (c := classify(line)):
                self.account(*c)
        joined = b"\n".join(parts)
        for m in DATE.finditer(joined):
            d = b"-".join(m.groups()).decode()
            if self.newest < d <= str(date.today()):
                self.newest = d
        if not self.leaky and len(self.iocs) < 300_000:
            for v in IOC.findall(refang(joined.decode("utf-8", "replace"))):
                if k := ioc_kind(v):
                    self.iocs[k] += 1

    def account(self, email, kind, site, secret):
        dom = email.rsplit("@", 1)[1]
        self.creds += kind != "none"
        self.kinds[kind] += 1
        self.mail_domains[dom] += 1
        if len(self.mail_domains) > 400_000:
            self.mail_domains = Counter(dict(self.mail_domains.most_common(100_000)))
        if site and (site in self.sites or len(self.sites) < 200_000):
            self.sites[site] += 1
        if kind == "hash":
            self.hashes["bcrypt" if secret[:2] == "$2" else {32: "MD5 or NTLM", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}.get(len(secret), "other")] += 1
        if self.sampled < 50_000:
            self.sampled += 1
            shape = re.sub(r"\d+", "#", email.split("@")[0])
            self.shapes[shape if "#" in shape else ""] += 1
            if secret:
                self.secrets[hash(secret)] += 1
        if in_scope(dom, self.domains) and (email in self.ours or len(self.ours) < 100_000):
            o = self.ours.setdefault(email, {"kinds": set(), "sites": Counter()})
            o["kinds"].add(kind)
            if site:
                o["sites"][site] += 1

    def unique(self):
        zero = BITS - sum(b.bit_count() for b in memoryview(self.bitmap).cast("Q"))
        return min(self.lines, round(-BITS * math.log(zero / BITS))) if zero else self.lines

    # ---- conclusions ----
    def columns(self):
        """Profile a CSV-like file from its first rows."""
        rows = [r[:3000] for r in self.head]
        if self.leaky or len(rows) < 3:
            return []
        t, width = [], (0, 0)
        for d in ",;\t|":         # the csv module's own guesser can take minutes on hostile input
            try:
                cand = [r for r in csv.reader(rows, delimiter=d) if r]
            except csv.Error:
                continue
            w = Counter(map(len, cand)).most_common(1)[0]
            if w[0] >= 2 and w[1] >= len(cand) * 0.8 and w[0] > width[0]:
                t, width = cand, w
        if not t:
            return []
        t = [r for r in t if len(r) == width[0]]
        names = t.pop(0) if all(c and not re.search(r"[@\d]{2,}", c) for c in t[0]) else [f"Column {i + 1}" for i in range(width[0])]
        kinds = (("email", r"[^@\s]+@[^@\s]+\.\w+"), ("IP address", r"(\d{1,3}\.){3}\d{1,3}"), ("date", r"\d{4}-\d\d-\d\d.*|\d\d?[/.]\d\d?[/.]\d{2,4}.*"), ("number", r"-?\d+([.,]\d+)?"), ("link", r"https?://.+"), ("phone", r"\+?[\d ()-]{8,18}"))
        out = []
        for i, n in enumerate(names[:60]):
            v = [r[i].strip() for r in t if r[i].strip()]
            kind = next((k for k, rx in kinds if v and sum(bool(re.fullmatch(rx, x)) for x in v) > len(v) * 0.8), "hash" if v and sum(bool(HASH.match(x)) for x in v) > len(v) * 0.8 else "text" if v else "empty")
            out.append({"name": n.strip()[:80], "type": kind, "filled": round(100 * len(v) / max(1, len(t))), "distinct": len(set(v))})
        return out

    def judge(self, known_before=0):
        """What the file looks like, and the signs for and against a leak being real. Signs, not proof."""
        total, uniq = sum(self.kinds.values()), self.unique()
        dup = round(100 * (1 - uniq / self.lines)) if self.lines else 0
        cols = self.columns()
        if not self.leaky:
            kind = "Table with email addresses" if cols and total else "Table" if cols else "Log or text" if self.iocs else "Text with email addresses" if total else "Unrecognised data"
            return kind, "", [], dup, cols
        top, n = self.mail_domains.most_common(1)[0]
        site, sn = self.sites.most_common(1)[0] if self.sites else ("", 0)
        good, bad, note = [], [], []
        if self.kinds["stealer"] > total * 0.5:
            kind = "Infostealer log"
            note.append("Logins taken from infected browsers. Changing the password is not enough: the device needs cleaning and sessions need revoking.")
        elif n > total * 0.6 and top not in MAIL:
            kind = f"Accounts of one organisation: {top}"
        else:
            kind = "Combo list"
            bad.append("Addresses from many unrelated services. Lists like this are usually recycled from old breaches.")
        if sn > total * 0.6:
            note.append(f"Most logins are for one website: {site}.")
        if dup >= 30:
            bad.append(f"About {dup}% of the lines are repeats.")
        shape, k = self.shapes.most_common(1)[0]
        if self.sampled >= 20 and k > self.sampled * 0.5 and shape:
            bad.append("Most addresses follow one numbered pattern, which suggests they were generated.")
        if self.secrets and sum(self.secrets.values()) >= 20 and self.secrets.most_common(1)[0][1] > sum(self.secrets.values()) * 0.3:
            bad.append("One password repeats across a large share of the accounts, which suggests padding.")
        if self.newest:
            age = (date.today() - date.fromisoformat(self.newest)).days if re.fullmatch(r"\d{4}-\d\d-\d\d", self.newest) and self._ok(self.newest) else None
            if age is not None:
                (good if age <= 180 else bad if age > 730 else note).append(f"The newest date inside is {self.newest}.")
        if self.ours:
            if self.staff:
                hit = len(set(self.ours) & self.staff)
                share = round(100 * hit / len(self.ours))
                (good if share >= 30 else bad).append(f"{hit} of {len(self.ours)} of our accounts are current staff ({share}%).")
            if known_before:
                (bad if known_before > len(self.ours) * 0.6 else note).append(f"{known_before} of {len(self.ours)} of our accounts were already known from earlier leaks.")
            elif known_before == 0:
                note.append("None of our accounts here were known before.")
        # Only a match with real staff is strong enough to call a leak genuine. A recent date is easy to fake.
        staffed = any("current staff" in g for g in good)
        trust = ("Probably made up or padded" if any("generated" in b or "padding" in b for b in bad) else "Probably genuine" if staffed and len(good) >= len(bad)
                 else "Probably recycled" if len(bad) > len(good) else "Cannot tell")
        if trust == "Cannot tell" and self.ours and not self.staff:
            note.append("Paste your current staff list under “Check against current staff” for a real answer.")
        return kind, trust, [*(["+", g] for g in good), *(["-", b] for b in bad), *([" ", x] for x in note)], dup, cols

    @staticmethod
    def _ok(d):
        try:
            return bool(date.fromisoformat(d))
        except ValueError:
            return False


def unzip(raw, a):
    """Feed every text member of a zip. The archive itself has to fit in memory."""
    names = []
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if "xl/workbook.xml" in z.namelist() or "word/document.xml" in z.namelist():
            raise ValueError("This is an Office file. Save it as CSV or text first.")
        for i in z.infolist():
            if i.is_dir() or i.filename.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".exe", ".dll", ".zip", ".rar", ".7z", ".sqlite")):
                continue
            if i.flag_bits & 1:
                raise ValueError("The zip has a password. Unpack it first.")
            names.append(i.filename)
            with z.open(i) as f:
                while chunk := f.read(1 << 20):
                    a.text(chunk)
            a.text(b"\n")
    if not names:
        raise ValueError("The zip holds no text files.")
    return len(names)


async def report(store, a, name, by, keep=False):
    """Finish an analysis: compare with the database, optionally keep our own accounts, and log a summary without addresses."""
    a.close()
    sha = a.sha.hexdigest()
    before = await store.q("SELECT at,by FROM file_reports WHERE sha256=%s ORDER BY id LIMIT 1", (sha,))
    known = {r["email"] for r in await store.q("SELECT DISTINCT email FROM exposures WHERE email=ANY(%s) AND breach<>%s", (list(a.ours), name))} if a.ours else set()
    kind, trust, signs, dup, cols = a.judge(len(known))
    rank = ("stealer", "plaintext", "hash", "none")
    ours = [{"email": e, "worst": next(k for k in rank if k in o["kinds"]), "sites": [s for s, _ in o["sites"].most_common(5)], "staff": e in a.staff if a.staff else None, "known": e in known} for e, o in a.ours.items()]
    ours.sort(key=lambda x: (rank.index(x["worst"]), x["email"]))
    saved = 0
    if keep and a.leaky:
        per = {}
        for o in ours:
            for k in a.ours[o["email"]]["kinds"]:
                x = Exposure(o["email"], "file", name, k)
                if await save(store, x, alert=False):
                    saved += 1
                    per.setdefault(x.domain, {}).setdefault(k, set()).add(x.email)
        await announce(store, name, per)
    iocs, hits = [], {}
    if a.iocs and not a.leaky:
        vals = list({v for _, v in a.iocs})
        for i in range(0, len(vals), 5000):
            for r in await store.q("SELECT o.id,o.name,CASE WHEN type='indicator' THEN ioc_score(data,event_date) END AS score,data->'x_cti_sources' AS sources,"
                                   "(SELECT priority FROM vuln WHERE vuln.id=o.id) AS priority FROM stix_objects o WHERE type IN ('indicator','vulnerability') AND name=ANY(%s) "
                                   "AND NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.object_id=o.id AND v.verdict='false_positive')", (vals[i:i + 5000],)):
                hits[r["name"]] = r
        iocs = [{"kind": k, "value": v, "count": n, "ours": k == "domain" and in_scope(v, a.domains), "id": hits[v]["id"] if v in hits else None,
                 "score": (hits[v]["score"] if hits[v]["score"] is not None else hits[v]["priority"]) if v in hits else None, "sources": hits[v]["sources"] or [] if v in hits else []} for (k, v), n in a.iocs.items()]
        iocs.sort(key=lambda x: (x["id"] is None, -(x["score"] or 0), -x["count"], x["value"]))
    out = {"name": name, "bytes": a.bytes, "sha256": sha, "lines": a.lines, "duplicates": dup, "kind": kind, "trust": trust, "signs": signs, "leak": a.leaky,
           "types": dict(a.kinds), "hashes": dict(a.hashes.most_common(6)), "domains": a.mail_domains.most_common(15), "domain_count": len(a.mail_domains), "sites": a.sites.most_common(15) if a.leaky else [],
           "newest": a.newest, "columns": cols, "ioc_count": len(a.iocs) if not a.leaky else 0, "ioc_known": len(hits), "ioc_types": dict(Counter(k for k, _ in a.iocs)) if not a.leaky else {}}
    await store.q("INSERT INTO file_reports(name,sha256,bytes,by,summary) VALUES (%s,%s,%s,%s,%s::jsonb)", (name, sha, a.bytes, by, json.dumps({**out, "ours": len(ours), "saved": saved}).replace("\\u0000", "")))
    return {**out, "ours": ours, "saved": saved, "iocs": iocs[:2000], "seen_before": before[0] if before else None, "watching": sorted(a.domains)}


TYPES = {"none": "Email only", "hash": "Password hash", "plaintext": "Plaintext password", "stealer": "Infostealer login"}


def as_text(r):
    o = [f"File:       {r['name']}", f"Size:       {r['bytes']:,} bytes, {r['lines']:,} records, about {r['duplicates']}% repeats", f"What it is: {r['kind']}"]
    if r["trust"]:
        o.append(f"Verdict:    {r['trust']} (signs, not proof)")
    if r["seen_before"]:
        o.append(f"Note:       this exact file was analysed before, on {r['seen_before']['at']:%Y-%m-%d} by {r['seen_before']['by']}")
    o += [f"  {s} {t}" for s, t in r["signs"]]
    if r["types"]:
        o += ["", "Sorted by type:"] + [f"  {TYPES[k]:<20}{n:>12,}" for k, n in sorted(r["types"].items(), key=lambda x: -x[1])]
    if r["domains"]:
        o += ["", f"Sorted by mail domain ({r['domain_count']:,} in total):"] + [f"  {d:<34}{n:>12,}" for d, n in r["domains"]]
    if r["sites"]:
        o += ["", "Websites the logins are for:"] + [f"  {d:<34}{n:>12,}" for d, n in r["sites"]]
    if r["columns"]:
        o += ["", "Columns:"] + [f"  {c['name'][:30]:<32}{c['type']:<14}{c['filled']:>4}% filled" for c in r["columns"]]
    if r["ioc_count"]:
        o += ["", f"IOCs: {r['ioc_count']:,} found, {r['ioc_known']:,} known to be bad or vulnerable"] + [f"  {x['score'] or 0:>3}  {x['kind']:<7} {x['value'][:90]}  seen {x['count']}x" for x in r["iocs"][:25] if x["id"]]
    if r["leak"] or r["ours"]:
        o += ["", f"Our accounts: {len(r['ours'])}" + ("" if r["watching"] else "  (no domains set: add yours in Settings)")]
        o += [f"  {x['email']:<44}{TYPES[x['worst']]}" + (f"  for {', '.join(x['sites'])}" if x["sites"] else "") for x in r["ours"][:200]]
        if len(r["ours"]) > 200:
            o.append("  ... the full list is on the Exposure page")
    return "\n".join(o)


async def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--name", default="file")
    p.add_argument("--save", action="store_true", help="keep our own accounts on the Exposure page")
    p.add_argument("file", help="path, or - for standard input")
    x = p.parse_args()
    store = await Store.open()
    await store.migrate()
    a = Analyser(await store.domains(load_config()))
    with (open(x.file, "rb") if x.file != "-" else sys.stdin.buffer) as f:
        chunk = f.read(1 << 20)
        try:
            if chunk[:4] == b"PK\x03\x04":
                raw = chunk + f.read(150_000_000)
                if f.read(1):
                    raise ValueError("The zip is larger than 150 MB. Unpack it first.")
                a.sha.update(raw); a.bytes = len(raw); unzip(raw, a)
            else:
                while chunk:
                    a.feed(chunk)
                    chunk = f.read(1 << 20)
        except (ValueError, zlib.error, zipfile.BadZipFile) as e:
            raise SystemExit(f"Could not read the file: {e}")
    print(as_text(await report(store, a, x.name[:200], "script", x.save)))
    await store.close()


if __name__ == "__main__":
    asyncio.run(main())
