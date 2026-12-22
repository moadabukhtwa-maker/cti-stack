"""Entity extraction from untrusted page text. Checksums are verified where the format has one."""
import hashlib, ipaddress, re

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def refang(t):
    t = re.sub(r"\bhxxp(s?)(?=\[?:)", r"http\1", t, flags=re.I)
    return re.sub(r"\[(\.|:|://)\]|\((\.)\)|\[dot\]", lambda m: m[1] or m[2] or ".", t, flags=re.I)


def btc_ok(a):
    if a.lower().startswith("bc1"):
        if a != a.lower() and a != a.upper():
            return False
        d = [B32.find(c) for c in a.lower()[3:]]
        if -1 in d:
            return False
        chk = 1
        for v in [3, 3, 0, 2, 3] + d:          # expanded human-readable part "bc"
            top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                chk ^= g if top >> i & 1 else 0
        return chk == (1 if d[0] == 0 else 0x2BC830A3)
    n = 0
    for c in a:
        n = n * 58 + B58.index(c)
    if n >> 200:
        return False
    raw = n.to_bytes(25, "big")
    return raw[0] in (0, 5) and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def onion_ok(host):
    import base64
    raw = base64.b32decode(host[:56].upper())
    return raw[34] == 3 and hashlib.sha3_256(b".onion checksum" + raw[:32] + b"\x03").digest()[:2] == raw[32:34]


def extract(text):
    text = refang(text)
    f = lambda rx, flags=0: set(re.findall(rx, text, flags))
    ips = set()
    for x in f(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"):
        try:
            if ipaddress.ip_address(x).is_global:
                ips.add(x)
        except ValueError:
            pass
    onions = {o.lower() for o in f(r"\b[a-z2-7]{56}\.onion\b", re.I) if onion_ok(o)}
    hosts = {h.lower().rstrip(".") for h in f(r"https?://([a-z0-9.-]+\.[a-z]{2,})", re.I)}
    pgp_fp = {re.sub(r"\s", "", x).upper() for x in f(r"fingerprint\W{0,5}((?:[0-9A-F]{4}\s*){10})", re.I)}
    out = {
        "ipv4": ips, "onion": onions, "domain": {h for h in hosts if not h.endswith(".onion")},
        "cve": {c.upper() for c in f(r"\bCVE-\d{4}-\d{4,7}\b", re.I)},
        "sha256": {h.lower() for h in f(r"\b[a-f0-9]{64}\b", re.I)},
        "md5": {h.lower() for h in f(r"\b[a-f0-9]{32}\b", re.I)},
        "sha1": {h.lower() for h in f(r"\b[a-f0-9]{40}\b", re.I) if h.upper() not in pgp_fp},
        "btc": {a for a in f(r"\b(?:bc1[a-z0-9]{39,59}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b") if btc_ok(a)},
        "eth": {a.lower() for a in f(r"\b0x[a-fA-F0-9]{40}\b")},
        "xmr": f(r"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"),
        "pgp_fingerprint": pgp_fp,
        "pgp_key_sha256": {hashlib.sha256("".join(b.split()).encode()).hexdigest() for b in f(
            r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.+?)-----END PGP PUBLIC KEY BLOCK-----", re.S)},
        "alias": {f"{k.lower()}:{v}" for k, v in f(
            r"\b(telegram|jabber|xmpp|session|tox|matrix|discord)\s*(?:id)?\s*[:=@]+\s*@?([\w.@:-]{4,80})", re.I)},
    }
    return {k: sorted(v)[:200] for k, v in out.items() if v}


FILES = set("exe dll sys bat cmd ps1 vbs js jse hta lnk msi doc docx docm xls xlsx xlsm ppt pptx pdf zip rar iso img tmp log txt csv json xml yml yaml html htm php asp aspx jsp css png jpg jpeg gif svg ico dat bin cfg ini conf db py sh rb go rs java class jar local lan internal localdomain corp home arpa".split())


def iocs(text):
    """What an analyst wants from a pasted log, mail or report: [(kind, value)] without duplicates."""
    t = refang(text)
    e = extract(text)
    out = [("url", u.rstrip(".,;)")) for u in re.findall(r"\bhttps?://[^\s\"'<>\]]{4,1000}", t, re.I)]
    out += [("ipv4", v) for v in e.get("ipv4", [])]
    urls_out = re.sub(r"\bhttps?://\S+", " ", t)
    bare = re.findall(r"(?<![\w@./\\-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w/\\-])", urls_out, re.I)
    mail = re.findall(r"@((?:[a-z0-9-]+\.)+[a-z]{2,24})\b", t, re.I)
    out += [("domain", d.lower()) for d in [*e.get("domain", []), *bare, *mail] if d.rsplit(".", 1)[1].lower() not in FILES and not re.fullmatch(r"[\d.]+", d)]
    out += [(k, v) for k in ("sha256", "sha1", "md5") for v in e.get(k, [])]
    out += [("cve", v) for v in e.get("cve", [])] + [("wallet", v) for k in ("btc", "eth", "xmr") for v in e.get(k, [])]
    return list(dict.fromkeys(out))[:500]


def redact(t):
    """Mask addresses, and whatever follows them in email:password or url:user:password lines. Best effort."""
    t = re.sub(r"(https?://[^\s:|]+(?::\d{1,5}(?=[/\s]))?[^\s:|]*)[:|](?!\d{1,5}(?:[/\s]|$))\S+", r"\1:[redacted]", t)
    return re.sub(r"([\w.+%-])[\w.+%-]*@([\w-]+(?:\.[\w-]+)+)(\s*[:;|]\s*\S+)?",
                  lambda m: f"{m[1]}***@{m[2]}" + (":[redacted]" if m[3] else ""), t)


def match(text, watchlist):
    hits, safe = [], redact(text)          # redact the whole page first, then cut the snippet
    for w in watchlist:
        rx = re.compile(rf"(?<!\w){re.escape(w['term'])}(?!\w)", re.I)
        if rx.search(text):
            m = rx.search(safe)
            snippet = safe[max(0, m.start() - 120):m.end() + 120] if m else "(match is inside a redacted value)"
            hits.append({"label": w["label"], "severity": int(w.get("severity", 60)), "snippet": " ".join(snippet.split())})
    return hits
