"""Checks one reported email for phishing: who really sent it, where its links go and what its attachments are.

The message is only read. No link is opened, no picture is loaded and no attachment is run or stored. The findings are signs for a person to check.
"""
import asyncio, email, email.policy, hashlib, io, re, unicodedata, zipfile
from email.utils import getaddresses, parsedate_to_datetime
from ipaddress import ip_address
from urllib.parse import unquote, urlsplit

import olefile
from bs4 import BeautifulSoup
from fastapi import APIRouter, Depends, HTTPException, Request

from .auth import S, need
from .cert import owner_of, team
from .common import load_config
from .connectors.lookalikes import variants

api = APIRouter(prefix="/api")
analyst = need("analyst")
LIMIT = 40_000_000
RUNS = set("exe scr com pif bat cmd ps1 psm1 vbs vbe js jse wsf wsh hta lnk msi msp msix appx cpl dll jar reg chm url iqy settingcontent-ms library-ms xll application gadget scf apk".split())
DISK = set("iso img vhd vhdx udf".split())
MACRO = set("docm dotm xlsm xltm xlam xlsb pptm potm ppam ppsm sldm".split())
ARCHIVE = set("zip rar 7z gz tar cab ace arj z tgz bz2 xz".split())
SHORT = set("bit.ly tinyurl.com t.co goo.gl is.gd ow.ly cutt.ly rb.gy rebrand.ly shorturl.at t.ly tiny.cc buff.ly s.id qrco.de lnkd.in v.gd linktr.ee".split())
HOSTED = ("web.app", "firebaseapp.com", "pages.dev", "workers.dev", "r2.dev", "netlify.app", "vercel.app", "github.io", "weebly.com", "wixsite.com", "glitch.me", "herokuapp.com", "blogspot.com", "forms.gle", "formspree.io", "jotform.com", "000webhostapp.com", "ngrok.io", "ngrok-free.app",
          "trycloudflare.com", "ipfs.io", "dweb.link", "azurewebsites.net", "blob.core.windows.net", "web.core.windows.net", "firebasestorage.googleapis.com", "myportfolio.com", "webflow.io", "square.site", "godaddysites.com", "replit.app", "onrender.com", "run.app", "storage.googleapis.com", "s3.amazonaws.com", "surge.sh", "carrd.co", "typeform.com")
CHEAP = set("icu top best xyz online site shop click cfd sbs rest monster buzz cyou live fun space website store bond lol quest skin beauty hair autos boats homes".split())
# Names that phishing borrows most. The name as shown, and what its real addresses contain.
BRANDS = {k: (re.compile(rf"(?<!\w)(?:{a})(?!\w)"), re.compile(rf"(?<!\w)(?:{a.replace('i', 'l')})(?!\w)"), v.split()) for k, a, v in (
    ("Microsoft", "microsoft|office ?365|outlook team|onedrive|sharepoint|مايكروسوفت", "microsoft microsoftonline office365 office outlook sharepoint live onedrive"), ("Google", "google|gmail team|جوجل|قوقل", "google youtube gmail"), ("Apple", "apple|icloud|apple id|ابل|آبل", "apple icloud me"),
    ("Facebook", "facebook|meta business|meta support|instagram|فيسبوك|انستغرام", "facebook facebookmail meta instagram metamail"), ("WhatsApp", "whatsapp|واتساب|واتس اب", "whatsapp facebook meta"), ("Telegram", "telegram|تيليجرام|تلغرام", "telegram"), ("PayPal", "paypal|باي بال", "paypal"),
    ("Amazon", "amazon|amazon prime|prime video|امازون|أمازون", "amazon amazonses amazonaws primevideo"), ("Netflix", "netflix|نتفليكس", "netflix"), ("DHL", "dhl", "dhl dpdhl deutschepost"), ("UPS", "ups", "ups"), ("FedEx", "fedex|fed ex|فيديكس", "fedex"), ("Aramex", "aramex|ارامكس|أرامكس", "aramex"),
    ("DocuSign", "docusign", "docusign"), ("Dropbox", "dropbox", "dropbox dropboxmail"), ("Adobe", "adobe", "adobe adobesign"), ("LinkedIn", "linkedin|لينكد ?ان", "linkedin"), ("Binance", "binance|باينانس", "binance"), ("Coinbase", "coinbase", "coinbase"), ("Ledger", "ledger|ledger wallet", "ledger"), ("MetaMask", "metamask", "metamask consensys"),
    ("Trust Wallet", "trust ?wallet", "trustwallet"), ("cPanel", "cpanel|webmail (?:admin|support|team)", "cpanel"), ("Visa", "visa card|visa support", "visa"), ("Mastercard", "mastercard", "mastercard"), ("Western Union", "western union|ويسترن يونيون", "westernunion"), ("MoneyGram", "moneygram|موني جرام", "moneygram"),
    ("Costco", "costco", "costco"), ("Walmart", "walmart", "walmart"), ("McAfee", "mcafee", "mcafee"), ("Norton", "norton", "norton nortonlifelock gendigital"), ("United Nations", "united nations|unicef|الامم المتحدة|الأمم المتحدة", "un unicef undp unhcr"))}
SAME = str.maketrans({"I": "l", "|": "l", "1": "l", "0": "o", "і": "l", "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s"})

FREE = set("gmail.com outlook.com hotmail.com live.com yahoo.com ymail.com aol.com proton.me protonmail.com gmx.com mail.com mail.ru yandex.com yandex.ru icloud.com zoho.com tutanota.com".split())
TWO = set("com net org gov edu ac co mil med sch id".split())
HOSTRX = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w@-])", re.I)
PUSH = re.compile(r"urgent|immediately|within \d+ hours?|suspend|deactivat|verify your|confirm your (?:account|identity|password)|unusual (?:sign|activity)|password (?:will )?expire|mailbox (?:is )?(?:full|quota|storage)|payment (?:is )?overdue|gift card|"
                  r"عاجل|فور[اًا]|خلال \d+ ساعة|تعليق (?:ال)?حساب|إيقاف (?:ال)?حساب|سيتم (?:إيقاف|تعليق|حذف|إغلاق)|تأكيد (?:ال)?(?:حساب|هوية|بيانات)|انتهاء صلاحية|كلمة (?:ال)?مرور(?:ك)? ستنتهي|امتلأ|تحديث بياناتك", re.I)

TEXT = {  # key: (level, English, Arabic)
    "known": ("high", "Goes to something already known as malicious: {x}", "يؤدي إلى عنوان معروف بأنه خبيث: {x}"),
    "lookalike": ("high", "Uses a name that imitates an organisation you protect: {x}", "يستخدم اسمًا يقلّد جهة تحميها: {x}"),
    "forged": ("high", "Claims to come from an organisation you protect, but the check of the sender failed: {x}", "يدّعي أنه من جهة تحميها، لكن التحقق من المرسل فشل: {x}"),
    "runs": ("high", "The attachment is a program: {x}", "المرفق برنامج تنفيذي: {x}"),
    "fake_type": ("high", "The attachment hides what it is: {x}", "المرفق يخفي نوعه الحقيقي: {x}"),
    "html_form": ("high", "The attachment is a web page that asks for a password: {x}", "المرفق صفحة ويب تطلب كلمة مرور: {x}"),
    "linktrick": ("high", "The link shows one address but opens another: {x}", "الرابط يعرض عنوانًا ويفتح عنوانًا آخر: {x}"),
    "form": ("high", "The message itself asks for a password: {x}", "الرسالة نفسها تطلب كلمة مرور: {x}"),
    "macro": ("mid", "The Office file contains macros, which can run commands: {x}", "ملف Office يحتوي وحدات ماكرو يمكنها تشغيل أوامر: {x}"),
    "template": ("mid", "The Office file loads something from the internet: {x}", "ملف Office يحمّل شيئًا من الإنترنت: {x}"),
    "disk": ("mid", "The attachment is a disk image, often used to get past protection: {x}", "المرفق صورة قرص، وتُستخدم كثيرًا لتجاوز الحماية: {x}"),
    "locked": ("mid", "The attachment has a password, so protection systems cannot look inside: {x}", "المرفق محمي بكلمة مرور فلا تستطيع أنظمة الحماية فحصه: {x}"),
    "html_file": ("mid", "The attachment is a web page: {x}", "المرفق صفحة ويب: {x}"),
    "pdfact": ("mid", "The PDF starts an action by itself: {x}", "ملف PDF ينفّذ إجراءً تلقائيًا: {x}"),
    "brand": ("high", "The sender's name claims a known company, but the address is not theirs: {x}", "اسم المرسل ينتحل شركة معروفة والعنوان ليس لها: {x}"),
    "letters": ("mid", "Uses special letters that look normal, to slip past filters: {x}", "يستخدم حروفًا خاصة تشبه الحروف العادية لتجاوز الفلاتر: {x}"),
    "sender": ("mid", "The sender's address is not a real address: {x}", "عنوان المرسل ليس عنوانًا صحيحًا: {x}"),
    "cheap": ("low", "Uses a cheap web ending that is common in fraud: {x}", "يستخدم امتدادًا رخيصًا شائعًا في الاحتيال: {x}"),
    "authfail": ("mid", "The receiving server could not confirm the sender: {x}", "لم يستطع الخادم المستقبل تأكيد هوية المرسل: {x}"),
    "display": ("mid", "The sender's name shows a different address or organisation: {x}", "اسم المرسل يعرض عنوانًا أو جهة مختلفة: {x}"),
    "reply": ("mid", "Replies go somewhere else: {x}", "الردود تذهب إلى عنوان آخر: {x}"),
    "iplink": ("mid", "The link uses a bare number instead of a name: {x}", "الرابط يستخدم رقمًا بدل اسم موقع: {x}"),
    "puny": ("mid", "The link uses foreign letters that can imitate a name: {x}", "الرابط يستخدم حروفًا أجنبية قد تقلّد اسمًا معروفًا: {x}"),
    "atlink": ("mid", "The link hides its real address behind an @ sign: {x}", "الرابط يخفي عنوانه الحقيقي خلف علامة @: {x}"),
    "victim": ("mid", "The link carries the receiver's email address: {x}", "الرابط يحمل بريد المستلم: {x}"),
    "short": ("low", "Short link that hides where it goes: {x}", "رابط مختصر يخفي وجهته: {x}"),
    "hosted": ("low", "Page on a free hosting service, common in phishing: {x}", "صفحة على خدمة استضافة مجانية، وهي شائعة في التصيد: {x}"),
    "push": ("low", "Pushes the reader to act fast: {x}", "تضغط على القارئ ليتصرف بسرعة: {x}"),
    "return": ("low", "The technical sender is different, also normal for mailing services: {x}", "المرسل التقني مختلف، وقد يكون طبيعيًا مع خدمات الإرسال: {x}"),
    "picture": ("low", "The message is mostly a picture. A link can hide in a QR code, which we do not read: {x}", "الرسالة عبارة عن صورة في معظمها، وقد يختفي رابط داخل رمز QR لا نقرأه: {x}"),
    "archive": ("low", "Archive we cannot open here: {x}", "ملف مضغوط لا نستطيع فتحه هنا: {x}"),
    "noauth": ("low", "The email holds no result of a sender check, so the sender could be anyone{x}", "لا تحتوي الرسالة على نتيجة تحقق من المرسل، فقد يكون أي شخص{x}"),
}


HINTS = ("push", "short", "hosted", "cheap")


def base(host):
    """The registered part of a name. A short rule, enough for names like example.com.ly."""
    p = host.lower().rstrip(".").split(".")
    return ".".join(p[-3:] if len(p) > 2 and len(p[-1]) == 2 and p[-2] in TWO else p[-2:])


def clean(v, n=300):
    v = re.sub(r"[\x00-\x1f\x7f]+", " ", str(v or "")).strip()
    v = re.sub(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f]", "", v)
    return v[:n] + ("…" if len(v) > n else "")


def arabic(x):
    """Our own words inside a finding, in Arabic. Names and addresses stay, marked so that they keep their direction."""
    for a, b in ((r"^(\S+) imitates (\S+) \((.*)\)$", "\\1 يقلّد \\2 (\\3)"), (r"^shows (\S+), opens (\S+)$", "يعرض \\1 ويفتح \\2"), (r"^(\S+), but replies to (\S+)$", "\\1 والردود تذهب إلى \\2"), (r", sent from no address$", "، بلا عنوان مرسل"), (r", sent from (\S+)$", "، والرسالة من \\1"),
                 (r"^sent through (\S+) ", "مرّت عبر \\1 "), (r"\(score (\d+)\)$", "(درجة الخطورة \\1)"), (r"^(\S+) looks like (\S+)$", "\\1 يشبه \\2"), (r"^opens (\S+)$", "يفتح \\1"), (r"\(hides its content\)$", "(يخفي محتواه)"), (r"^(\d+) pictures$", "عدد الصور \\1"),
                 (r"^password box in the message$", "خانة كلمة مرور داخل الرسالة"), (r"\(too large to unpack\)$", "(أكبر من أن يُفتح هنا)"), (r"^(.*)<([^<>]+)>$", "\\1(\\2)")):
        x = re.sub(a, b, x)
    return x


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def from_msg(raw):
    """Outlook .msg: the same facts as an .eml, read from its fields."""
    with olefile.OleFileIO(io.BytesIO(raw)) as o:
        def get(path, tag):
            for kind, enc in (("001F", "utf-16-le"), ("001E", "cp1256"), ("0102", None)):
                p = [*path, f"__substg1.0_{tag}{kind}"]
                if o.exists(p):
                    d = o.openstream(p).read(LIMIT)
                    return d if enc is None else d.decode(enc, "replace").rstrip("\0")
            return None
        heads = get([], "007D") or ""
        m = email.message_from_string(heads if isinstance(heads, str) else "", policy=email.policy.default)
        html = get([], "1013") or ""
        if isinstance(html, bytes):
            html = html.decode("utf-8", "replace")
        files = []
        for top in sorted({p[0] for p in o.listdir() if p[0].startswith("__attach")})[:100]:
            data = get([top], "3701")
            files.append((get([top], "3707") or get([top], "3704") or "attachment", data if isinstance(data, bytes) else b""))
        who = (get([], "0C1A") or "", get([], "5D01") or get([], "0C1F") or "")
        return m, get([], "0037") or "", who, get([], "1000") or "", html, files


class Mail:
    def __init__(self, raw):
        self.found, self.seen, self.links, self.files = [], set(), {}, []
        if raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            try:
                self.m, subject, (name, addr), text, html, files = from_msg(raw)
            except (OSError, IndexError, ValueError) as e:
                raise ValueError(f"The Outlook file is damaged. {e}")
            self.subject = clean(self.head("Subject") or subject)
            self.name, self.addr = self.one("From") if self.head("From") else (clean(name), clean(addr).lower())
        else:
            raw = raw.lstrip(b"\xef\xbb\xbf\r\n \t")
            self.m = email.message_from_bytes(raw, policy=email.policy.default)
            if not (self.m["From"] or self.m["Received"]) or not re.search(rb"(?im)^(?:from|received|return-path):", raw[:200_000]):
                raise ValueError("This is not an email file. Save the message as .eml or .msg, or paste its full source.")
            self.subject, (self.name, self.addr) = clean(self.head("Subject")), self.one("From")
            text, html, files = self.parts()
        self.text, self.html = text[:2_000_000], html[:4_000_000]
        self.collect()
        for name, data in files[:100]:
            self.attachment(str(name), data)

    def head(self, k):
        try:
            return str(self.m[k] or "")
        except Exception:                       # the header parser of Python fails on some broken headers
            return next((str(v) for h, v in self.m.raw_items() if h.lower() == k.lower()), "")

    def heads(self, k):
        return [re.sub(r"\s+", " ", str(v)) for h, v in self.m.raw_items() if h.lower() == k.lower()]

    def one(self, k):
        v = self.head(k)
        # Attackers put commas and quotes in the name on purpose; the address in the last brackets is what counts.
        if m := re.fullmatch(r"\s*(.*?)\s*<\s*([^<>\s]+@[^<>\s]+)\s*>\s*", v[:2000], re.S):
            return clean(m[1].strip('" ')), clean(m[2]).lower()
        n, a = next(iter(getaddresses([v])), ("", ""))
        return clean(n), clean(a).lower()

    def parts(self):
        text, html, files = "", "", []
        for n, p in enumerate(self.m.walk()):
            if n > 500:
                break
            if p.is_multipart() and p.get_content_type() != "message/rfc822":
                continue
            try:
                name = p.get_filename()
            except Exception:
                name = "attachment"
            kind = p.get_content_type()
            if kind == "message/rfc822":
                continue                          # walk() goes on into the forwarded message itself
            data = p.get_payload(decode=True) or b""
            if not name and kind in ("text/plain", "text/html"):
                body = data.decode(self.charset(p), "replace")
                if kind == "text/html":
                    html += body
                else:
                    text += body
            elif name or not kind.startswith("image/"):
                files.append((name or "attachment", data))
        return text, html, files

    @staticmethod
    def charset(p):
        try:
            c = p.get_content_charset() or "utf-8"
            "".encode(c)
            return c
        except Exception:
            return "utf-8"

    def add(self, key, x="", ref=""):
        x = clean(x)
        if (key, x) not in self.seen and sum(f["key"] == key for f in self.found) < 15:
            self.seen.add((key, x))
            self.found.append({"key": key, "level": TEXT[key][0], "x": x, "ref": ref})

    # ---- links ----
    def link(self, url, shown="", where="message"):
        url = clean(url, 2000)
        if re.match(r"(?i)https?:", url) and len(self.links) < 500:
            self.links.setdefault(url, {"url": url, "host": host_of(url), "shown": clean(shown, 200), "where": where})

    def collect(self):
        for u in re.findall(r"\bhttps?://[^\s\"'<>\]]{3,1500}", self.text, re.I):
            self.link(u.rstrip(".,;)"))
        if self.html:
            self.page(self.html, "message")

    def page(self, html, where):
        s = BeautifulSoup(html, "html.parser")
        for a in s.find_all(["a", "area"], href=True)[:1000]:
            self.link(a["href"].strip(), a.get_text(" ", strip=True), where)
        for f in s.find_all("form")[:50]:
            self.link(str(f.get("action") or ""), "form", where)
        for x in s.find_all("meta")[:50]:
            if m := re.search(r"(?i)url=\s*['\"]?(\S+?)['\"]?$", str(x.get("content") or "")):
                self.link(m[1], "opens by itself", where)
        secret = bool(s.find("input", {"type": re.compile("^password$", re.I)}))
        if where == "message":
            if secret:
                self.add("form", "password box in the message")
            self.pictures = len(s.find_all("img"))
            self.visible = s.get_text(" ", strip=True)
        return secret

    # ---- attachments ----
    def attachment(self, name, data, inside=""):
        trick = bool(re.search(r"[\u202a-\u202e\u2066-\u2069]", name))
        label = (inside + " > " if inside else "") + clean(name, 150)
        ends = [x for x in re.split(r"[.\s]+", clean(name, 400).lower()) if x]
        ext = ends[-1] if len(ends) > 1 else ""
        head = data[:8]
        self.files.append({"name": label, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "type": ext})
        program = head[:2] == b"MZ" or head[:4] == b"\x7fELF" or head[:8] == b"L\0\0\0\x01\x14\x02\0"
        if trick or program and ext not in RUNS or ext in RUNS and len(ends) > 2 and ends[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "zip"):
            self.add("fake_type", label)
        elif ext in RUNS or program:
            self.add("runs", label)
        if ext in DISK:
            self.add("disk", label)
        if ext in ("html", "htm", "shtml", "xhtml", "svg", "mht"):
            body = data[:4_000_000].decode("utf-8", "replace")
            secret = self.page(body, label)
            loose = body if len(body) < 1_000_000 else body[:1_000_000]
            # Phishing pages often arrive encoded, so that the password box only appears when they run.
            if secret or re.search(r"type\s*=\s*\\?[\"']?password", unquote(loose), re.I):
                self.add("html_form", label)
            elif re.search(r"\batob\s*\(|unescape\s*\(|fromCharCode|document\.write|eval\s*\(|location\s*(?:\.href)?\s*=", loose):
                self.add("html_form" if re.search(r"password|كلمة المرور", loose, re.I) else "html_file", label + " (hides its content)")
            else:
                self.add("html_file", label)
        if head[:4] == b"%PDF":
            if m := re.search(rb"/(?:JavaScript|JS|Launch|EmbeddedFile)\b", data):
                self.add("pdfact", f"{label} ({m[0].decode()})")
            for u in re.findall(rb"/URI\s*\((https?://[^)]{3,1500})\)", data)[:100]:
                self.link(u.decode("latin-1"), "", label)
        if head[:4] == b"\xd0\xcf\x11\xe0":
            try:
                with olefile.OleFileIO(io.BytesIO(data)) as o:
                    names = {"/".join(x).lower() for x in o.listdir()}
                if any("vba" in n or n.startswith("macros") for n in names):
                    self.add("macro", label)
                if "encryptedpackage" in names:
                    self.add("locked", label)
            except Exception:
                pass
        if ext in MACRO:
            self.add("macro", label)
        if head[:4] == b"PK\x03\x04":
            self.zipped(label, data, ext, inside)
        elif ext in ARCHIVE:
            self.add("archive", label)

    def zipped(self, label, data, ext, inside):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()[:2000]
                names = [i.filename for i in infos]
                if any(n.lower().endswith("vbaproject.bin") for n in names):
                    self.add("macro", label)
                if "[Content_Types].xml" in names:
                    for i in infos:
                        if i.filename.endswith(".rels") and i.file_size < 1_000_000:
                            for kind, to in re.findall(r'Type="[^"]*/(attachedTemplate|oleObject|frame|hyperlink)"[^>]*?Target="(https?://[^"]+)"', z.read(i).decode("utf-8", "replace")):
                                self.link(to.replace("&amp;", "&"), "", label)
                                if kind != "hyperlink":
                                    self.add("template", f"{label}, {to}")
                    return
                if any(i.flag_bits & 1 for i in infos):
                    self.add("locked", label)
                    for n in names:
                        if n.lower().rsplit(".", 1)[-1] in RUNS:
                            self.add("runs", f"{label} > {n}")
                    return
                if inside.count(">") > 1:
                    return
                left = 60_000_000
                for i in infos[:200]:
                    if not i.is_dir() and i.file_size <= left:
                        left -= i.file_size
                        self.attachment(i.filename, z.read(i), label)
                    elif i.file_size > left:
                        self.add("archive", f"{label} > {clean(i.filename)} (too large to unpack)")
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError, ValueError):
            self.add("archive", label)
        except Exception:                       # zlib errors and the like from damaged archives
            self.add("archive", label)

    # ---- judgement ----
    def judge(self, owned, known):
        """owned: {domain we protect: name of the organisation}, known: {value: score}."""
        dom = self.addr.rpartition("@")[2]
        mine = lambda h: owner_of(h, owned)
        near = {}
        for d in list(owned)[:3000]:
            for v in variants(d):
                near.setdefault(v, d)

        def copy(h):
            """The protected domain that this name imitates, if any."""
            if not h or mine(h):
                return None
            if base(h) in near:
                return near[base(h)]
            # portal.example.gov.ly.evil.com: the real name used as a prefix
            return next((d for d in owned if len(d) > 6 and re.search(rf"(?:^|[.-]){re.escape(d)}[.-]", h)), None) or next((d for d in owned if len(d) > 6 and "." in d and d.replace(".", "-") in h), None)

        if d := copy(dom):
            self.add("lookalike", f"{self.addr} imitates {d} ({owned[d]})")
        auth = " ".join(self.heads("Authentication-Results")[:1]) or " ".join(self.heads("ARC-Authentication-Results")[:1])
        got = {k: v.lower() for k, v in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", auth, re.I)}
        if not got and (r := self.heads("Received-SPF")):
            got = {"spf": r[0].split()[0].lower()}
        bad = [f"{k.upper()} {got[k]}" for k in ("dmarc", "spf", "dkim") if got.get(k) in ("fail", "softfail", "permerror", "none") and not (k != "dmarc" and got.get("dmarc") == "pass")]
        if mine(dom) and (got.get("dmarc") == "fail" or got.get("spf") in ("fail", "softfail") and got.get("dkim") != "pass"):
            self.add("forged", f"{self.addr} ({', '.join(bad)})")
        elif any(got.get(k) in ("fail", "softfail") for k in got) and bad:
            self.add("authfail", f"{self.addr} ({', '.join(bad)})")
        elif not got:
            self.add("noauth")
        for a in re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", self.name):
            if base(a) != base(dom):
                self.add("display", f"{self.name} <{self.addr}>")
        low = self.name.lower()
        if not mine(dom) and any(len(n) > 5 and n.lower() in low or len(d.split(".")[0]) > 4 and re.search(rf"\b{re.escape(d.split('.')[0])}\b", low) for d, n in owned.items()):
            self.add("display", f"{self.name} <{self.addr}>")
        # "lRS" with a small L, or Cyrillic letters: folded, so that they compare equal to the real name.
        flat = unicodedata.normalize("NFKC", self.name)
        for brand, (rx, folded, real) in BRANDS.items():
            if rx.search(flat.lower()) or folded.search(flat.translate(SAME).lower().replace("i", "l")):
                if not mine(dom) and not set(re.split(r"[.]", base(dom))[:1]) & set(real) and not (brand == "United Nations" and dom.endswith((".int", "un.org"))):
                    self.add("brand", f"{brand}, sent from {self.addr or 'no address'}")
                break
        odd = [c for c in self.subject + self.name if 0x1D400 <= ord(c) <= 0x1D7FF or 0xFF21 <= ord(c) <= 0xFF5A]
        mixed = re.search(r"[A-Za-z][\u0400-\u04ff]|[\u0400-\u04ff][A-Za-z]", self.subject + " " + self.name)
        if len(odd) > 2 or mixed:
            self.add("letters", (self.name if any(c in self.name for c in odd) else self.subject)[:120])
        if not re.fullmatch(r"[^@\s\"]+@(?:[\w-]+\.)+[\w-]{2,}", self.addr):
            self.add("sender", self.addr or "empty")
        for x in dict.fromkeys([dom, *(l["host"] for l in self.links.values())]):
            if x.rsplit(".", 1)[-1] in CHEAP and not mine(x):
                self.add("cheap", x)
        reply = self.one("Reply-To")[1]
        if reply and base(reply.rpartition("@")[2]) != base(dom) and base(reply.rpartition("@")[2]) not in self.head("List-Id") + self.head("List-Post") + self.head("Mailing-List"):
            self.add("reply", f"{self.addr}, but replies to {reply}")
        back = self.one("Return-Path")[1]
        if back and "@" in back and base(back.rpartition("@")[2]) != base(dom):
            self.add("return", back)

        to = {a.lower() for k in ("To", "Cc", "Delivered-To") for _, a in getaddresses([self.head(k)]) if "@" in a}
        for l in self.links.values():
            h, u = l["host"], l["url"]
            l["base"] = base(h)
            if d := copy(h):
                self.add("lookalike", f"{h} imitates {d} ({owned[d]})", u)
            m = HOSTRX.search(re.sub(r"^\s*https?://", "", l["shown"])) if re.match(r"\s*(?:https?://|www\.)?[\w.-]+\.[a-z]{2,24}(?:[/?#\s]|$)", l["shown"], re.I) and l["shown"].count(" ") < 2 else None
            if m and h and base(m[1]) != base(h) and m[1].rsplit(".", 1)[-1].lower() not in ("pdf", "doc", "docx", "xls", "xlsx", "zip", "html", "jpg", "png"):
                self.add("linktrick", f"shows {m[1].lower()}, opens {h}", u)
            if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", h) and h:
                self.add("iplink", u, u)
            if "xn--" in h:
                try:
                    self.add("puny", f"{h} looks like {h.encode().decode('idna')}", u)
                except UnicodeError:
                    self.add("puny", h, u)
            if "@" in urlsplit(u).netloc if h else False:
                self.add("atlink", f"opens {h}", u)
            if not mine(h) and any(a in unquote(u).lower() for a in to):
                self.add("victim", h, u)
            if base(h) in SHORT:
                self.add("short", u, u)
            elif any(h == x or h.endswith("." + x) for x in HOSTED):
                self.add("hosted", h, u)
        for v in dict.fromkeys(x for l in self.links.values() for x in (l["url"], l["host"])):
            if v in known:
                self.add("known", f"{v} (score {known[v]})", v)
        for f in self.files:
            if f["sha256"] in known:
                self.add("known", f"{f['name']} (score {known[f['sha256']]})", f["sha256"])
        path = self.path()
        for p in path:
            if p["ip"] in known:
                self.add("known", f"sent through {p['ip']} (score {known[p['ip']]})", p["ip"])
        words = list(dict.fromkeys(m.lower() for m in PUSH.findall(f"{self.subject} {self.text[:20000]} {getattr(self, 'visible', '')[:20000]}")))
        if words:
            self.add("push", ", ".join(words[:5]))
        if getattr(self, "pictures", 0) and len(getattr(self, "visible", "") + self.text) < 120 and not self.links:
            self.add("picture", f"{self.pictures} pictures")

        order = {"high": 0, "mid": 1, "low": 2}
        self.found.sort(key=lambda f: order[f["level"]])
        n = [sum(f["level"] == k for f in self.found) for k in ("high", "mid", "low")]
        verdict = "bad" if n[0] else "suspicious" if n[1] >= 2 or n[1] and n[2] >= 1 and any(f["key"] in HINTS for f in self.found) else "check" if n[1] or any(f["key"] in HINTS for f in self.found) else "clear"
        try:
            sent = parsedate_to_datetime(self.head("Date")).isoformat() if self.head("Date") else None
        except (ValueError, TypeError, IndexError):
            sent = None
        named = {f["key"]: f for f in self.found}
        hot = {f["ref"] for f in self.found if f["ref"] and f["level"] != "low"}
        block = []
        for l in self.links.values():
            # A whole hosting service or a normal site is not something to block by name.
            if l["url"] in hot and not mine(l["host"]):
                shared = l["base"] in SHORT or any(l["host"].endswith(x) for x in HOSTED)
                block.append(["url", l["url"]] if shared else ["domain" if not re.fullmatch(r"[\d.]+", l["host"]) else "ipv4", l["host"]])
        if dom and dom not in FREE and not mine(dom) and "lookalike" in named and any(self.addr in f["x"] for f in self.found if f["key"] == "lookalike"):
            block.append(["domain", dom])
        elif verdict == "bad" and self.addr and not mine(dom):
            block.append(["email", self.addr])
        for f in self.files:
            if any(x["key"] in ("runs", "fake_type", "html_form", "known") and x["x"].startswith(clean(f["name"])) for x in self.found):
                block.append(["sha256", f["sha256"]])
        copied = sorted({owned[d] for d in owned if any(f["key"] in ("lookalike", "forged") and (d in f["x"]) for f in self.found)})
        for f in self.found:
            f["say"], f["say_ar"] = TEXT[f["key"]][1].replace("{x}", f["x"]), TEXT[f["key"]][2].replace("{x}", arabic(f["x"]))
        return {"verdict": verdict, "subject": self.subject, "from": self.addr, "from_name": self.name, "reply_to": reply, "to": sorted(to)[:20], "sent": sent, "auth": got, "findings": self.found, "links": list(self.links.values())[:200],
                "files": self.files[:200], "path": path, "block": [list(x) for x in dict.fromkeys(map(tuple, block))], "imitates": copied, "body": clean(self.text or getattr(self, "visible", ""), 3000)}

    def path(self):
        """The servers the message passed, first one first. Only the lines added by your own servers can be trusted."""
        out = []
        for r in reversed(self.heads("Received")[:30]):
            ips = [x for x in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", r.split(" by ")[0]) if self.public(x)]
            m = re.search(r"from (\S+)", r)
            by = re.search(r" by (\S+)", r)
            out.append({"from": clean(m[1] if m else "", 120), "ip": ips[-1] if ips else "", "by": clean(by[1].rstrip(";") if by else "", 120), "time": clean(r.rsplit(";", 1)[-1], 60) if ";" in r else ""})
        return out

    @staticmethod
    def public(ip):
        try:
            return ip_address(ip).is_global
        except ValueError:
            return False


def warning(r, who, lang):
    """A short warning that an organisation can send to its staff."""
    ar, bad = lang == "ar", r["verdict"] in ("bad", "suspicious")
    hide = lambda v: re.sub(r"^http", "hxxp", v).replace(".", "[.]")
    top = [f["say_ar" if ar else "say"] for f in r["findings"] if f["level"] != "low"][:6]
    top = [re.sub(r"https?://", lambda m: m[0].replace("http", "hxxp"), x) for x in top]
    sign = [who.get("name_ar" if ar else "name") or ("[اسم الفريق]" if ar else "[Team name]"), *(who.get(k) for k in ("email", "phone") if who.get(k))]
    if ar:
        t = ["الموضوع: تحذير من رسالة تصيد" if bad else "الموضوع: نتيجة فحص رسالة بريد", "درجة المشاركة: TLP:GREEN", "", "السلام عليكم،", "", "وصلتنا رسالة احتيالية قد تصل إلى موظفيكم أيضًا. نرجو تنبيههم وعدم التعامل معها." if bad else "فحصنا الرسالة التي أبلغتم عنها، ولم نجد دليلًا قاطعًا على أنها تصيد. تحققوا من المرسل بالهاتف قبل الرد عليها.", "", "كيف تبدو الرسالة:", f"- العنوان: {r['subject'] or '(بلا عنوان)'}", f"- المرسل الظاهر: {r['from_name']} ({hide(r['from'])})"]
        t += ["", "ما وجدناه:", *(f"- {x}" for x in top)] if top else []
        t += ["", "المطلوب منكم:", "1. لا تفتحوا الرابط أو المرفق، ولا تردوا على الرسالة.", "2. من أدخل كلمة مروره فليغيّرها الآن من جهاز سليم، وليُنهِ الجلسات المفتوحة ويفعّل التحقق بخطوتين.", "3. من فتح المرفق فليفصل جهازه عن الشبكة ويبلغ قسم التقنية.", "4. ابحثوا في سجلات البريد عن رسائل مشابهة واحذفوها."] if bad else []
        t += ["", "للحجب في البريد والجدار الناري:", *(f"- {hide(v)}" for _, v in r["block"][:20])] if bad and r["block"] else []
        return "\n".join(t + ["", "للتواصل:", *sign])
    t = ["Subject: Warning about a phishing email" if bad else "Subject: Result of the email check", "Sharing level: TLP:GREEN", "", "Hello,", "", "We received a fraudulent email that may reach your staff too. Please warn them and do not act on it." if bad else "We checked the email you reported and found no firm proof that it is phishing. Confirm the sender by phone before you answer it.", "", "What it looks like:", f"- Subject: {r['subject'] or '(none)'}", f"- Shown sender: {r['from_name']} ({hide(r['from'])})"]
    t += ["", "What we found:", *(f"- {x}" for x in top)] if top else []
    t += ["", "What we ask you to do:", "1. Do not open the link or the attachment, and do not reply.", "2. Anyone who entered a password should change it now from a clean computer, end open sessions and turn on two-step sign-in.", "3. Anyone who opened the attachment should take the computer off the network and tell IT.", "4. Search your mail logs for similar messages and remove them."] if bad else []
    t += ["", "To block on mail and firewall:", *(f"- {hide(v)}" for _, v in r["block"][:20])] if bad and r["block"] else []
    return "\n".join(t + ["", "Contact:", *sign])


@api.post("/mail")
async def check(request: Request, u=Depends(analyst)):
    """Body: the raw .eml or .msg file, or the pasted source of a message. Nothing of it is stored."""
    raw = bytearray()
    async for c in request.stream():
        raw += c
        if len(raw) > LIMIT:
            raise HTTPException(413, "That email is over 40 MB.")
    db = S["db"]
    try:
        m = await asyncio.to_thread(Mail, bytes(raw))
    except (ValueError, RecursionError) as e:
        raise HTTPException(400, str(e) if isinstance(e, ValueError) else "The email is nested too deeply.")
    except Exception:
        raise HTTPException(400, "Could not read this email. It may be damaged.")
    owned = {r["domain"]: r["name"] for r in await db.q("SELECT d.domain,o.name FROM org_domains d JOIN orgs o ON o.id=d.org_id WHERE o.active")}
    try:
        conf = load_config()
    except OSError:
        conf = {}
    for d in await db.domains(conf):
        owned.setdefault(d, "your own domain")
    names = list(dict.fromkeys([*(x for l in m.links.values() for x in (l["url"], l["host"])), *(f["sha256"] for f in m.files), *(p["ip"] for p in m.path() if p["ip"])]))[:3000]
    known = {x["name"]: x["score"] for x in await db.q("SELECT name,ioc_score(data,event_date) AS score FROM stix_objects o WHERE type='indicator' AND name=ANY(%s) AND ioc_score(data,event_date)>=30 "
                                                       "AND NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.object_id=o.id AND v.verdict='false_positive')", (names,))} if names else {}
    r = await asyncio.to_thread(m.judge, owned, known)
    who = await team(db)
    r["text"] = {k: warning(r, who, k) for k in ("ar", "en")}
    await db.audit(u["username"], "checked an email", f"{r['verdict']}, {len(r['findings'])} findings")
    return r
