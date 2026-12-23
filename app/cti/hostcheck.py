"""Works out what happened on a hacked server: reads the file from our collection script, or plain web and sign-in logs, or a copy of a website.

It finds web shells, back doors, password guessing and attacks in web logs, links them by address and time, and orders them into the likely path of the attack.
Everything is read as text. Nothing from the evidence is run, opened or written to disk. The findings are signs for a person to check.
"""
import gzip, io, posixpath, re, signal, tarfile, threading, time, zipfile, zlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import unquote_plus

LIMIT = 5_000_000_000
BUDGET = 180
EACH = 4                             # seconds for one script. A file that needs longer was made to block us
PIECE = 300_000                      # how much of the start and of the end of a script is read
STAGES = ("probe", "entry", "foothold", "stay", "data", "hide")
MONTH = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

# key: (level, stage, English, Arabic). {x} is the detail that differs.
TEXT = {
    "webattack": ("low", "probe", "Web attacks: {x}", "هجمات على الموقع: {x}"),
    "scanner": ("low", "probe", "An attack tool scanned the website: {x}", "أداة هجوم فحصت الموقع: {x}"),
    "guess": ("low", "probe", "Password guessing against {x}", "تخمين كلمات مرور على {x}"),
    "guess_ok": ("high", "entry", "Signed in after many wrong passwords: {x}", "دخول ناجح بعد محاولات خاطئة كثيرة: {x}"),
    "login_ok": ("mid", "entry", "Password guessing on a login page ended with a different answer, so one may have worked: {x}", "تخمين على صفحة دخول انتهى برد مختلف، وقد تكون محاولة نجحت: {x}"),
    "root_pw": ("mid", "entry", "The main administrator signed in from the internet with a password: {x}", "دخول حساب المدير الرئيسي من الإنترنت بكلمة مرور: {x}"),
    "same_ip": ("high", "entry", "An address that attacked the website also signed in: {x}", "عنوان هاجم الموقع ثم سجّل الدخول إلى الخادم: {x}"),
    "shell_file": ("high", "foothold", "Web shell, a page that gives an attacker control: {x}", "صفحة تحكم خبيثة (Web shell): {x}"),
    "shell_maybe": ("mid", "foothold", "Script that may be a web shell, needs a look: {x}", "ملف قد يكون صفحة تحكم خبيثة ويحتاج مراجعة: {x}"),
    "shell_used": ("high", "foothold", "The web shell was used: {x}", "تم استخدام صفحة التحكم الخبيثة: {x}"),
    "odd_script": ("mid", "foothold", "A script in a folder for uploads or images answered requests: {x}", "ملف برمجي داخل مجلد رفع أو صور استجاب لطلبات: {x}"),
    "webchild": ("high", "foothold", "The web server is running system commands: {x}", "خادم الويب يشغّل أوامر نظام: {x}"),
    "reverse": ("high", "foothold", "A program gives remote control of the server: {x}", "برنامج يعطي تحكمًا عن بعد بالخادم: {x}"),
    "badproc": ("high", "foothold", "Suspicious program running: {x}", "برنامج مشبوه يعمل: {x}"),
    "miner": ("high", "foothold", "Cryptocurrency miner: {x}", "برنامج تعدين عملات رقمية: {x}"),
    "ghost": ("mid", "foothold", "A running program whose file was deleted or sits in a temporary folder: {x}", "برنامج يعمل وملفه محذوف أو داخل مجلد مؤقت: {x}"),
    "tmpfile": ("mid", "foothold", "Program in a temporary folder: {x}", "ملف تنفيذي داخل مجلد مؤقت: {x}"),
    "av": ("high", "foothold", "Microsoft Defender found: {x}", "اكتشف Microsoft Defender: {x}"),
    "psbad": ("mid", "foothold", "PowerShell ran a script that Windows marked as suspicious: {x}", "شغّل PowerShell أمرًا صنّفه ويندوز مشبوهًا: {x}"),
    "history": ("mid", "foothold", "Command typed on the server that attackers often use: {x}", "أمر كُتب على الخادم يستخدمه المهاجمون كثيرًا: {x}"),
    "uid0": ("high", "stay", "Hidden administrator account: {x}", "حساب مدير مخفي: {x}"),
    "emptypw": ("high", "stay", "Account without a password: {x}", "حساب بلا كلمة مرور: {x}"),
    "newuser": ("mid", "stay", "New account created: {x}", "إنشاء حساب جديد: {x}"),
    "newadmin": ("mid", "stay", "Account added to the administrators: {x}", "إضافة حساب إلى المديرين: {x}"),
    "nopasswd": ("mid", "stay", "Account that becomes administrator without a password: {x}", "حساب يأخذ صلاحية المدير بلا كلمة مرور: {x}"),
    "key": ("low", "stay", "SSH key that opens an administrator account, check who owns it: {x}", "مفتاح SSH يفتح حساب المدير، تحقق من صاحبه: {x}"),
    "keycmd": ("mid", "stay", "SSH key added recently: {x}", "مفتاح SSH أضيف حديثًا: {x}"),
    "job": ("high", "stay", "Scheduled task that runs attacker-style commands: {x}", "مهمة مجدولة تشغّل أوامر مشبوهة: {x}"),
    "service": ("high", "stay", "Service that starts a suspicious program: {x}", "خدمة تشغّل برنامجًا مشبوهًا: {x}"),
    "startup": ("high", "stay", "Suspicious command that runs at start or sign-in: {x}", "أمر مشبوه يعمل عند التشغيل أو الدخول: {x}"),
    "preload": ("high", "stay", "A library is forced into every program, a common way to hide: {x}", "مكتبة مفروضة على كل البرامج، وهي طريقة شائعة للإخفاء: {x}"),
    "suid": ("high", "stay", "Program that gives anyone administrator rights: {x}", "برنامج يعطي صلاحية المدير لأي مستخدم: {x}"),
    "changed": ("high", "stay", "System program that differs from the original: {x}", "برنامج نظام مختلف عن الأصل: {x}"),
    "sticky": ("high", "stay", "Back door on the Windows sign-in screen: {x}", "باب خلفي في شاشة دخول ويندوز: {x}"),
    "wmi": ("mid", "stay", "Hidden automatic command (WMI), check that you know it: {x}", "أمر تلقائي مخفي (WMI)، تحقق أنكم تعرفونه: {x}"),
    "webconf": ("high", "stay", "Website setting that turns other files into programs: {x}", "إعداد في الموقع يحوّل ملفات أخرى إلى برامج: {x}"),
    "exposed": ("high", "data", "Sensitive file was downloaded from the website: {x}", "تنزيل ملف حساس من الموقع: {x}"),
    "bigout": ("mid", "data", "An attacking address downloaded a lot: {x}", "عنوان مهاجم نزّل كمية كبيرة: {x}"),
    "knownip": ("high", "foothold", "The server is connected to an address known as malicious: {x}", "الخادم متصل بعنوان معروف بأنه خبيث: {x}"),
    "cleared": ("high", "hide", "Security log was cleared: {x}", "مسح سجل الأمان: {x}"),
    "emptylog": ("mid", "hide", "Log is empty or switched off: {x}", "سجل فارغ أو موقوف: {x}"),
    "avoff": ("mid", "hide", "Microsoft Defender is off or skips this: {x}", "Microsoft Defender موقوف أو يتجاهل: {x}"),
    "hostsfile": ("mid", "hide", "A security or update site is blocked in the hosts file: {x}", "موقع حماية أو تحديث محجوب في ملف hosts: {x}"),
}
FIX = {
    "shell": ("Take the website offline or limit it to your own addresses. Keep a copy of the web shell, then remove it.", "أوقفوا الموقع أو اقصروا الوصول على عناوينكم. احتفظوا بنسخة من صفحة التحكم ثم احذفوها."),
    "hole": ("Find and close the hole that let it in: update the website system and its plugins, and stop scripts from running in upload folders.", "حددوا الثغرة وأغلقوها: حدّثوا نظام الموقع وإضافاته وامنعوا تشغيل الملفات البرمجية داخل مجلدات الرفع."),
    "login": ("Change every password on this server from a clean computer, including the database and website administrators. End open sessions.", "غيّروا كل كلمات المرور على هذا الخادم من جهاز سليم، ومنها قاعدة البيانات ومديرو الموقع. أنهوا الجلسات المفتوحة."),
    "remote": ("Do not leave SSH or Remote Desktop open to the internet. Allow them through a VPN only, use keys, and limit wrong attempts.", "لا تتركوا SSH أو سطح المكتب البعيد مفتوحين للإنترنت. اسمحوا بهما عبر VPN فقط، واستخدموا المفاتيح، وحددوا المحاولات الخاطئة."),
    "backdoor": ("Remove the back doors listed below, then check again. If one is a changed system program, rebuild the server from a clean copy.", "أزيلوا الأبواب الخلفية المذكورة أدناه ثم أعيدوا الفحص. إذا كان أحدها برنامج نظام معدّلًا فأعيدوا بناء الخادم من نسخة سليمة."),
    "isolate": ("Cut the server off from the network, but do not switch it off: its memory is evidence.", "افصلوا الخادم عن الشبكة ولا تطفئوه، لأن ذاكرته دليل."),
    "block": ("Block the attacking addresses at the firewall, and look for them in the logs of your other servers.", "احجبوا العناوين المهاجمة في الجدار الناري، وابحثوا عنها في سجلات خوادمكم الأخرى."),
    "data": ("Treat the downloaded files as stolen. Change every password and key inside them, and work out whose data they held.", "اعتبروا الملفات التي تم تنزيلها مسروقة. غيّروا كل كلمة مرور ومفتاح بداخلها، وحددوا أصحاب البيانات."),
    "keep": ("Save the original logs and a copy of the disk before you clean anything.", "احفظوا السجلات الأصلية ونسخة من القرص قبل تنظيف أي شيء."),
    "logs": ("Send logs to a second machine, so that an attacker on this server cannot erase them.", "أرسلوا السجلات إلى جهاز آخر حتى لا يستطيع المهاجم مسحها."),
}

# ---------- rules ----------
REQ = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|php://input|getallheaders\s*\("
RUN = r"\b(?:eval|assert|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec|create_function|call_user_func(?:_array)?|array_map|array_filter|usort|include|require)"
SHELLS = [(re.compile(p, re.I | re.S), high, why) for p, high, why in (
    (r"\b(?:eval|assert|system|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\((?:[@\s]|\(string\)|(?:trim|stripslashes|base64_decode|urldecode|str_rot13|gzinflate)\s*\()*(?:" + REQ + ")", 1, "runs whatever a visitor sends"),
    (r"(?<![>\w:$])exec\s*\(\s*@?\s*\$_(?:GET|POST|REQUEST|COOKIE)\b", 1, "runs whatever a visitor sends"),
    (r"(?:=|\becho|\bprint|\breturn|\(|;|<\?(?:php|=)?)\s*`[^`\n]{0,80}\$_(?:GET|POST|REQUEST|COOKIE)\b[^`\n]{0,80}`", 1, "runs whatever a visitor sends"),
    (r"\$_(?:GET|POST|REQUEST|COOKIE)\s*[\[{][^\]}]{1,60}[\]}]\s*\(", 1, "calls any function a visitor names"),
    (r"\$(\w{1,40})\s*=(?:[@\s]|(?:trim|base64_decode)\s*\()*\$_(?:GET|POST|REQUEST|COOKIE)\b[^;]{0,80};.{0,1500}?\b(?:eval|assert|shell_exec|passthru|popen|proc_open|(?<![>\w:])system|(?<![>\w:$])exec)\s*\(\s*@?[\"']?\s*\$\1\b", 1, "runs whatever a visitor sends"),
    (r"\b(?:eval|assert)\s*\([@\s]*(?:gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|strrev|convert_uudecode)\s*\(", 1, "runs hidden, encoded code"),
    (r"preg_replace\s*\(\s*([\"'])(.)[^\"'\n]{0,200}\2[imsxu]*e[imsxu]*\1\s*,[^;]{0,200}(?:" + REQ + ")", 1, "runs whatever a visitor sends"),
    (r"php://input.{0,1500}(?:openssl_decrypt|\^\s*\$\w+).{0,1500}\beval\s*\(", 1, "encrypted remote control"),
    (r"(?:base64_decode|\^\s*\$\w+).{0,800}\$_SESSION\s*\[.{0,800}(?:\beval\s*\(|create_function)", 1, "encrypted remote control"),
    (r"<%@?.{0,3000}getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*(?:request\s*\.\s*getParameter|(?:new\s+String\s*\[\]\s*\{[^}]{0,120})?request\s*\.)", 1, "runs whatever a visitor sends"),
    (r"<%.{0,6000}request\s*\.\s*getParameter\s*\(.{0,3000}(?:getRuntime\s*\(\s*\)|ProcessBuilder\s*\()", 1, "runs commands from a request"),
    (r"<(?:%|jsp:).{0,8000}\bdefineClass\s*\(.{0,4000}(?:getReader|getInputStream|getParameter|Cipher|Base64)", 1, "loads code sent by a visitor"),
    (r"<(?:%|jsp:).{0,8000}(?:Cipher|Base64|getReader|getParameter).{0,4000}\bdefineClass\s*\(", 1, "loads code sent by a visitor"),
    (r"<%.{0,4000}ScriptEngine.{0,2000}\.eval\s*\(\s*request\s*\.", 1, "runs whatever a visitor sends"),
    (r"<%.{0,2000}\b(?:eval|execute|executeglobal)\s*[\s(]\s*request\b", 1, "runs whatever a visitor sends"),
    (r"<%@?.{0,3000}\beval\s*\(\s*(?:Request|System\.Text|Convert)\b", 1, "runs whatever a visitor sends"),
    (r"(?:runat\s*=\s*[\"']?server|<%@).{0,8000}Request\b.{0,6000}(?:Process\.Start|ProcessStartInfo|new\s+Process\b)", 1, "runs commands from a request"),
    (r"(?:runat\s*=\s*[\"']?server|<%@).{0,8000}Assembly\s*\.?\s*(?:GetMethod[^;]{0,60})?\.?Load\s*\(.{0,2000}(?:Request|Rijndael|Session)", 1, "loads code sent by a visitor"),
    (r"(?:Request|Rijndael).{0,4000}Assembly.{0,80}Load.{0,400}CreateInstance", 1, "loads code sent by a visitor"),
    (r"wscript\.shell.{0,2000}\.(?:exec|run)\s*\(.{0,300}(?:request|cmd)", 1, "runs commands from a request"),
    (r"\$\w{1,40}\s*\(\s*@?\s*(?:base64_decode\s*\(\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\s*[\[{][^)]{0,60}\)\s*;", 1, "calls a hidden function on what a visitor sends"),
    (r"\bpreg_replace\s*\(\s*([\"'])([/#~|@!%])[^\"'\n]{0,120}\2[a-z]{0,6}e[a-z]{0,6}\1\s*,", 1, "runs code through a text replace"),
    (r"\b(?:array_(?:filter|map|walk|reduce|diff_u\w+|u\w+|intersect_u\w+)|u[ak]?sort|register_(?:shutdown|tick)_function|call_user_func(?:_array)?|filter_var|iterator_apply|preg_replace_callback|mb_ereg_replace)\s*\((?=[^;]{0,300}(?:" + REQ + r"))(?=[^;]{0,300}(?:[\"']assert|base64_decode|[\"']system|[\"']eval))", 1, "runs whatever a visitor sends"),
    (r"(?:c99|r57|b374k|wso|weevely|filesman|alfa|indoxploit|phpspy|jspspy|aspxspy|antsword|godzilla|behinder)[ _-]?(?:shell|team|webshell)\b", 0, "names a known web shell"),
    (r"(?:\\x[0-9a-f]{2}){12,}.{0,4000}" + RUN + r"\s*\(", 0, "hidden code"),
    (r"\$\w{1,30}\s*=\s*[\"'][a-z0-9+/=]{3000,}[\"'].{0,3000}(?:\beval\b|\bassert\b|create_function|\$\w{1,30}\s*\()", 0, "large block of encoded code"),
    (r"move_uploaded_file\s*\(\s*\$_FILES[^;]{0,200}\$_(?:FILES|GET|POST|REQUEST)[^;]{0,100};(?![\s\S]{1500})", 0, "small page that accepts any upload"),
)]
# Pages in these languages hardly ever do such things in a normal website, so finding them together is enough. (needed, all of these, high, why)
JSP = [(re.compile(p, re.I), q and re.compile(q, re.I), high, why) for p, q, high, why in (
    (r"getRuntime\s*\(|\bProcessBuilder\b|ProcessImpl", None, 1, "runs system commands"),
    (r"\bdefineClass\b|extends\s+ClassLoader|URLClassLoader", r"request|getParameter|Base64|Cipher", 1, "loads code sent by a visitor"),
    (r"new\s+(?:java\.io\.)?FileOutputStream\s*\([^;]{0,200}getParameter", None, 1, "writes any file a visitor sends"),
    (r"ScriptEngine|javax\.el|ELProcessor|Expression\s*\(", r"getParameter", 1, "runs whatever a visitor sends"),
    (r"FileOutputStream|FileWriter|RandomAccessFile|listFiles\s*\(|FileInputStream|FileReader", r"getParameter|getInputStream", 0, "manages files on the server"),
    (r"getMethod\s*\(|\.invoke\s*\(", r"getParameter|getHeader", 0, "calls code named by a visitor"),
    (r"DriverManager\.getConnection", r"getParameter", 0, "runs any database command"))]
ASP = [(re.compile(p, re.I), q and re.compile(q, re.I), high, why) for p, q, high, why in (
    (r"\b(?:execute|executeglobal|eval)\s*[\s(]", r"request", 1, "runs whatever a visitor sends"),
    (r"wscript\.shell|shell\.application|72C24DD5-D70A-438B|13709620-C279-11CE|F935DC22-1CF0-11D0", r"request|createobject|<%", 1, "runs system commands"),
    (r"System\.Diagnostics|\bProcessStartInfo\b|\bProcess\.Start\b", r"\bProcess(?:StartInfo)?\b[^;\n]{0,80}(?:new|=|\()", 1, "runs system commands"),
    (r"Assembly\b.{0,60}\bLoad\b", r"Request|Session|Base64", 1, "loads code sent by a visitor"),
    (r"VBScript\.Encode|JScript\.Encode", None, 1, "hidden, encoded code"),
    (r"xp_cmdshell", None, 1, "runs system commands through the database"),
    (r"scripting\.filesystemobject|adodb\.stream|SaveToFile|\.SaveAs\s*\(|\bnew\s+(?:FileStream|StreamWriter|DirectoryInfo)\b|\b(?:File|Directory)\.(?:Delete|Copy|Move|Create|WriteAll|GetFiles)", r"request|textbox|runat", 0, "manages files on the server"),
    (r"\.CreateTextFile\s*\(", None, 0, "writes files on the server"),
    (r"SqlConnection\s*\(\s*\w+\.(?:Text|Value)", None, 0, "runs any database command"))]
SINKS = re.compile(r"(?<![>\w:$'\"])(system|shell_exec|passthru|popen|proc_open|exec|pcntl_exec)\s*\(", re.I)
CODE = re.compile(r"\.(?:php\d?|phtml|phar|inc|jspx?|jspf|aspx?|ashx|asmx|asa|cer|cgi)$", re.I)
PICTURE = re.compile(r"\.(?:jpe?g|png|gif|ico|bmp|webp|svg|txt|css|log)$", re.I)
UPDIR = re.compile(r"/(?:uploads?|uploadfiles?|userfiles?|images?|img|pics?|photos?|avatars?|attachments?|media|files?|tmp|temp|cache|static|css|fonts?|backup)/(?:[^/?]+/)*[^/?]+\.(?:php\d?|phtml|jspx?|aspx?|ashx|cgi)$", re.I)
LEGIT = re.compile(r"/(?:index|thumb|timthumb|image|download|get|css|js|load-(?:styles|scripts))\.(?:php|aspx?|ashx|jsp)$", re.I)

ATTACKS = [(k, en, ar, re.compile(p)) for k, en, ar, p in (
    ("jndi", "Log4Shell", "Log4Shell", r"\$\{[^}]{0,40}jndi|\$\{(?:lower|upper|::-|env:)"),
    ("rce", "running commands", "تنفيذ أوامر", r"/dev/tcp/|[;|&`(]\s*(?:wget|curl|id|whoami|uname|cat|nc|bash|sh|powershell|cmd)\b[ ;|&$)%]|cmd\.exe|/bin/(?:ba)?sh|\$\(|(?:auto_prepend_file|allow_url_include)|\bchr\(\d+\)\s*\.|(?:system|passthru|shell_exec|phpinfo|assert|eval)\s*\("),
    ("framework", "known holes in web systems", "ثغرات معروفة في أنظمة الويب", r"invokefunction|think\\?app|\(#(?:_memberaccess|context|cmd|dm)|ognl\.|class\.module\.classloader|/wls-wsat/|/_async/|console\.portal|autodiscover\.json.{0,80}@|/owa/auth/x\.js|/vendor/phpunit/.*eval-stdin|/solr/.{0,60}(?:config|dataimport)|/actuator/(?:env|heapdump|gateway)|/geoserver/.{0,120}exec|/cgi-bin/.{0,40}(?:\.%2e|\.\./)|/manager/html|/boaform/|/hnap1|\{\{.{0,60}\}\}"),
    ("sqli", "SQL injection", "حقن SQL", r"union[\s/*+]+(?:all[\s/*+]+)?select|information_schema|(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s*\(|waitfor\s+delay|['\"]\s*(?:or|and)\s+['\"]?\w+['\"]?\s*(?:=|like)|\b(?:or|and)\s+\d+\s*=\s*\d+|xp_cmdshell|into\s+(?:out|dump)file|order\s+by\s+\d{2,}"),
    ("lfi", "reading server files", "قراءة ملفات الخادم", r"(?:\.\.[/\\]){2,}|/etc/(?:passwd|shadow)|win\.ini|/proc/self|(?:php|file|expect|phar|data)://|web-inf/web\.xml"),
    ("shellhunt", "looking for web shells left by others", "البحث عن صفحات تحكم تركها آخرون", r"/(?:shell|cmd|c99|r57|wso|b374k|alfa|webshell|1|x|xx|up|0|indoxploit|mini|marijuana|gecko)\.(?:php|jsp|aspx?)(?:\?|$)"),
    ("secrets", "looking for secret files and backups", "البحث عن ملفات سرية ونسخ احتياطية", r"/\.(?:env|git/|svn/|aws/|ssh/|ds_store|htpasswd)|/(?:id_rsa|wp-config\.php[.~_]|web\.config\.|config\.(?:php|json|yml)[.~]|phpinfo\.php)|\.(?:sql|bak|old|swp|mdb|dump)(?:\.(?:gz|zip))?(?:\?|$)|/(?:backup|www|site|web|db|database|dump|wwwroot|html|data)\.(?:zip|rar|tar|tar\.gz|tgz|7z|gz)(?:\?|$)"),
    ("xss", "script injection", "حقن سكربت", r"<script|javascript:|onerror\s*=|onload\s*="),
)]
# One cheap test decides whether a line needs the full set.
HINT = re.compile(r"[$;|`<>{}'\"\\]|\.\.|\(|/\.|select|sleep|etc/|://|jndi|invokefunction|wls-|_async|autodiscover|phpunit|actuator|solr|manager/html|boaform|hnap1|cgi-bin|\.(?:sql|bak|old|swp|mdb|dump|zip|rar|tar|tgz|7z|gz)|(?:shell|cmd|c99|r57|wso|b374k|alfa|/1|/x|/xx|/up|/0|indoxploit|mini|marijuana|gecko|phpinfo)\.(?:php|jsp|asp)|id_rsa|console\.portal| or | and | by |class\.module|x\.js|web\.config\.|wp-config|win\.ini")
TOOLS = re.compile(r"sqlmap|nikto|nuclei|acunetix|netsparker|wpscan|dirsearch|dirbuster|gobuster|feroxbuster|ffuf|masscan|zgrab|nmap|hydra|openvas|nessus|w3af|havij|fscan|xray|jaeles|awvs|zmeu|morfeus", re.I)
LOGIN = re.compile(r"/(?:[^/?]*(?:login|signin|sign-in|logon|auth|j_security_check|session)[^/?]*|xmlrpc\.php|administrator/index\.php|admin/?(?:index\.php)?)$", re.I)
WEB = re.compile(r'^(?:[\w.*:-]+ )?([0-9a-fA-F.:]{3,45}),? .*?\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d ?[+-]?\d{0,4})\] "([A-Z]{3,10}) (.*?)(?: HTTP/[\d.]+)?" (\d{3}) (\d+|-)(?: "([^"]*)" "((?:[^"\\]|\\.)*)")?')
SSH = re.compile(r"^(?:(\w{3}) +(\d+) ([\d:]{8})|(\d{4}-\d\d-\d\d[T ][\d:]{8})(?:\.\d+)?([+-]\d\d:?\d\d|Z)?) \S+ (\S+?)(?:\[\d+\])?: (.*)")
FAIL = re.compile(r"(?:Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(.{0,64}?) from|Invalid user (.{0,64}?) from) ([0-9a-fA-F.:]+)")
OK = re.compile(r"Accepted (\S+) for (\S{1,64}) from ([0-9a-fA-F.:]+)")
BADCMD = re.compile(r"/dev/tcp/|base64 +(?:-d|--decode)|(?:curl|wget)\b[^|;]*\|[^|]*\b(?:ba|da)?sh\b|(?:curl|wget)\b[^|;]*\|[^|]*(?:python|perl)|\bnc(?:at)?\b.* -e|mkfifo.*\bnc\b|(?:^|[|;&(\"']\s*|\b(?:sh|bash|dash|python[\d.]*|perl|php|nohup|root|env)\s+)/(?:dev/shm|tmp|var/tmp)/[^ ]+|pty\.spawn|import socket|ld\.so\.preload|chattr +\+i|"
                    r"-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|downloadstring|downloadfile|invoke-webrequest.*\|\s*iex|\biex\b|frombase64string|certutil.*(?:-urlcache|-decode)|bitsadmin.*/transfer|mshta\s+(?:http|vbscript|javascript)|regsvr32.*(?:/i:http|scrobj)|rundll32.*javascript|\\(?:users\\public|programdata|windows\\temp|appdata\\local\\temp|perflogs|\$recycle\.bin)\\[^\\ ]+\.(?:exe|dll|ps1|bat|vbs|js|hta)", re.I)
REVERSE = re.compile(r"/dev/tcp/\d|\bnc(?:at)?\b.* -e|mkfifo.*\bnc\b|pty\.spawn|import socket.*(?:connect|dup2)|\bsocat\b.*exec:|bash -i\b", re.I)
MINER = re.compile(r"xmrig|minerd|stratum\+|kinsing|kdevtmpfsi|cryptonight|\bxmr\b|c3pool|nanopool|moneroocean|t-rex\.exe", re.I)
TUNNEL = re.compile(r"\b(?:frpc|frps|ngrok|chisel|gost|nps|npc|ew_|revsocks|cloudflared tunnel|earthworm)\b", re.I)
WEBSRV = re.compile(r"(?:^|/)(?:nginx|apache2|httpd|php-fpm\S*|php-cgi|lighttpd|caddy)\b|catalina|tomcat|weblogic|jboss", re.I)
SHELLCMD = re.compile(r"^(?:\S*/)?(?:sh|bash|dash|zsh|nc|ncat|socat|python[\d.]*|perl|curl|wget|whoami|id)\b|^(?:cmd|powershell|pwsh|whoami|certutil|net|net1|nltest|rundll32|bitsadmin)\.exe$", re.I)
GTFO = {"bash", "sh", "dash", "zsh", "find", "vim", "vi", "nano", "less", "more", "awk", "gawk", "perl", "python", "python2", "python3", "ruby", "php", "node", "env", "cp", "mv", "tar", "zip", "nmap", "docker", "gdb", "tee", "dd", "xxd", "base64", "curl", "wget", "socat", "nc", "busybox", "strace", "openssl", "rsync", "make", "lua"}


def clean(v, n=300):
    v = re.sub(r"(?i)((?:(?<!no)pass(?:word|wd)?|pwd|token|secret|api_?key)(?:=|:|%3d)\s*)[^&\s\"']+", r"\1***", str(v))
    v = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+", " ", v).strip()
    return v[:n] + ("…" if len(v) > n else "")


def public(ip):
    try:
        return ip_address(ip).is_global
    except ValueError:
        return False


class Slow(Exception):
    pass


class limit:
    """Stops a search that takes too long. Works in the worker, where the check runs in the main thread."""
    def __init__(self, seconds):
        self.on, self.seconds = threading.current_thread() is threading.main_thread() and hasattr(signal, "setitimer"), seconds

    def __enter__(self):
        if self.on:
            def stop(*_):
                raise Slow
            self.old = signal.signal(signal.SIGALRM, stop)
            signal.setitimer(signal.ITIMER_REAL, self.seconds)

    def __exit__(self, *_):
        if self.on:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self.old)


class SafeTar(tarfile.TarInfo):
    """The long-name records of a tar are loaded whole, so a tiny upload could ask for gigabytes."""
    def _proc_member(self, tar):
        if self.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE) and self.size > 100_000:
            raise ValueError("The archive is damaged or was made to block the check.")
        return super()._proc_member(tar)


class Reader(io.RawIOBase):
    """Counts what comes out of an archive, so that a small file cannot unpack without end."""
    def __init__(self, f, total):
        self.f, self.total = f, total

    def readable(self):
        return True

    def readinto(self, b):
        d = self.f.read(len(b))
        self.total[0] += len(d)
        if self.total[0] > LIMIT:
            raise ValueError("The file is larger than 5 GB when unpacked.")
        b[:len(d)] = d
        return len(d)


class Check:
    def __init__(self):
        self.total, self.members = [0], 0
        self.meta, self.found, self.count = {}, {}, Counter()
        self.ctime, self.shells, self.webtime = {}, {}, {}
        # web logs
        self.lines = self.bad_lines = 0
        self.first = self.last = None
        self.ips, self.attack_ips, self.attacks, self.tools = Counter(), {}, {}, {}
        self.scripts, self.logins, self.secret, self.bytes = {}, {}, [], Counter()
        self.fields, self.tcache = None, ("", 0)
        # sign-ins
        self.fails, self.accepted, self.auth_lines, self.names = {}, {}, 0, Counter()
        self.auth_first = self.auth_last = None
        self.peers = {}
        self.sections = set()
        self.spent = 0.0                    # seconds on scripts: files made to be slow must not hold the desk up

    # ---- results ----
    def add(self, key, x, at=None, ips=(), n=1, evidence=""):
        k = (key, x)
        f = self.found.get(k)
        if f:
            f["n"] += n
            if at and (not f["at"] or at < f["at"]):
                f["at"] = at
            return f
        if self.count[key] >= 60:          # one noisy rule cannot bury the rest
            self.count[key] += 1
            return None
        self.count[key] += 1
        level, stage, en, ar = TEXT[key]
        self.found[k] = f = {"key": key, "level": level, "stage": stage, "x": clean(x), "at": int(at) if at else None, "ips": sorted(set(ips))[:20], "n": n, "evidence": clean(evidence, 500)}
        return f

    # ---- input ----
    def read(self, f):
        """f: a stream of the uploaded file."""
        f = io.BufferedReader(Reader(f, self.total), 1 << 16)
        head = f.peek(4)[:4]
        if head[:2] == b"\x1f\x8b":
            f = io.BufferedReader(Reader(gzip.GzipFile(fileobj=f), self.total), 1 << 16)
        if f.peek(512)[257:262] == b"ustar":
            with tarfile.open(fileobj=f, mode="r|", tarinfo=SafeTar) as t:
                for m in t:
                    if m.isfile() and (g := t.extractfile(m)):
                        self.member(m.name, g, m.mtime)
        else:
            self.member("", f, None)

    def read_zip(self, f):
        with zipfile.ZipFile(f) as z:
            # The report goes first: it holds the clock of the server.
            for i in sorted(z.infolist(), key=lambda i: not i.filename.endswith("report.txt")):
                if i.is_dir():
                    continue
                if i.flag_bits & 1:
                    raise ValueError("The zip has a password. Unpack it first.")
                with z.open(i) as g:
                    self.member(i.filename.replace("\\", "/"), io.BufferedReader(Reader(g, self.total), 1 << 16), None)

    def member(self, name, f, mtime):
        """One damaged or hostile file must not stop the rest from being read."""
        try:
            self.one(name, f, mtime)
        except (OSError, EOFError, zlib.error, zipfile.BadZipFile):
            if not name:
                raise
            self.count["damaged"] += 1
        except ValueError:
            if not name or self.total[0] > LIMIT or self.members > 200_000:
                raise
            self.count["damaged"] += 1

    def one(self, name, f, mtime):
        self.members += 1
        if self.members > 200_000:
            raise ValueError("The archive holds more than 200,000 files.")
        low = name.lower()
        if low.endswith((".zip", ".rar", ".7z", ".exe", ".dll", ".mp4", ".pdf")):
            return
        if not hasattr(f, "peek"):
            f = io.BufferedReader(f, 1 << 16)
        if low.endswith(".gz") or not name and f.peek(2)[:2] == b"\x1f\x8b":
            f = io.BufferedReader(Reader(gzip.GzipFile(fileobj=f), self.total), 1 << 16)
        head = f.peek(4096)[:4096]
        # Only our own report, at the top of the archive. A web shell that starts with the same words is still a web shell.
        if head.startswith(b"#CTI-CHECK") and re.fullmatch(r"(?:\./)?(?:server-check[^/]*/)?report\.txt|", low):
            return self.report(f)
        if CODE.search(low) or PICTURE.search(low) and re.search(rb"<\?php|<%@|<%\s*eval", head, re.I) or low.endswith((".htaccess", ".user.ini")):
            if self.spent > BUDGET:
                self.count["skipped"] += 1
                return
            t = time.monotonic()
            raw = f.read(2_000_000)
            code = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
            try:
                with limit(EACH):
                    self.script(name, raw.decode(code, "replace"), mtime)
            except Slow:
                self.add("shell_maybe", f"/{re.sub(r'^files/', '', name)} (made so that checking it never ends)", mtime)
            self.spent += time.monotonic() - t
            return
        if b"\0" in head[:1024]:
            return
        text = head.decode("utf-8", "replace")
        some = text.splitlines()[:30]
        if text.startswith("#Software: Microsoft") or "\n#Fields:" in text or text.startswith("#Fields:"):
            return self.iis(f)
        if sum(bool(WEB.match(x)) for x in some) * 2 >= max(1, len(some) - 1):
            return self.weblog(f)
        if any((m := SSH.match(x)) and re.match(r"sshd|sudo|su|useradd|usermod|CRON|systemd-logind|login|passwd|groupadd", m[6]) for x in some):
            return self.auth(f, mtime)

    @staticmethod
    def rows(f):
        while line := f.readline(16384):
            yield line.decode("utf-8", "replace").rstrip("\r\n")

    # ---- website files ----
    def script(self, name, body, mtime):
        path = "/" + re.sub(r"^(?:\./)?(?:[^/]*server-check[^/]*/)?files/", "", name).lstrip("/")
        at = self.ctime.get(path) or self.ctime.get(re.sub(r"^/([A-Za-z])/", r"\1:/", path)) or mtime
        self.count["scripts"] += 1
        base = posixpath.basename(path).lower()
        if base in (".htaccess", ".user.ini"):
            m = re.search(r"(?im)^\s*(?:php_value\s+)?auto_(?:prepend|append)_file.{0,200}|^\s*(?:AddType|AddHandler|SetHandler)\s[^\n]{0,80}php[^\n]{0,80}\.(?:jpe?g|png|gif|txt|ico)[^\n]{0,60}", body)
            if m and "wordfence" not in m[0].lower():
                self.add("webconf", f"{path}: {m[0].strip()}", at)
            return
        cut = len(body) > 2 * PIECE
        if cut:
            body = body[:PIECE] + "\n" + body[-PIECE:]
        body = re.sub(r"[ \t\r\n]{9,}", " ", body)         # long runs of blanks only serve to slow a search down
        if body.count("\\x") > 5 or body.count("\\u00") > 5:       # escapes that hide the words we look for
            body = re.sub(r"\\+(?:x|u+00)([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), body)
        plain = re.sub(r"/\*.*?\*/", "", body, flags=re.S) if body.count("/*") < 3000 else body
        hit = None
        for rx, high, why in SHELLS:
            m = rx.search(plain)
            if m and (hit is None or high > hit[1]):
                hit = (m, high, why)
                if high:
                    break
        ext = base.rsplit(".", 1)[-1]
        if not (hit and hit[1]) and "<%" in plain or ext in ("jspx", "ashx", "asmx"):
            for rx, also, high, why in (JSP if ext.startswith("jsp") else ASP):
                m = rx.search(plain)
                if m and (also is None or also.search(plain)) and (hit is None or high > hit[1]):
                    hit = (m, high, why)
                    if high:
                        break
        if hit is None and re.search(r"<\?(?:php|=|\s)", plain[:20_000]):
            taint = re.search(REQ, plain, re.I)
            coded = sum(len(x) for x in re.findall(r"[\"']([A-Za-z0-9+/=]{60,})[\"']", plain))
            if taint and len({x.lower() for x in SINKS.findall(plain)}) >= 3:
                hit = (SINKS.search(plain), 0, "runs system commands in several ways")
            elif len(plain) > 1500 and coded > len(plain) * .5:
                hit = (re.search(r"<\?", plain), 0, "almost all of it is encoded")
            elif taint and len(plain) < 350 and re.search(r"base64_decode|\$\w+\s*\(|\$\$\w|\$\{\s*\$|\bfile_put_contents\b|\bfwrite\b|substr_replace|str_rot13", plain):
                hit = (taint, 0, "very small page that hides what it does with a visitor's input")
        if hit:
            m, high, why = hit
            self.add("shell_file" if high else "shell_maybe", f"{path} ({why})", at, evidence=plain[max(0, m.start() - 20):m.start() + 160])
            self.shells[base] = (path, at, high)
            return
        if cut:
            self.add("shell_maybe", f"{path} (very large, only its start and end were read)", at)
        if PICTURE.search(base):
            self.add("shell_maybe", f"{path} (program code inside a picture or text file)", at)
            self.shells[base] = (path, at, 0)

    # ---- web logs ----
    def stamp(self, s):
        """'22/Dec/2026:10:00:00 +0200' to seconds. The minute is cached: lines come in order."""
        if s[:17] == self.tcache[0]:
            return self.tcache[1] + int(s[18:20])
        try:
            off = s[-5:] if s[-5:-4] in "+-" and len(s) > 22 else self.meta.get("tz", "+0000")
            t = datetime(int(s[7:11]), MONTH[s[3:6]], int(s[:2]), int(s[12:14]), int(s[15:17]), tzinfo=timezone.utc).timestamp() - offset(off)
        except (ValueError, KeyError):
            return None
        self.tcache = (s[:17], t)
        return t + int(s[18:20])

    def weblog(self, f):
        for line in self.rows(f):
            m = WEB.match(line)
            if not m:
                self.bad_lines += 1
                continue
            ip, t, method, url, status, size, ref, ua = m.groups()
            self.hit(ip, self.stamp(t), method, url, int(status), 0 if size == "-" else int(size), ua or "", ref or "")

    def iis(self, f):
        col = {}
        for line in self.rows(f):
            if line.startswith("#"):
                if line.startswith("#Fields:"):
                    col = {n: i for i, n in enumerate(line[8:].split())}
                continue
            v = line.split(" ")
            try:
                g = lambda k: v[col[k]] if k in col else "-"
                t = datetime.fromisoformat(g("date") + "T" + g("time")).replace(tzinfo=timezone.utc).timestamp()
                q = g("cs-uri-query")
                self.hit(g("c-ip"), t, g("cs-method"), g("cs-uri-stem") + ("" if q == "-" else "?" + q), int(g("sc-status")), int(g("sc-bytes")) if "sc-bytes" in col else -1, g("cs(User-Agent)"), "")
            except (ValueError, IndexError):
                self.bad_lines += 1

    def hit(self, ip, t, method, url, status, size, ua, ref):
        if t is None:
            self.bad_lines += 1
            return
        self.lines += 1
        self.first, self.last = min(self.first or t, t), max(self.last or t, t)
        if ip in self.ips or len(self.ips) < 300_000:
            self.ips[ip] += 1
        if size > 0 and (ip in self.bytes or len(self.bytes) < 300_000):
            self.bytes[ip] += size
        path = url.partition("?")[0]
        low = url.lower()
        if "%" in low or "+" in low:
            low = unquote_plus(low)
            if "%" in low:
                low = unquote_plus(low)
        if HINT.search(low) or "${" in ua or "${" in ref:
            test = low + (" " + ua.lower() + " " + ref.lower() if "${" in ua or "${" in ref else "")
            for key, _, _, rx in ATTACKS:
                if rx.search(test):
                    a = self.attacks.setdefault(key, {"n": 0, "ok": 0, "first": t, "last": t, "ips": Counter(), "sample": url, "okurl": "", "okat": None})
                    a["n"] += 1; a["first"] = min(a["first"], t); a["last"] = max(a["last"], t)
                    if len(a["ips"]) < 5000 or ip in a["ips"]:
                        a["ips"][ip] += 1
                    if status == 200:
                        a["ok"] += 1
                        if not a["okurl"]:
                            a["okurl"], a["okat"] = url, t
                    w = self.attack_ips.get(ip)
                    if w is None and len(self.attack_ips) < 50_000:
                        w = self.attack_ips[ip] = {"n": 0, "first": t, "last": t, "kinds": set(), "tool": ""}
                    if w:
                        w["n"] += 1; w["first"] = min(w["first"], t); w["last"] = max(w["last"], t); w["kinds"].add(key)
                    if key == "secrets" and status in (200, 206) and size != 0 and len(self.secret) < 20_000:
                        self.secret.append((path, size, t, ip))
                    break
        if ua and (m := TOOLS.search(ua)):
            x = self.tools.setdefault(m[0].lower(), {"n": 0, "first": t, "ips": set()})
            x["n"] += 1; x["first"] = min(x["first"], t)
            if len(x["ips"]) < 50:
                x["ips"].add(ip)
        if CODE.search(path):
            s = self.scripts.get(path)
            if s is None and len(self.scripts) < 60_000:
                s = self.scripts[path] = {"get": 0, "post": 0, "ok": 0, "ips": set(), "first": None, "last": None}
            if s and status in (200, 500, 302):
                s["ok"] += status == 200
                s["post" if method == "POST" else "get"] += 1
                s["first"] = min(s["first"] or t, t); s["last"] = max(s["last"] or t, t)
                if len(s["ips"]) < 40:
                    s["ips"].add(ip)
        if method == "POST" and LOGIN.search(path):
            k = (ip, path)
            if k in self.logins or len(self.logins) < 50_000:
                x = self.logins.setdefault(k, {"n": 0, "first": t, "last": t, "status": Counter(), "final": 0, "when": {}})
                x["n"] += 1; x["last"] = max(x["last"], t); x["status"][status] += 1; x["final"] = status; x["when"].setdefault(status, t)

    # ---- sign-in logs ----
    def auth(self, f, mtime=None):
        off = offset(self.meta.get("tz", "+0000"))
        now = int(self.meta.get("now") or mtime or datetime.now(timezone.utc).timestamp())
        year = datetime.fromtimestamp(now, timezone.utc).year
        for line in self.rows(f):
            m = SSH.match(line)
            if not m:
                continue
            mon, day, clock, iso, zone, prog, msg = m.groups()
            try:
                if mon:
                    t = datetime(year, MONTH[mon], int(day), *map(int, clock.split(":")), tzinfo=timezone.utc).timestamp() - off
                    if t > now + 2 * 86400:           # syslog lines carry no year
                        t = datetime(year - 1, MONTH[mon], int(day), *map(int, clock.split(":")), tzinfo=timezone.utc).timestamp() - off
                else:
                    t = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc).timestamp() - (0 if zone == "Z" else offset(zone.replace(":", "")) if zone else off)
            except (ValueError, KeyError):
                continue
            self.auth_lines += 1
            self.auth_first, self.auth_last = min(self.auth_first or t, t), max(self.auth_last or t, t)
            if m := FAIL.search(msg):
                self.failed(m[3], t, m[1] or m[2] or "")
            elif m := OK.search(msg):
                self.signed_in(m[3], t, m[2], m[1], "SSH")
            elif prog == "useradd" and (m := re.search(r"new user: name=([^,\s]+)", msg)):
                self.add("newuser", m[1], t)
            elif re.match(r"usermod|gpasswd", prog) and (m := re.search(r"add(?:ed)? '?(?:user )?([^'\s]+)'? to (?:shadow )?group '?(sudo|wheel|root|admin)\b", msg)):
                self.add("newadmin", m[1], t)

    def failed(self, ip, t, user):
        x = self.fails.get(ip)
        if x is None:
            if len(self.fails) > 100_000:
                return
            x = self.fails[ip] = {"n": 0, "first": t, "last": t, "users": set(), "times": []}
        if len(x["times"]) < 3000:
            x["times"].append(t)
        x["n"] += 1; x["first"] = min(x["first"], t); x["last"] = max(x["last"], t)
        if len(x["users"]) < 200:
            x["users"].add(user)

    def signed_in(self, ip, t, user, how, via):
        x = self.accepted.setdefault((ip, user, how, via), {"n": 0, "first": t, "last": t})
        x["n"] += 1; x["first"] = min(x["first"], t); x["last"] = max(x["last"], t)

    # ---- the report of our collection script ----
    def report(self, f):
        part, kids, procs = "", [], {}
        recent = lambda t: int(self.meta.get("now", 0)) - t < 86400 * int(self.meta.get("days", 30))
        num = lambda v: int(float(v)) if re.fullmatch(r"\d{1,12}(?:\.\d+)?", v) else 0

        def stamp(v):
            """A time that can be true, or 0."""
            t = num(v)
            return t if 946_684_800 <= t <= (int(self.meta.get("now", 0)) or time.time()) + 2 * 86400 else 0
        for line in self.rows(f):
            if line.startswith("### "):
                part = line[4:].strip(); self.sections.add(part)
                continue
            if not line.strip() or line.startswith("#CTI"):
                continue
            v = line.split("|")
            if part == "meta":
                k, _, x = line.partition("=")
                if k not in ("host", "os", "kernel", "now", "tz", "uid", "days"):
                    continue
                self.meta[k] = clean(x, 120)
                if k == "now" and not (re.fullmatch(r"\d{9,10}", self.meta[k]) and 946_684_800 < int(self.meta[k]) < time.time() + 400 * 86400):
                    self.meta[k] = str(int(time.time()))
                if k in ("now", "days", "uid") and not re.fullmatch(r"\d{1,11}", self.meta[k]):
                    self.meta[k] = "0"
            elif part == "users":
                u = line.split(":")
                if len(u) > 6 and u[2] == "0" and u[0] != "root":
                    self.add("uid0", u[0])
            elif part == "emptypw":
                self.add("emptypw", line)
            elif part == "sudo" and "NOPASSWD" in line and re.search(r"NOPASSWD:\s*ALL", line):
                self.add("nopasswd", line)
            elif part == "keys" and len(v) >= 3:
                t, path, key = stamp(v[0]), v[1], "|".join(v[2:])
                if recent(t) or "command=" in key:
                    self.add("keycmd", f"{path}: {key}", t)
                elif path.startswith("/root/"):
                    self.add("key", f"{path}: {key}", t)
            elif part in ("cron", "units", "startup") and len(v) >= 3:
                cmd = "|".join(v[2:])
                if MINER.search(cmd) or TUNNEL.search(cmd) and part != "units" or BADCMD.search(cmd) or re.search(r"LD_PRELOAD=|PROMPT_COMMAND=.*(?:curl|wget|nc |/tmp)", cmd):
                    if not re.search(r"systemd-tmpfiles|/tmp/\.X|find /tmp|tmpreaper|sess_", cmd):
                        self.add({"cron": "job", "units": "service", "startup": "startup"}[part], f"{v[1]}: {cmd}", stamp(v[0]))
            elif part == "preload":
                self.add("preload", line)
            elif part in ("ps", "winps") and len(kids) >= 20_000 or part == "web" and len(self.ctime) >= 40_000:
                self.count["cut"] += 1
            elif part in ("truncated", "notcopied"):
                self.count[part] += 1
            elif part == "ps":
                p = line.split(None, 5)
                if len(p) == 6 and p[0].isdigit():
                    procs[p[0]] = p[5]; kids.append((p[0], p[1], p[2], p[3], p[4], p[5]))
            elif part == "winps" and len(v) >= 5:
                procs[v[0]] = v[2]; kids.append((v[0], v[1], "", "0", "0", ("|".join(v[4:]) or v[2]), v[2]))
            elif part == "exe" and len(v) >= 2:
                if not re.search(r"/(?:usr|lib|opt|snap)/.*\(deleted\)|/memfd:runc|/\.(?:vscode|cursor|nvm|local|cargo|rbenv|pyenv)", v[1]):
                    self.add("ghost", f"{v[1]} (process {v[0]})")
            elif part == "net":
                for ip in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", line):
                    if public(ip) and len(self.peers) < 5000:
                        self.peers.setdefault(ip, clean(line, 200))
            elif part == "tmp" and len(v) >= 4:
                if not re.search(r"/(?:\.X\d|\.ICE|\.font-unix|systemd-|snap|npm-|pip-|go-build)", v[3]):
                    # Unpacked software has programs deep inside. Attackers drop theirs at the top.
                    if re.fullmatch(r"/(?:tmp|var/tmp|dev/shm|run/user/\d+)/(?:\.[^/]*/)*[^/]+", v[3]):
                        self.add("tmpfile", f"{v[3]} ({v[2]})", stamp(v[0]))
            elif part == "suid" and len(v) >= 2:
                if posixpath.basename(v[1]) in GTFO or re.match(r"/(?:tmp|var/tmp|dev/shm|home|var/www|opt/[^/]+$)", v[1]):
                    self.add("suid", v[1], stamp(v[0]))
            elif part == "hosts" and re.search(r"virustotal|kaspersky|symantec|mcafee|eset|avast|windowsupdate|update\.microsoft|debian\.org|ubuntu\.com|centos\.org", line, re.I):
                self.add("hostsfile", line)
            elif part == "history" and len(v) >= 3:
                cmd = "|".join(v[2:])
                if REVERSE.search(cmd) or MINER.search(cmd) or TUNNEL.search(cmd) or re.search(r"history +-c|rm .*(?:/var/log|bash_history)|(?:curl|wget)[^|;]*\|[^|]*\b(?:ba)?sh\b|chattr +\+i|ld\.so\.preload", cmd):
                    self.add("history", f"{v[1]}: {cmd}")
            elif part == "oddnames":
                self.add("shell_maybe", f"{line} (file name with a line break, made to hide it)")
            elif part == "verify":
                self.add("changed", line.split()[-1])
            elif part == "logfiles" and len(v) >= 4:
                if v[3] == "/dev/null" or v[0] == "0" and re.search(r"wtmp|auth\.log|secure", v[2]):
                    self.add("emptylog", v[2] + (" goes to /dev/null" if v[3] else ""), stamp(v[1]))
            elif part == "web" and len(v) >= 5:
                self.ctime["/" + "|".join(v[4:]).replace("\\", "/").lstrip("/")] = stamp(v[0])
                self.ctime["|".join(v[4:]).replace("\\", "/")] = stamp(v[0])
            # Windows
            elif part == "winservices" and len(v) >= 4:
                cmd = "|".join(v[3:])
                if BADCMD.search(cmd) or MINER.search(cmd) or TUNNEL.search(cmd):
                    if not re.search(r"\\ProgramData\\Microsoft\\Windows Defender\\", cmd, re.I):
                        self.add("service", f"{v[0]}: {cmd}")
            elif part == "wintasks" and len(v) >= 3:
                cmd = "|".join(v[2:])
                if BADCMD.search(cmd) or MINER.search(cmd) or TUNNEL.search(cmd):
                    self.add("job", f"{v[1]}: {cmd}", stamp(v[0]))
            elif part == "winrun" and len(v) >= 3:
                cmd = "|".join(v[2:])
                if v[0] == "IFEO":
                    self.add("sticky", f"{v[1]}: {cmd}")
                elif BADCMD.search(cmd) or MINER.search(cmd) or "Winlogon" in v[0] and not re.fullmatch(r"explorer\.exe|(?:\S*\\)?userinit\.exe,?\s*", cmd, re.I):
                    self.add("startup", f"{v[1]}: {cmd}")
            elif part == "winwmi" and "SCM Event Log" not in line and "BVTConsumer" not in line:
                self.add("wmi", line)
            elif part == "defender" and len(v) >= 3:
                self.add("av" if v[0] == "found" else "avoff", "|".join(v[2:]), stamp(v[1]))
            elif part == "events" and len(v) >= 6:
                self.event(v[0], stamp(v[1]), v[2].removeprefix("::ffff:"), v[3], v[4], "|".join(v[5:]))
        by = {k[0]: k for k in kids}
        for k in kids:
            cmd, exe = k[5], k[6] if len(k) > 6 else k[5]
            parent = procs.get(k[1], "")
            label = f"{cmd} (process {k[0]}" + (f", user {k[2]}" if k[2] else "") + ")"
            at = int(self.meta.get("now", 0)) - num(k[4]) if num(k[4]) else None
            web = WEBSRV.search(parent) or re.fullmatch(r"(?:w3wp|httpd|php-cgi|tomcat\d*|nginx|UMWorkerProcess)\.exe", parent, re.I)
            if REVERSE.search(cmd):
                self.add("reverse", label, at)
            elif MINER.search(cmd):
                self.add("miner", label, at)
            elif web and SHELLCMD.search(exe) and not WEBSRV.search(cmd) and "conhost" not in cmd:
                self.add("webchild", label, at)
            elif TUNNEL.search(cmd):
                self.add("reverse", label, at)
            elif BADCMD.search(cmd) and "server-check" not in cmd and not re.search(r"\\ProgramData\\Microsoft\\Windows Defender\\", cmd, re.I):
                self.add("badproc", label, at)
        del by

    def event(self, i, t, ip, user, kind, extra):
        t = t or int(self.meta.get("now", 0)) or int(time.time())
        if i in ("4624", "4625"):
            self.auth_lines += 1
            self.auth_first, self.auth_last = min(self.auth_first or t, t), max(self.auth_last or t, t)
            if i == "4625" and ip not in ("", "-", "127.0.0.1", "::1"):
                self.failed(ip, t, user)
            elif i == "4624" and not user.endswith("$") and user.upper() not in ("ANONYMOUS LOGON", "SYSTEM"):
                self.signed_in(ip, t, user, "password", "Remote Desktop" if kind == "10" else "Windows network")
        elif i == "4720":
            self.add("newuser", user, t)
        elif i == "4732" and ("S-1-5-32-544" in extra or re.search(r"admin", user, re.I)):
            self.add("newadmin", f"{user} {extra.split()[-1] if extra.split() else ''}".strip(), t)
        elif i in ("1102", "104"):
            self.add("cleared", "Security" if i == "1102" else "System", t)
        elif i == "7045" and (BADCMD.search(extra) or MINER.search(extra) or re.search(r"\\\\127\.0\.0\.1\\|%COMSPEC%|ADMIN\$|\bPSEXESVC", extra, re.I)):
            self.add("service", f"{user}: {extra}", t)
        elif i == "4698" and (BADCMD.search(extra) or MINER.search(extra)):
            self.add("job", extra, t)
        elif i == "4104" and BADCMD.search(extra):
            self.add("psbad", extra, t)

    # ---- putting it together ----
    def finish(self, known=None):
        """known: {address: score} from the intelligence we hold."""
        known = known or {}
        proxy = self.ips.most_common(1)[0] if self.ips else None
        behind = bool(proxy and self.lines > 500 and proxy[1] > .95 * self.lines and not public(proxy[0]))
        for key, en, ar, _ in ATTACKS:
            if a := self.attacks.get(key):
                f = self.add("webattack", en, a["first"], [i for i, _ in a["ips"].most_common(20)], a["n"], a["okurl"] or a["sample"])
                if f:
                    f["x_ar"], f["ok"], f["last"] = ar, a["ok"], int(a["last"])
                    if a["ok"] and key in ("jndi", "rce", "framework", "sqli", "lfi"):
                        f["level"] = "mid"
        for name, t in self.tools.items():
            f = self.add("scanner", name, t["first"], t["ips"], t["n"])
        # The same size for different names means that the site answers everything with one page.
        same = Counter()
        for path, size in {(p, s) for p, s, _, _ in self.secret}:
            same[size] += 1
        for path, size, t, ip in self.secret:
            if same[size] < 3 or size > 1_000_000:
                self.add("exposed", clean(path) + (f" ({size / 1e6:.1f} MB)" if size > 1e6 else f" ({size} bytes)" if size > 0 else ""), t, [ip])
        for (ip, path), x in self.logins.items():
            if x["n"] < 30:
                continue
            f = self.add("guess", f"{clean(path)}, {x['n']} attempts from {ip}", x["first"], [ip])
            usual, n = x["status"].most_common(1)[0]
            odd = [s for s, c in x["status"].items() if s != usual and s in (200, 301, 302, 303) and c <= max(3, x["n"] // 50)]
            if odd and usual not in (301, 302) or odd and x["final"] in odd:
                self.add("login_ok", f"{clean(path)} from {ip}, {n} times {usual}, then {odd[0]}", x["when"][odd[0]], [ip])
        for ip, x in sorted(self.fails.items(), key=lambda i: -i[1]["n"])[:2000]:
            if x["n"] >= 20:
                self.count["guess_ips"] += 1
                if self.count["guess_ips"] <= 10:
                    self.add("guess", f"sign-in to the server, {x['n']} attempts on {len(x['users'])} accounts from {ip}", x["first"], [ip])
        for (ip, user, how, via), x in self.accepted.items():
            # Logs come in any order, so the wrong attempts are counted by their time.
            times = self.fails.get(ip, {}).get("times", [])
            x["before"] = sum(t <= x["last"] for t in times)
            if x["before"] == len(times):
                x["before"] = self.fails.get(ip, {}).get("n", 0)
            who = f"{user} from {ip} over {via}, {x['n']} times"
            if self.fails.get(ip, {}).get("n", 0) >= 10 and x["before"] >= 10:
                self.add("guess_ok", f"{who}, after {x['before']} wrong attempts", x["first"], [ip])
            elif ip in self.attack_ips and self.attack_ips[ip]["n"] >= 3 and not behind:
                self.add("same_ip", who, x["first"], [ip])
            elif how == "password" and public(ip) and user.lower() in ("root", "administrator", "admin"):
                self.add("root_pw", who, x["first"], [ip])
        # Web shell files against the web log: was it used, and by whom?
        users = set()
        for path, s in self.scripts.items():
            base = posixpath.basename(path).lower()
            if not s["first"]:
                continue
            info = f"{clean(path)}, {s['get'] + s['post']} requests from {', '.join(sorted(s['ips'])[:3])}" + (f" and {len(s['ips']) - 3} more" if len(s["ips"]) > 3 else "")
            hit = self.shells.get(base)
            if hit and hit[0].lower().endswith(path.lower().rsplit("/", 2)[-1]) and (path.count("/") < 2 or path.lower().rsplit("/", 2)[-2] in hit[0].lower().split("/")):
                f = self.add("shell_used", info, s["first"], s["ips"]) if s["ok"] else None
                if f:
                    f["last"] = int(s["last"])
                    if not hit[2]:
                        f["level"] = "mid"
                    if len(s["ips"]) <= 20:
                        users |= s["ips"]
            elif UPDIR.search(path) and not LEGIT.search(path) and s["ok"]:
                self.add("odd_script", info, s["first"], s["ips"])
        for ip in {*self.attack_ips, *users}:
            if self.bytes[ip] > 200_000_000 and not behind:
                self.add("bigout", f"{ip}, {self.bytes[ip] / 1e6:,.0f} MB", self.attack_ips.get(ip, {}).get("first"), [ip])
        for ip, line in self.peers.items():
            if ip in known:
                self.add("knownip", f"{ip} (score {known[ip]})", None, [ip], evidence=line)

        out = list(self.found.values())
        order = {"high": 0, "mid": 1, "low": 2}
        deep = [f for f in out if f["stage"] in ("entry", "foothold", "stay", "data", "hide")]
        high, mid = [f for f in deep if f["level"] == "high"], [f for f in deep if f["level"] == "mid"]
        verdict = "broken" if any(f["key"] != "emptypw" and f["key"] != "exposed" for f in high) else "exposed" if high else "check" if mid else "attacked" if out else "nothing"
        bad = Counter()
        for f in out:
            if f["key"] in ("shell_used", "guess_ok", "same_ip", "login_ok", "exposed", "knownip"):
                for ip in f["ips"]:
                    bad[ip] += 1000
        for ip, x in self.attack_ips.items():
            if x["n"] >= 3:
                bad[ip] += min(x["n"], 900)
        for ip, x in self.fails.items():
            if x["n"] >= 20:
                bad[ip] += min(x["n"], 900)
        attackers = [{"ip": ip, "did": sorted({f["key"] for f in out if ip in f["ips"]}), "first": int(min((t for t in (self.attack_ips.get(ip, {}).get("first"), self.fails.get(ip, {}).get("first"), *(f["at"] for f in out if ip in f["ips"])) if t), default=0)) if any(ip in f["ips"] and f["at"] for f in out) or ip in self.attack_ips or ip in self.fails else None,
                      "last": int(max(self.attack_ips.get(ip, {}).get("last", 0), self.fails.get(ip, {}).get("last", 0), *(f.get("last") or 0 for f in out if ip in f["ips"]), 0)) or None, "requests": self.ips.get(ip, 0), "wrong": self.fails.get(ip, {}).get("n", 0), "score": known.get(ip)} for ip, _ in bad.most_common(100) if not behind and ip not in ("127.0.0.1", "::1")]
        out.sort(key=lambda f: (order[f["level"]], STAGES.index(f["stage"]), f["at"] or 9e12))
        return {"verdict": verdict, "findings": out, "path": self.path(out), "attackers": attackers, "hidden": {k: n - 60 for k, n in self.count.items() if k in TEXT and n > 60},
                "fixes": self.fixes(out, verdict), "host": {k: self.meta.get(k, "") for k in ("host", "os")}, "seen": self.coverage(behind),
                "counts": {"requests": self.lines, "visitors": len(self.ips), "signins": self.auth_lines, "scripts": self.count["scripts"], "attackers": len(bad)}}

    def path(self, out):
        """The likely story in order. Attacks count only if they came from an address that got in, or shortly before it."""
        got = [f for f in out if f["level"] != "low" and f["at"] and f["stage"] != "probe" and f["key"] not in ("emptylog", "avoff", "root_pw", "hostsfile")]
        if not any(f["level"] == "high" for f in got):
            return []
        # Old changes on a server are normal. The story starts with the first strong sign, and three days before it.
        start = min(f["at"] for f in got if f["level"] == "high") - 3 * 86400
        ins = {ip for f in got for ip in f["ips"] if f["level"] == "high"}
        steps = [f for f in got if f["at"] >= start]
        for f in out:
            if f["stage"] == "probe" and f["at"] and set(f["ips"]) & ins:
                w = [self.attack_ips[i]["first"] for i in set(f["ips"]) & ins if i in self.attack_ips]
                steps.append({**f, "at": int(min(w)) if w and f["key"] == "webattack" else f["at"], "ips": sorted(set(f["ips"]) & ins)})
        steps.sort(key=lambda f: (f["at"], STAGES.index(f["stage"])))
        return steps[:40]

    def fixes(self, out, verdict):
        keys, high = {f["key"] for f in out if f["level"] != "low"}, {f["key"] for f in out if f["level"] == "high"}
        r = []
        if verdict == "broken":
            r += ["isolate", "keep"]
        if keys & {"shell_file", "shell_used", "webchild", "odd_script", "shell_maybe"}:
            r += ["shell", "hole"]
        if any(f["stage"] == "stay" for f in out if f["level"] != "low") or high & {"reverse", "badproc", "miner"}:
            r.append("backdoor")
        if verdict == "broken" or keys & {"login_ok", "guess_ok", "emptypw"}:
            r.append("login")
        if self.fails or keys & {"guess_ok", "root_pw"}:
            r.append("remote")
        if keys & {"exposed", "bigout"}:
            r.append("data")
        if self.attack_ips or self.fails:
            r.append("block")
        if keys & {"cleared", "emptylog"}:
            r.append("logs")
        return r

    def coverage(self, behind):
        """What was and was not looked at. A clean result means little without it."""
        s, m = [], self.meta
        if self.lines:
            s.append(["ok", "weblog", int(self.first), int(self.last)])
        else:
            s.append(["no", "weblog"])
        s.append(["ok", "auth", int(self.auth_first), int(self.auth_last)] if self.auth_lines else ["no", "auth"])
        s.append(["ok", "files", self.count["scripts"]] if self.count["scripts"] else ["no", "files"])
        s.append(["ok", "system"] if self.sections else ["no", "system"])
        if self.sections and m.get("uid") != "0":
            s.append(["no", "root"])
        if behind:
            s.append(["no", "proxy"])
        if self.count["skipped"] or self.count["damaged"] or self.count["truncated"] or self.count["cut"]:
            s.append(["no", "time"])
        if self.count["notcopied"]:
            s.append(["no", "config"])
        return s


def offset(z):
    m = re.fullmatch(r"([+-])(\d\d)(\d\d)", z.replace(":", "")) if z else None
    return (1 if m[1] == "+" else -1) * (int(m[2]) * 3600 + int(m[3]) * 60) if m else 0


# The parts of a finding that we write ourselves. Paths, addresses and commands stay as they are.
ARABIC = [(re.compile(a), b) for a, b in (
    (r"^sign-in to the server, (\d+) attempts on (\d+) accounts from (\S+)$", r"الدخول إلى الخادم، عدد المحاولات \1 على \2 حسابات من \3"), (r", (\d+) attempts from (\S+)$", r"، عدد المحاولات \1 من \2"),
    (r" from (\S+), (\d+) times (\d+), then (\d+)$", r" من \1، الرد \3 تكرر \2 مرة ثم \4"), (r"^(\S+) from (\S+) over ([^,]+), (\d+) times", r"\1 من \2 عبر \3، عدد المرات \4"), (r", after (\d+) wrong attempts$", r"، بعد \1 محاولة خاطئة"),
    (r", (\d+) requests from ", r"، عدد الطلبات \1 من "), (r" and (\d+) more$", r" و\1 غيرها"), (r"\(process (\d+), user (\S+)\)", r"(العملية \1، المستخدم \2)"), (r"\(process (\d+)\)", r"(العملية \1)"),
    (r"\(score (\d+)\)", r"(درجة الخطورة \1)"), (r" goes to /dev/null$", " موجه إلى /dev/null"), (r"\((\d+) bytes\)$", r"(\1 بايت)"), (r"Remote Desktop", "سطح المكتب البعيد"), (r"Windows network", "شبكة ويندوز"),
    (r"\((?:runs whatever a visitor sends|runs commands from a request|runs system commands|calls any function a visitor names|calls a hidden function on what a visitor sends|runs code through a text replace|runs system commands through the database)\)$", "(تنفذ أوامر يرسلها الزائر)"),
    (r"\((?:encrypted remote control|loads code sent by a visitor|runs hidden, encoded code|hidden, encoded code|hidden code|large block of encoded code|almost all of it is encoded)\)$", "(كود مخفي أو مشفّر)"),
    (r"\((?:manages files on the server|writes files on the server|writes any file a visitor sends|small page that accepts any upload)\)$", "(تتحكم في ملفات الخادم)"),
    (r"\((?:names a known web shell|calls code named by a visitor|runs any database command|file name with a line break, made to hide it|made so that checking it never ends|very large, only its start and end were read|runs system commands in several ways|very small page that hides what it does with a visitor's input|program code inside a picture or text file)\)$", "(سلوك مشبوه)"))]


def say(f, lang="en"):
    _, _, en, ar = TEXT[f["key"]]
    x = f["x"]
    if lang == "ar":
        x = f.get("x_ar", x)
        for rx, to in ARABIC:
            x = rx.sub(to, x)
        x = re.sub(r"(^|[\s(:])/", "\\1\u200e/", x)          # keeps the first slash of a path on its left in Arabic text
    return (ar if lang == "ar" else en).replace("{x}", x)


VERDICT = {"broken": ("The server shows clear signs of a break-in.", "توجد علامات واضحة على اختراق الخادم."),
           "exposed": ("Serious weaknesses were found, but no clear sign that someone is inside.", "توجد نقاط ضعف خطيرة، ولا توجد علامة واضحة على وجود مهاجم داخل الخادم."),
           "check": ("Some things need a closer look before anyone can say whether it was broken into.", "توجد أمور تحتاج مراجعة قبل الحكم بوجود اختراق."),
           "attacked": ("The server was attacked, but we saw no sign that an attack worked.", "تعرض الخادم لهجمات، ولم نرَ علامة على نجاح أي منها."),
           "nothing": ("We found no signs of an attack in this evidence.", "لم نجد علامات هجوم في هذه الأدلة.")}


def letter(r, ref, org, who, tlp, lang):
    """The report for the organisation, in plain words. A person reads and sends it."""
    ar = lang == "ar"
    i = 1 if ar else 0
    day = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%d/%m/%Y %H:%M" if ar else "%Y-%m-%d %H:%M") + " UTC"
    name = (org.get("name_ar") or org.get("name")) if ar else org.get("name")
    host = r["host"].get("host") or r.get("file", "")
    us = who.get("name_ar" if ar else "name") or ("[اسم الفريق]" if ar else "[Team name]")
    t = [f"الموضوع: [{ref}] نتيجة فحص الخادم {host}", f"درجة المشاركة: TLP:{tlp.upper()}", ""] if ar else [f"Subject: [{ref}] Result of the check on server {host}", f"Sharing level: TLP:{tlp.upper()}", ""]
    if name:
        t += [f"السادة / {name}،", ""] if ar else [f"To {name},", ""]
    t += [("فحصنا الملفات التي أرسلتموها عن هذا الخادم. النتيجة: " if ar else "We checked the files that you sent us about this server. Result: ") + VERDICT[r["verdict"]][i], ""]
    if r["path"]:
        t += ["ما حدث على الأرجح، بالترتيب:" if ar else "What most likely happened, in order:"] + [f"- {day(f['at'])}: {say(f, lang)}" for f in r["path"][:15]] + [""]
    shown = {(f["key"], f["x"]) for f in r["path"][:15]}
    rest = [f for f in r["findings"] if f["level"] != "low" and (f["key"], f["x"]) not in shown][:20]
    if rest:
        t += ["أمور أخرى يجب معالجتها أو مراجعتها:" if ar else "Other things to fix or check:"] + [f"- {say(f, lang)}" for f in rest] + [""]
    if r["fixes"]:
        t += ["المطلوب منكم:" if ar else "What we ask you to do:"] + [f"{n}. {FIX[k][i]}" for n, k in enumerate(r["fixes"], 1)] + [""]
    ips = [a["ip"] for a in r["attackers"] if a["did"]][:15]
    if ips:
        t += ["عناوين المهاجمين:" if ar else "Attacking addresses:"] + ["- " + x for x in ips] + [""]
    miss = [x[1] for x in r["seen"] if x[0] == "no"]
    names = {"weblog": ("web server logs", "سجلات خادم الويب"), "auth": ("sign-in logs", "سجلات الدخول"), "files": ("website files", "ملفات الموقع"), "system": ("system settings", "إعدادات النظام"),
             "root": ("parts that need administrator rights", "أجزاء تحتاج صلاحية المدير"), "proxy": ("the visitors' real addresses", "العناوين الحقيقية للزوار"), "time": ("some files, which were too many, too large or damaged", "بعض الملفات لأنها كثيرة أو كبيرة أو تالفة"), "config": ("configuration files, which stayed on your server because they hold passwords", "ملفات الإعدادات، وبقيت على خادمكم لأنها تحتوي كلمات مرور")}
    if miss:
        t += [("لم نتمكن من فحص: " if ar else "We could not check: ") + ("، " if ar else ", ").join(names[k][i] for k in miss) + ".", ""]
    t += ["يعتمد هذا التقرير على الأدلة المرسلة فقط، ولا يثبت أن الخادم سليم من غير ذلك." if ar else "This report rests only on the evidence that was sent. It does not prove that the server is otherwise clean.", "", "للتواصل:" if ar else "Contact:"]
    return "\n".join(t + [us, *(who.get(k) for k in ("email", "phone") if who.get(k))])
