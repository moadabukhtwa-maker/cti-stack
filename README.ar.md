<div dir="rtl">

# CTI desk

[English](README.md)

> **النسخة 0.001:** هذا أول إصدار، والمشروع ما زال في مراحله الأولى وقيد التطوير. توقّع أخطاء وتغييرات، وراجع النتائج المهمة بنفسك، ولا تعتمد عليه وحده في قرارات أمنية.

CTI desk منصة استخبارات تهديدات سيبرانية تشغّلها على جهازك أو على سيرفر فريقك. تجمع المعلومات من المصادر المفتوحة، وتبيّن لك ما الذي يمسّ **منتجاتك ونطاقاتك أنت**، وتعطي الفريق مكانًا واحدًا للتحقيق وإدارة القضايا وتغذية الجدار الناري والـ SIEM.

الأداة دفاعية فقط: تقرأ مصادر عامة، ولا تفحص أي جهاز، ولا تستغل ثغرات، ولا تسجّل الدخول إلى أي خدمة.

![صفحة Files وهي تفرز ملفًا تجريبيًا](docs/files.png)

## ماذا تقدر أن تفعل بها

- **تعرف ما الذي تصلحه أولًا:** كل ثغرة لها درجة أولوية مشروحة، وتُقارن بالمنتجات التي تستخدمها.
- **تراقب نطاقاتك:** تنبيه عند ظهور نطاق مشابه لنطاقك، أو شهادة جديدة، أو حساب مسرّب من شركتك.
- **تحقق في الحوادث:** الصق log أو إيميل، والأداة تستخرج العناوين والنطاقات والروابط والـ hashes وتقيّمها.
- **تفرز الملفات:** ارفع ملف تسريب أو log أو جدول، فتعرف نوعه وتفحصه وترتبه دون حفظ أي كلمة سر.
- **تدرس المهاجمين:** بحث ورسم علاقات للمجموعات والبرمجيات والتقنيات في MITRE ATT&CK، مع قواعد Sigma التي تكشفها.
- **تشتغل كفريق:** تنبيهات وقضايا وملاحظات وصلاحيات وسجل لكل تغيير.
- **تغذّي أدواتك الأخرى:** قوائم حظر للجدار الناري، و TAXII 2.1 للـ SIEM، وتصدير STIX و MISP و CSV.
- **تسأل:** محلل ذكاء اصطناعي اختياري يجيب من بياناتك مع ذكر المصدر.

| الصفحة | فائدتها |
|---|---|
| Overview و Brief | ما الجديد وما الذي تصلحه أولًا، ويمكن إرسال الملخص يوميًا إلى Slack أو Discord أو الإيميل |
| Vulnerabilities | الثغرات مرتبة حسب الأولوية ومطابقة لإصدارات منتجاتك |
| Ransomware | الضحايا المعلن عنهم في مواقع التسريب (تحتاج مفتاحًا) |
| Exposure | النطاقات المشابهة والشهادات والحسابات المسرّبة |
| Intelligence و Graph و Timeline | البحث في المجموعات والبرمجيات والثغرات والأخبار |
| Investigate | استخراج المؤشرات وتقييمها |
| Files | تحليل الملفات وفرزها |
| ATT&CK و Detection rules | تقنيات المجموعات وأكثر من 3000 قاعدة Sigma |
| Ask | المحلل الذكي الاختياري |
| Alerts و Cases | متابعة التنبيهات والقضايا |
| Sources | حالة كل مصدر وشروط استخدامه |

![مجموعة تهديد وما يرتبط بها](docs/graph.png)

## متطلبات التشغيل

| | المطلوب |
|---|---|
| النظام | Windows 10 (22H2) أو Windows 11 (23H2 أو أحدث) بمعمارية 64 بت، أو لينكس حديث، أو macOS حديث |
| الرام | ‏16 جيجا هو الموصى به. الحاويات كلها محدودة بحوالي 4.3 جيجا. قد يعمل على 8 جيجا لكن لم نجربه |
| المساحة | حوالي 10 جيجا فارغة |
| المعالج | تفعيل Virtualization من الـ BIOS على ويندوز |
| البرامج | Docker مع Compose v2، و Python 3 لإنشاء ملف كلمات السر. و Git اختياري |
| الشبكة | إنترنت لتنزيل الملفات والمصادر، والمنفذ 8088 غير مستخدم على جهازك |

لا تحتاج أي خدمة مدفوعة ولا أي مفتاح لتبدأ.

برنامج Docker Desktop (ويندوز وماك) مجاني للاستخدام الشخصي والتعليم والشركات الصغيرة. الشركات الكبيرة والجهات الحكومية تحتاج اشتراكًا مدفوعًا من Docker. أما Docker Engine على لينكس فلا يشمله هذا الشرط.

**ما الذي جُرّب فعلًا:** نسخة سابقة اشتغلت على Windows 11 مع Docker Desktop، والاختبارات الآلية تعمل على لينكس. بقية الأنظمة تستخدم نفس الحاويات لكنها لم تُجرّب بعد. إذا جربتها، اكتب لنا في Issues.

## التنزيل على ويندوز

1. نزّل [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) واترك خيار WSL 2 مفعّلًا. أعد تشغيل الجهاز، ثم افتح Docker Desktop وانتظر حتى يشتغل.
2. نزّل [Python 3](https://www.python.org/downloads/windows/) وفعّل خيار **Add python.exe to PATH** أثناء التثبيت.
3. من هذه الصفحة اختر **Code > Download ZIP**، ثم اضغط على الملف بالزر الأيمن واختر **Extract All**. لا تشغّله من داخل الملف المضغوط.
4. اضغط مرتين على **<code dir="ltr">start-windows.bat</code>**. أول مرة تأخذ عدة دقائق لأنه ينزّل كل شيء. إذا ظهرت رسالة SmartScreen فالسبب أن الملف غير موقّع: افتحه بـ Notepad واقرأه أولًا، ثم اختر **More info > Run anyway**.
5. اضغط مرتين على **<code dir="ltr">copy-password.bat</code>**، فينسخ كلمة السر.
6. افتح http://localhost:8088 وادخل باسم المستخدم **<code dir="ltr">analyst</code>** والصق كلمة السر.

| الملف | وظيفته |
|---|---|
| <code dir="ltr">start-windows.bat</code> | التشغيل أو التحديث |
| <code dir="ltr">stop-windows.bat</code> | الإيقاف، والبيانات تبقى |
| <code dir="ltr">copy-password.bat</code> | نسخ كلمة السر الأولى |
| <code dir="ltr">analyse-file.bat</code> | اسحب ملف بيانات فوقه ليفرزه |
| <code dir="ltr">backup-windows.bat</code> | نسخة احتياطية في مجلد <code dir="ltr">backups</code> |
| <code dir="ltr">share-with-team.bat</code> | فتحها لشبكتك عبر HTTPS |

## التنزيل على لينكس

**1. نزّل Docker و Git و Python**

‏Ubuntu و Debian و Fedora و CentOS و RHEL:

</div>

```bash
curl -fsSL https://get.docker.com -o get-docker.sh
less get-docker.sh            # اقرأه قبل تشغيله
sudo sh get-docker.sh
```

<div dir="rtl">

بعدها نفّذ <code dir="ltr">sudo apt install -y git python3</code> على Ubuntu و Debian، أو <code dir="ltr">sudo dnf install -y git python3</code> على البقية. شركة Docker تنصح بهذا السكربت للتجربة. للسيرفر الفعلي اتبع [الخطوات الرسمية](https://docs.docker.com/engine/install/).

‏Kali:

</div>

```bash
sudo apt update
sudo apt install -y docker.io docker-compose docker-buildx git python3
```

<div dir="rtl">

‏Arch و Manjaro:

</div>

```bash
sudo pacman -S --needed docker docker-compose docker-buildx git python
```

<div dir="rtl">

أي توزيعة أخرى: نزّل Docker Engine و Compose v2 من مخازنها أو من [موقع Docker](https://docs.docker.com/engine/install/).

بعد التثبيت نفّذ <code dir="ltr">docker compose version</code> وتأكد أن الرقم 2 أو أعلى.

**2. اسمح لحسابك باستخدام Docker**

</div>

```bash
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

<div dir="rtl">

سجّل خروجًا ثم ادخل من جديد. أي شخص في مجموعة <code dir="ltr">docker</code> يقدر أن يتحكم في الجهاز مثل root، فلا تضف إلا من تثق به.

**3. نزّل CTI desk وشغّله**

</div>

```bash
git clone https://github.com/moadabukhtwa-maker/cti-stack.git
cd cti-stack
./lite up
./lite password
```

<div dir="rtl">

افتح http://localhost:8088 وادخل باسم <code dir="ltr">analyst</code>. إذا ظهرت "permission denied" عند تشغيل <code dir="ltr">./lite</code> نفّذ <code dir="ltr">chmod +x lite</code> أولًا.

**على سيرفر بدون شاشة:** الصفحة تفتح من السيرفر نفسه فقط. اتصل به من جهازك عبر SSH ثم افتح نفس العنوان:

</div>

```bash
ssh -L 8088:localhost:8088 user@server
```

<div dir="rtl">

**على WSL:** نزّل Docker Desktop على ويندوز، وفعّل توزيعتك من **Settings > Resources > WSL integration**، ثم اتبع الخطوة 3.

## التنزيل على macOS

1. نزّل [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/) المناسب لمعالجك (Apple silicon أو Intel) وشغّله.
2. نفّذ <code dir="ltr">xcode-select --install</code> للحصول على Git و Python 3.
3. اتبع الخطوة 3 من شرح لينكس.

## أول إعداد بعد الدخول

1. **Settings > Our products:** الصق منتجاتك، كل سطر بالشكل <code dir="ltr">vendor, product, version</code>. هذه أهم خطوة لأن التنبيهات والأولويات مبنية عليها.
2. **Settings > Our domains:** أضف فقط النطاقات التي تملكها أو المصرّح لك بمراقبتها.
3. **Settings > Team:** حساب لكل شخص. ‏viewer يقرأ، و analyst يشتغل، و admin يدير.
4. **Sources:** تأكد أن المصادر بدأت تنزل. أول مرة تأخذ وقتًا.

المفاتيح الاختيارية تُكتب في ملف <code dir="ltr">.env.lite</code> ثم تعيد التشغيل، وقائمتها في [README.md](README.md#optional-keys). هذا الملف فيه كلمات السر، فلا ترسله لأحد ولا ترفعه على GitHub.

## الأوامر اليومية

| المهمة | ويندوز | لينكس وماك |
|---|---|---|
| تشغيل أو تطبيق تغيير | <code dir="ltr">start-windows.bat</code> | <code dir="ltr">./lite up</code> |
| إيقاف مع بقاء البيانات | <code dir="ltr">stop-windows.bat</code> | <code dir="ltr">./lite down</code> |
| كلمة السر الأولى | <code dir="ltr">copy-password.bat</code> | <code dir="ltr">./lite password</code> |
| الحالة والسجلات | Docker Desktop | <code dir="ltr">./lite ps</code> و <code dir="ltr">./lite logs</code> |
| فرز ملف | اسحبه فوق <code dir="ltr">analyse-file.bat</code> | <code dir="ltr">./lite analyse /full/path/FILE</code> |
| نسخة احتياطية | <code dir="ltr">backup-windows.bat</code> | <code dir="ltr">./lite backup</code> |
| استرجاع نسخة | عبر WSL | <code dir="ltr">./lite restore FILE</code> |

- **التحديث:** ضع ملفات النسخة الجديدة فوق القديمة (أو <code dir="ltr">git pull</code>)، واحتفظ بملف <code dir="ltr">.env.lite</code>، ثم شغّل من جديد. البيانات تبقى.
- **الحذف الكامل:** الأمر في [README.md](README.md#everyday-commands)، وهو يمسح كل البيانات نهائيًا.

## حل المشاكل

| ما يظهر لك | الحل |
|---|---|
| <code dir="ltr">Docker was not found</code> | نزّل Docker ثم افتح نافذة جديدة |
| ‏Docker لا يشتغل على ويندوز | فعّل Virtualization من الـ BIOS ونفّذ <code dir="ltr">wsl --update</code> |
| <code dir="ltr">Could not create .env.lite</code> | نزّل Python مع خيار **Add python.exe to PATH** |
| <code dir="ltr">Your user may not use Docker yet</code> | نفّذ أمري الخطوة 2 في لينكس، ثم اخرج وادخل من جديد |
| <code dir="ltr">port is already allocated</code> | غيّر <code dir="ltr">CONSOLE_PORT</code> في <code dir="ltr">.env.lite</code> وشغّل من جديد، واستعمل الرقم الجديد في العنوان |
| الصفحة لا تفتح | انتظر دقيقة، ثم اقرأ <code dir="ltr">start.log</code> و <code dir="ltr">run.log</code> أو نفّذ <code dir="ltr">./lite logs console</code> |
| كلمة السر مرفوضة | انسخها من جديد دون مسافات. لتغييرها عدّل <code dir="ltr">CONSOLE_PASSWORD</code> في <code dir="ltr">.env.lite</code> وشغّل من جديد |
| الصفحات فارغة | افتح **Sources**. أول تشغيل يحتاج وقتًا وإنترنت |

لم تُحل؟ افتح Issue واكتب الرسالة ونظامك، واحذف منها كلمات السر وأسماء الشركات.

## الخصوصية والقانون

- كلمات السر الموجودة في الملفات لا تُحفظ ولا تُعرض، والأداة لا تجرّب أي كلمة سر على أي خدمة.
- حسابات الآخرين تُعدّ فقط حسب النطاق، ولا تُحفظ.
- امتلاك بيانات مسرّبة قد يخالف القانون أو سياسة شركتك: خذ إذنًا، واحفظها مشفّرة، واحذفها عند الانتهاء.
- استخدم الأداة فقط على النطاقات والبيانات المصرّح لك بها.
- لا تفتحها على الإنترنت مباشرة. استخدمها داخل شبكتك أو عبر VPN.

التفاصيل التقنية وحدود الأداة وشروط المصادر في [README.md](README.md). الأداة مجانية للتنزيل والتجربة، ولم تُحدد رخصة رسمية للكود بعد.

</div>
