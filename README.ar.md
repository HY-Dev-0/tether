<p align="center">
  <img src="tether/targets/brand/assets/128x128.png" width="72" height="72" alt="Tether logo">
</p>

<h1 align="center">Tether</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.pt-BR.md">Português brasileiro</a> ·
  <a href="README.ru.md">Русский</a> ·
  <a href="README.ar.md">العربية</a>
</p>

<p align="center">
  <strong>بيئة تطوير SSH بلا وكيل لوكلاء البرمجة بالذكاء الاصطناعي</strong><br>
  احتفظ بالشفرة المصدرية على جهازك، وأدر مضيفي Linux البعيدين عبر المنفذ <code>:22</code> فقط، واعمل من سطح المكتب والويب والهاتف.
</p>

---

**Tether** (`hydev.tether`) مشروع مشتق مستقل وملكية خاصة مبني على **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). يحافظ على توافق كامل في البروتوكول والمرحّل المشفّر طرفًا لطرف مع تطبيقات الهاتف الرسمية غير المعدّلة، ويضيف تنسيق SSH بلا وكيل، ومصادقة MFA للبوابات الوسيطة، ونظام ملفات `/dev/fuse` اختياريًا مدعومًا محليًا، وتسليمًا مزدوجًا لسطح المكتب ووضع الويب المستقل.

## الركائز الأربع الحصرية

### 1. SSH بلا وكيل (المنفذ `:22` فقط، دون أي أثر على المضيف البعيد)

- **دون تثبيت Node.js أو خدمة على الخادم**: يتطلب منفذ SSH `:22` فقط دون ترك أي أثر لاسم `"paseo"` في الملفات التنفيذية أو مجلدات التخزين المؤقت أو متغيرات البيئة أو وسائط العمليات.
- **دعم JumpServer والبوابات الوسيطة مع MFA**: يعالج العناوين المركبة ومفاتيح PuTTY `.ppk` v2/v3 (Argon2id) وOpenSSH PEM ورموز TOTP MFA وفق RFC 6238 (فك ترميز `otpauth://` و`otpauth-migration://` دون إنترنت مع حماية من إعادة الاستخدام قبل TCP).
- **اكتشاف أدوات CLI وخطّافات الطرفية الفورية**: يكتشف الأدوات المثبتة (`claude` و`codex` و`agy` و`bun` إلخ) عبر `PATH` الخاص بصدفة الدخول، ويدفع أحداث خطّافات الطرفية فورًا عبر مقبس Unix الخاص بـ `rtmuxd` (`0x3c HookEventPush`).

### 2. نظام `/dev/fuse` المحلي الاختياري والترحيل الحي ثلاثي الاتجاهات

- **المصدر المحلي هو المرجع**: تبقى ملفات المستودع على جهازك بينما تنفّذ الوكلاء البعيدة البناء والاختبارات عبر SSH.
- **توجيه مزامنة بثلاثة أوضاع**: محرر كبسولات مرئي (`:sync` و`:server` و`:hide`) مع إعدادات مسبقة (`core` و`bun-node` و`rust` و`go` و`env-logs` و`python`/`c-zig`/`jvm-gradle` الاختيارية) وتنازل تلقائي للملفات المتتبعة في Git.
- **ذاكرة تخزين مؤقت CAS مشفرة وترحيل RMA1**: مبني على `XXH3_128 + AEGIS-128L` وترحيل حي ثلاثي المراحل `RMA1` Zstd LDM (`LocalBase <-> RemoteOverlay <-> ExternalTarget`) مع التراجع التلقائي عند الفشل.
- **عزل نسب الجلسات**: يتحقق عبر `(pid, starttime)` LCA لمنع التطفل بين جلسات SSH حتى مع `sshd` بدون صلاحيات root، ويعود بسلاسة للقرص البعيد عند غياب `/dev/fuse`.

### 3. تسليم مزدوج — سطح المكتب (Electron) ووضع الويب بملف تنفيذي واحد

- **تطبيق سطح المكتب (`Tether`، `hydev.tether`)**: حزمة Electron معزولة مع إعادة توجيه `tether://` وتعطيل التحديث التلقائي للمشروع الأصلي.
- **وضع الويب المستقل (`tether`)**: ملف تنفيذي واحد يخدم واجهة الويب المخصصة (`tether-i18n-patch.<hash>.js` يُحقن أثناء البناء لجميع اللغات التسع دون تعديل `packages/app/**`).
- **أتمتة متصفح خارجية**: يفعّل `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` لتعطيل أدوات `<webview>` الخاصة بـ Electron لصالح CDP / Playwright الخارجية.

### 4. التعايش الجانبي والتوافق الكامل مع الهاتف

- **حالة محلية معزولة**: يستخدم `~/.tether` والمنفذ `:6777` (و`~/.tether-dev` / `:6778` في التطوير) ومخطط `tether://` للتعايش بجانب Paseo الرسمي (`:6767`).
- **تطبيقات هاتف غير معدلة**: توافق كامل مع عملاء App Store وGoogle Play عبر المرحّل المشفّر طرفًا لطرف.

## البدء السريع

```bash
# تشغيل وضع الويب المستقل (أضف --no-open للبيئات بدون واجهة)
tether
tether --no-open --listen 127.0.0.1:6777

# وضع التطوير المعزول (~/.tether-dev، :6778)
TETHER_DEV=1 tether --no-open

# التحقق من عزل FUSE بين جلستي SSH
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## الأدلة

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)

## الشكر وحقوق النشر والترخيص

بُني Tether بامتنان على **[Paseo](https://github.com/getpaseo/paseo)** الذي أنشأه **Mohamed Boudra** والمساهمون (Apache License, Version 2.0 — ملف [LICENSE](LICENSE) الرئيسي).

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

وفق الفقرة الأخيرة من القسم 4 من Apache License, Version 2.0، يخضع Tether ككل والشفرة الأصلية تحت `tether/` لـ **ترخيص ملكية مجاني للاستخدام والتقييم** ([tether/LICENSE](tether/LICENSE) و[NOTICE](NOTICE)): يُسمح بالتنزيل والتثبيت والتشغيل المجاني للإصدارات الرسمية غير المعدلة للتطوير الشخصي والتقييم فقط، وتُحظر الهندسة العكسية وإعادة التوزيع وتقديم الخدمة كـ SaaS تجاري أو استضافة مُدارة دون إذن كتابي مسبق.

“Paseo” علامة تجارية لمالكها. Tether مشروع مستقل وغير تابع لـ Paseo. يرجى إرسال جميع البلاغات والملاحظات الخاصة بـ Tether حصريًا إلى **[Tether (CNB)](https://cnb.cool/HY-Dev/tether)**.
