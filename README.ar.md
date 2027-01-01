<div dir="rtl">

<div align="center">

<img src="docs/images/banner.png" alt="CYBER GUARDIAN">

# CYBER GUARDIAN

**أمان الشبكة المحلية بالعربية والإنجليزية والألمانية**

**Developed & Engineered by Ayham Alwdy** · [ayhamalwdy.online](https://ayhamalwdy.online/)

[![Tests](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/actions/workflows/tests.yml/badge.svg)](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/actions/workflows/tests.yml) [![Release](https://img.shields.io/github/v/release/ayhamalwdy2024/CYBER-GUARDIAN?color=d2a53c)](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest) ![Platforms](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20Kali%20%7C%20Termux-d2a53c) ![License](https://img.shields.io/badge/License-MIT-lightgrey)

**[English](README.md) · العربية · [Deutsch](README.de.md) · [تنزيل لويندوز](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest/download/CyberGuardian.exe)**

</div>

يعرض CYBER GUARDIAN الأجهزة المتصلة بشبكتك والخدمات التي تقدّمها وكيفية جعلها أكثر أمانًا. يبقى كل شيء على حاسوبك.

## المزايا

- **اكتشاف الأجهزة:** العنوان والاسم والشركة المصنّعة والمنافذ المفتوحة، مع تمييز جهازك والتحقق كل 30 ثانية من بقاء الأجهزة متصلة.
- **كاميرات الشبكة:** يشير إلى الأجهزة التي تستجيب كالكاميرات ويوضّح السبب.
- **تقييم الأمان:** يقيّم الخدمات الخطرة مثل Telnet و VNC ويشرح ما العمل.
- **المراقبة:** حركة بيانات حاسوبك المباشرة وسجل الفحوصات.
- **التقارير:** PDF و CSV و JSON باللغة المختارة.
- **اللغات:** عربية من اليمين إلى اليسار، وإنجليزية وألمانية، تتبدّل فورًا.

## الصور

تعرض الصور البيانات التجريبية المدمجة، لا شبكة حقيقية.

| لوحة التحكم | بالعربية |
|:---:|:---:|
| <img src="docs/images/dashboard-en.png" width="460" alt="لوحة التحكم"> | <img src="docs/images/dashboard-ar.png" width="460" alt="بالعربية"> |
| **تقييم الأمان بالألمانية** | **اكتشاف الأجهزة** |
| <img src="docs/images/security-de.png" width="460" alt="تقييم الأمان بالألمانية"> | <img src="docs/images/devices-en.png" width="460" alt="اكتشاف الأجهزة"> |

## التثبيت

### ويندوز 10 و 11: دون تثبيت أي شيء

> **مهم:** نزّل البرنامج من متصفح **Google Chrome أو Opera حصرًا، وليس من Microsoft Edge**. قد يوقف Edge تنزيل الملف لأنه جديد وبلا توقيع مدفوع.

1. افتح هذه الصفحة في Chrome أو Opera ونزّل [**CyberGuardian.exe**](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest/download/CyberGuardian.exe).
2. انقر عليه نقرًا مزدوجًا، فيُفتح التطبيق في نافذته الخاصة. وبعدها تجد **Cyber Guardian** في قائمة ابدأ وعلى سطح المكتب.
3. للإنهاء أغلق النافذة، ويتوقف البرنامج وحده بعد قليل.

قد يعرض ويندوز تحذيرًا في المرة الأولى لأن الملف بلا توقيع مدفوع. اختر **مزيد من المعلومات** ثم **التشغيل على أي حال**. وإن سألك جدار الحماية أثناء الفحص فاسمح للشبكات الخاصة فقط.

### Kali و Debian و Ubuntu

```bash
sudo apt update && sudo apt install -y git python3
git clone https://github.com/ayhamalwdy2024/CYBER-GUARDIAN.git
cd CYBER-GUARDIAN
python3 app.py
```

### أنظمة Linux الأخرى و macOS

تحتاج إلى Python 3.9 أو أحدث فقط.

```bash
git clone https://github.com/ayhamalwdy2024/CYBER-GUARDIAN.git
cd CYBER-GUARDIAN
python3 app.py
```

### Termux على Android

```bash
pkg update && pkg install -y git python
git clone https://github.com/ayhamalwdy2024/CYBER-GUARDIAN.git
cd CYBER-GUARDIAN
python app.py
```

افتح `http://127.0.0.1:8787` في متصفح الهاتف إن لم يُفتح تلقائيًا. قد يخفي Android عناوين MAC وأرقام حركة البيانات.

**دون Git:** نزّل [ملف ZIP](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/archive/refs/heads/main.zip)

**التحديث:** `git pull` أو تنزيل ملف EXE الجديد

**الإزالة:** في ويندوز اختر «إزالة الأيقونات» من الإعدادات أولًا، ثم احذف البرنامج والمجلد `.cyber-guardian` داخل مجلد المستخدم

## الخطوات الأولى

1. اختر لغتك من الأعلى.
2. اضغط **ابدأ الفحص** وأكّد أن لديك إذنًا بفحص الشبكة.
3. افتح **تقييم الأمان** وابدأ بالأخطر.
4. علّم أجهزتك كأجهزة معروفة لتظهر الجديدة بوضوح.

## الحدود

- يفحص الشبكات الخاصة فقط، حتى 1024 عنوانًا.
- اكتشاف الكاميرات مؤشر وليس دليلًا قاطعًا.
- لا يختبر كلمات المرور ولا إصدارات البرامج.
- يحتاج تصدير PDF إلى Edge أو Chrome أو Chromium.

افحص فقط الشبكات التي تملكها أو لديك إذن بفحصها. الترخيص: [MIT](LICENSE).

</div>
