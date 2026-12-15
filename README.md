# Markeb Store

**Version 1.0 · versionCode 67 · Android 5.0 (API 21) and newer · Package: com.markeb.store · Licence: GPL-3.0**

Markeb Store is a free and open-source Android app store that brings several app sources, a powerful download manager, security checks, a smart assistant and an official channel together in one app. It is made for people who want to discover, download, install and update apps with more control over where each file comes from and what happens before it is installed. No account is required for everyday use.

## Sources: three main sections

- **GitHub:** apps published as releases in GitHub repositories.
- **F-Droid:** free and open-source apps from the F-Droid catalogue.
- **Patched and more sources:** additional sources such as **GitLab** and **Codeberg**, plus **custom sources added by the user**. This section is not a cracked-app catalogue; it does not offer a catalogue of cracked apps. Only add a custom source you trust, because you are responsible for sources you add yourself.

You can enable or disable sources and manage them in the app, so the catalogue you see matches the sources you choose.

## Discovery: search, categories and smart collections

- **Search** apps by name across the enabled sources.
- Browse **categories** to explore apps by type.
- **Smart collections** group apps in useful, ready-made collections so you can find suitable apps faster.
- **Iran VPN section/mode:** a dedicated section and mode that helps reach sources and downloads when they are unreachable from Iran.
- Favorites and history help you return to apps you saved or viewed before.

## App pages, screenshots and versions

Each app page shows the information available from its source, such as the description, **screenshots**, version, size, source and release details. Where a source provides several **versions**, you can review them and choose the version you want instead of being limited to a single file. Check the publisher, source, version and permissions before installing.

## Built-in download manager

- **Multi-connection downloads** for faster downloading where the server allows it.
- **Pause and resume** downloads instead of starting again from zero.
- A **download queue** for managing several downloads in order.
- Visible **download speed** and progress.
- A **folder of your choice** for downloaded files.
- Notifications for downloads and available updates.

## Installation, updates and your device

- Install downloaded APK files with the normal Android installer, or optionally through **Shizuku** if you already use it. Shizuku is never required.
- **Installed-app matching:** Markeb Store matches apps already installed on your phone with apps in its sources, so it can show update information for them.
- **Phone architecture awareness:** the store takes your device architecture into account when showing and offering suitable builds.
- Updates are offered from the enabled sources. Android itself refuses to update an installed app with an APK signed by a different certificate; if that happens, the two copies come from different publishers.

## Security

- **Publisher identity lock:** the identity of an app publisher is locked and checked, helping you notice if a later file does not come from the same publisher.
- **SHA-256 hash** checking for downloaded files where a hash is available.
- **Signing-certificate information** so you can see who signed an APK.
- **Antivirus without a key by default:** an online hash check with two keyless sources plus the built-in evidence-based scan, followed by a **full report before installation that you confirm**. Scanning runs with your consent, not silently without your knowledge.
- **Quarantine** for files that should not be installed as they are.
- **VirusTotal is completely optional:** the default antivirus check needs no key. VirusTotal is an extra option only with **your own personal VirusTotal API key**, and **only the file hash is sent — the file itself is not uploaded**. If you do not add a key, VirusTotal is not used.
- Installing from GitHub may trigger a Play Protect warning because the app is sideloaded; make sure you downloaded Markeb Store from this official repository.

These checks reduce risk but do not replace your judgement. Always check the publisher, source and requested permissions, especially for custom sources.

## Smart assistant inside the app

The built-in smart assistant is a full in-app helper, not just a chat box:

- Answers in **Persian and English**.
- **Guides you to the right page** for each feature and setting, instead of only describing where it is.
- Can use **web search and GitHub data** when an answer needs current or project information.
- **Free AI without an API key**, so you do not need to buy or enter a key to use it.
- **Private mode with consent before sending:** nothing is sent for AI processing without your consent in private mode.
- **Local-only mode** for keeping assistant work on the device.
- An **offline engine** for assistant functions that can work without a connection.
- **Photos and videos in assistant chat:** you can share photos and videos with the assistant in the chat.

## Official channel

The official channel works like a Telegram channel inside the app:

- Posts with **text, photos, videos and voice messages**.
- **Reactions, comments and polls** on posts.
- **Smart translation of posts** so channel content is easier to read in your language.
- **Developer notifications** for important announcements.

## Tickets and bug reports

You can send **support tickets and bug reports** from inside the app, so problems can be reported with the context needed to understand them.

## GitHub account and developers

- **GitHub sign-in with a browser code:** sign in by entering a code in your browser.
- **Read-only access by default:** wider access is separate and only with your choice.
- Signed-in users can **star** projects and **comment** where GitHub allows it.
- **Publishing an app for developers:** developers can publish and present their apps for Markeb Store users.

## Settings and personalisation

- **Settings search:** find a setting by searching instead of opening every menu.
- **Languages and fonts:** choose the app language and font.
- **Themes and a glass interface:** light and dark themes with a glass-style interface.
- **Region and language** options for a localised experience, including Persian with right-to-left layout.
- A **rules gate and captcha** where they are needed to protect forms and actions.
- **Protection for screenshots in sensitive sections.**
- **Backup** for your app data and settings.
- A **home-screen widget** for quick access.
- Optional **Shizuku** support for installation.

## Privacy

Markeb Store has **no backend server of its own and no analytics**. No account is required for everyday use. Optional services work as described above: GitHub sign-in is read-only by default, the default antivirus check needs no key and VirusTotal only sends a hash and only with your own key, and the assistant private mode asks for consent before sending.

## Download and install Markeb Store

From the latest release, choose the build for your phone:

- **universal** — for all devices; choose this if you are not sure.
- **arm64-v8a** — for most modern 64-bit ARM phones.
- **armeabi-v7a** — for older 32-bit ARM devices.

Open the downloaded APK and allow installing apps from your browser or file manager if Android asks.

## Build from source and licence

The full source code is in this repository and in the source archive attached to the release. The project builds without Gradle, using JDK 17, Python 3, zip and the Android SDK command-line tools through build.sh; see the technical notes below. The signing keystore is not included in the source, so a locally built APK signed with a new key has a different signature from the official release. Markeb Store is free software under the **GNU General Public License, version 3 (GPL-3.0)**; see LICENSE for the full licence text.

<div dir="rtl" lang="fa">

# مارکب استور

**نسخه 1.0 · کد نسخه 67 · اندروید 5.0 و جدیدتر · نام بسته: com.markeb.store · مجوز: GPL-3.0**

مارکب استور یک فروشگاه اندرویدی رایگان و متن باز است که چند منبع برنامه، مدیر دانلود قدرتمند، بررسی های امنیتی، دستیار هوشمند و کانال رسمی را در یک برنامه کنار هم می آورد. این برنامه برای کسانی ساخته شده است که می خواهند برنامه ها را با کنترل بیشتری روی مبدأ هر فایل و اتفاق هایی که پیش از نصب می افتد پیدا، دانلود، نصب و به روزرسانی کنند. برای استفاده روزمره نیازی به حساب کاربری نیست.

## منبع ها: سه بخش اصلی

- **گیت هاب:** برنامه هایی که به صورت انتشار در مخزن های گیت هاب منتشر می شوند.
- **اف دروید:** برنامه های رایگان و متن باز از فهرست اف دروید.
- **بخش پچ شده و منابع بیشتر:** منبع های دیگری مانند **گیت لب** و **کدبرگ**، به همراه **منبع سفارشی که خود کاربر اضافه می کند**. این بخش کاتالوگ برنامه های کرک شده نیست و فهرستی از برنامه های کرک شده ارائه نمی دهد. فقط منبعی را اضافه کنید که به آن اعتماد دارید، چون مسئولیت منبع هایی که خودتان اضافه می کنید با شماست.

می توانید منبع ها را در برنامه فعال یا غیرفعال و مدیریت کنید تا فهرستی که می بینید با منبع های انتخابی شما هماهنگ باشد.

## پیدا کردن برنامه: جست وجو، دسته بندی و کالکشن هوشمند

- **جست وجو**ی برنامه با نام در میان منبع های فعال.
- مرور **دسته بندی ها** برای پیدا کردن برنامه بر اساس نوع آن.
- **کالکشن های هوشمند** برنامه ها را در مجموعه های آماده و کاربردی گروه بندی می کنند تا سریع تر به برنامه مناسب برسید.
- **بخش و حالت وی پی ان ایران:** بخش و حالت اختصاصی برای کمک به دسترسی به منبع ها و دانلودها وقتی از ایران در دسترس نیستند.
- علاقه مندی ها و تاریخچه کمک می کنند سریع به برنامه هایی که ذخیره کرده یا قبلا دیده اید برگردید.

## صفحه برنامه، اسکرین شات و نسخه ها

صفحه هر برنامه اطلاعات موجود از منبع آن را نشان می دهد؛ مانند توضیحات، **اسکرین شات ها**، نسخه، حجم، منبع و جزئیات انتشار. هرجا منبع چند **نسخه** ارائه دهد، می توانید آن ها را بررسی و نسخه دلخواه را انتخاب کنید و به یک فایل واحد محدود نیستید. پیش از نصب، ناشر، منبع، نسخه و مجوزهای برنامه را بررسی کنید.

## مدیر دانلود داخلی

- **دانلود چنداتصاله** برای سرعت بیشتر، هرجا سرور اجازه دهد.
- **توقف و ادامه دانلود** بدون شروع دوباره از صفر.
- **صف دانلود** برای مدیریت چند دانلود به ترتیب.
- نمایش **سرعت دانلود** و پیشرفت آن.
- **پوشه انتخابی** برای ذخیره فایل های دانلودشده.
- اعلان برای دانلودها و به روزرسانی های موجود.

## نصب، به روزرسانی و گوشی شما

- فایل ها را با نصب کننده معمول اندروید نصب کنید یا به صورت اختیاری، اگر از **شیزوکو** استفاده می کنید، با شیزوکو نصب کنید. شیزوکو هرگز اجباری نیست.
- **تطبیق برنامه های نصب شده:** مارکب استور برنامه های نصب شده روی گوشی را با برنامه های منبع هایش تطبیق می دهد تا اطلاعات به روزرسانی آن ها را نشان دهد.
- **شناخت معماری گوشی:** فروشگاه هنگام نمایش و پیشنهاد نسخه مناسب، معماری دستگاه شما را در نظر می گیرد.
- به روزرسانی ها از منبع های فعال پیشنهاد می شوند. خود اندروید برنامه نصب شده را با فایلی که گواهی امضای متفاوتی دارد به روز نمی کند؛ اگر چنین اتفاقی افتاد، دو نسخه از دو ناشر متفاوت اند.

## امنیت

- **قفل هویت ناشر:** هویت ناشر برنامه قفل و بررسی می شود تا متوجه شوید فایل بعدی از همان ناشر است یا نه.
- بررسی **هش SHA-256** فایل دانلودشده، هرجا هش موجود باشد.
- نمایش **اطلاعات گواهی امضا** تا بدانید چه کسی فایل را امضا کرده است.
- **آنتی ویروس بدون کلید به صورت پیش فرض:** بررسی آنلاین هش با دو منبع بدون کلید به همراه اسکن داخلی مبتنی بر شواهد، و سپس **گزارش کامل پیش از نصب که شما آن را تأیید می کنید**. اسکن با رضایت شما اجرا می شود، نه بی خبر و پنهانی.
- **قرنطینه** برای فایل هایی که نباید به همان شکل نصب شوند.
- **ویروس توتال کاملا اختیاری است:** بررسی پیش فرض آنتی ویروس به هیچ کلیدی نیاز ندارد. ویروس توتال فقط یک گزینه اضافه با **کلید شخصی خودتان** است و **فقط هش فایل ارسال می شود و خود فایل آپلود نمی شود**. اگر کلیدی وارد نکنید، از ویروس توتال استفاده نمی شود.
- نصب از گیت هاب ممکن است به دلیل نصب خارج از فروشگاه هشدار پلی پروتکت نشان دهد؛ مطمئن شوید مارکب استور را از همین مخزن رسمی دانلود کرده اید.

این بررسی ها خطر را کمتر می کنند اما جای قضاوت شما را نمی گیرند. همیشه ناشر، منبع و مجوزهای درخواستی را بررسی کنید، به ویژه برای منبع های سفارشی.

## دستیار هوشمند داخل برنامه

دستیار هوشمند داخلی یک کمک کامل درون برنامه است، نه فقط یک کادر گفت وگو:

- پاسخ به **فارسی و انگلیسی**.
- **راهنمایی به صفحه درست** هر قابلیت و تنظیم، به جای فقط توضیح دادن جای آن.
- استفاده از **جستجوی وب و داده گیت هاب** وقتی پاسخ به اطلاعات تازه یا اطلاعات پروژه نیاز دارد.
- **هوش مصنوعی رایگان بدون کلید**؛ برای استفاده از آن لازم نیست کلیدی بخرید یا وارد کنید.
- **حالت خصوصی با رضایت پیش از ارسال:** در حالت خصوصی هیچ چیزی برای پردازش هوش مصنوعی بدون رضایت شما ارسال نمی شود.
- **حالت فقط محلی** برای نگه داشتن کار دستیار روی خود دستگاه.
- **موتور آفلاین** برای قابلیت های دستیار که بدون اتصال هم می توانند کار کنند.
- **عکس و ویدیو در چت دستیار:** می توانید در گفت وگو با دستیار عکس و ویدیو به اشتراک بگذارید.

## کانال رسمی

کانال رسمی مانند یک کانال تلگرام در داخل برنامه کار می کند:

- پست های **متن، عکس، ویدیو و پیام صوتی (ویس)**.
- **واکنش، کامنت و نظرسنجی** روی پست ها.
- **ترجمه هوشمند پست ها** تا خواندن محتوای کانال به زبان شما آسان تر شود.
- **اعلان توسعه دهنده** برای اطلاع رسانی های مهم.

## تیکت و گزارش باگ

می توانید از داخل برنامه **تیکت پشتیبانی و گزارش باگ** بفرستید تا مشکل ها با زمینه لازم برای فهم آن ها گزارش شوند.

## حساب گیت هاب و توسعه دهنده ها

- **ورود گیت هاب با کد مرورگر:** با وارد کردن کد در مرورگر وارد شوید.
- **دسترسی فقط خواندنی به صورت پیش فرض:** دسترسی گسترده تر جداگانه و فقط با انتخاب شماست.
- کاربران واردشده می توانند هرجا گیت هاب اجازه دهد **ستاره** بدهند و **کامنت** بگذارند.
- **انتشار برنامه برای توسعه دهنده ها:** توسعه دهنده ها می توانند برنامه خود را برای کاربران مارکب استور منتشر و معرفی کنند.

## تنظیمات و شخصی سازی

- **جستجوی تنظیمات:** تنظیم دلخواه را با جست وجو پیدا کنید، بدون باز کردن همه منوها.
- **زبان ها و فونت ها:** زبان و فونت برنامه را انتخاب کنید.
- **تم ها و رابط شیشه ای:** تم روشن و تیره با رابط کاربری شیشه ای.
- **منطقه و زبان** برای تجربه بومی، از جمله فارسی با چیدمان راست به چپ.
- **گیت قوانین و کپچا** هرجا برای محافظت از فرم ها و کارها لازم باشد.
- **محافظت از اسکرین شات در بخش های حساس.**
- **پشتیبان گیری** از داده ها و تنظیمات برنامه.
- **ویجت** صفحه اصلی برای دسترسی سریع.
- پشتیبانی اختیاری از **شیزوکو** برای نصب.

## حریم خصوصی

مارکب استور **سرور اختصاصی و آنالیتیکس ندارد**. برای استفاده روزمره نیازی به حساب کاربری نیست. سرویس های اختیاری همان طور که در بالا گفته شد کار می کنند: ورود گیت هاب به صورت پیش فرض فقط خواندنی است، بررسی پیش فرض آنتی ویروس به کلید نیاز ندارد و ویروس توتال فقط هش و فقط با کلید شخصی شما ارسال می کند و حالت خصوصی دستیار پیش از ارسال رضایت می گیرد.

## دانلود و نصب مارکب استور

از آخرین انتشار، نسخه مناسب گوشی خود را انتخاب کنید:

- **یونیورسال** برای همه گوشی ها؛ اگر مطمئن نیستید همین را دانلود کنید.
- **آرم 64** برای بیشتر گوشی های جدید 64 بیتی.
- **آرم 32** برای دستگاه های قدیمی تر 32 بیتی.

فایل دانلودشده را باز کنید و اگر اندروید درخواست کرد، اجازه نصب برنامه از مرورگر یا مدیر فایل را فعال کنید.

## ساخت از سورس و مجوز

سورس کامل برنامه در این مخزن و در آرشیو سورس پیوست انتشار قرار دارد. پروژه بدون گریدل و با جاوا 17، پایتون 3، زیپ و ابزارهای خط فرمان اندروید از راه فایل ساخت ساخته می شود؛ جزئیات فنی در ادامه آمده است. کلید امضا در سورس قرار ندارد؛ بنابراین برنامه ای که محلی با کلید جدید ساخته شود امضایی متفاوت از انتشار رسمی خواهد داشت. مارکب استور نرم افزاری آزاد با **مجوز عمومی گنو نسخه 3 (GPL-3.0)** است؛ متن کامل مجوز در فایل LICENSE قرار دارد.

</div>

## What is new in versionCode 67

- **New internal package name: com.markeb.store.**
- **Antivirus without a key by default:** online hash checking with two keyless sources plus the built-in scan, with a full report before installation for your confirmation. VirusTotal remains completely optional.
- **Language selection on the forced-update page**, so you can choose your language even when an update is required.
- The full source was reviewed and problems found in that review were fixed.

> **Migration warning:** because the package name changed, this version installs **beside** the previous version and does **not** update over it. Install the new version first, check that it works, and only then uninstall the old version.

<div dir="rtl" lang="fa">

## تازه های کد نسخه 67

- **نام داخلی جدید برنامه: com.markeb.store**
- **آنتی ویروس بدون کلید به صورت پیش فرض:** بررسی آنلاین هش با دو منبع بدون کلید به همراه اسکن داخلی، با گزارش کامل پیش از نصب برای تأیید شما. ویروس توتال همچنان کاملا اختیاری است.
- **انتخاب زبان در صفحه به روزرسانی اجباری** تا حتی وقتی به روزرسانی لازم است بتوانید زبان خود را انتخاب کنید.
- سورس به صورت کامل بررسی شد و مشکل هایی که در این بررسی پیدا شد برطرف شدند.

> **هشدار مهاجرت:** چون نام بسته تغییر کرده است، این نسخه **کنار** نسخه قبلی نصب می شود و **روی آن به روزرسانی نمی شود**. اول نسخه جدید را نصب کنید، از درست کار کردنش مطمئن شوید و فقط بعد از آن نسخه قدیمی را حذف کنید.

</div>

## Technical notes

## Build

This project builds **without Gradle**, using the Android SDK command-line
tools directly (`aapt2`, `javac`, `d8`, `zipalign`, `apksigner`).

Requirements:

- JDK 17
- Python 3 and `zip`
- Android SDK with build-tools (34.0.0 preferred) and a platform
  (android-34 preferred)

Then:

```bash
export JAVA_HOME=/path/to/jdk-17        # if javac is not already on PATH
export ANDROID_HOME=/path/to/android-sdk
./build.sh
```

The signed APK is written to `apk/markeb-store-debug.apk`. Minimum Android version: API 21 (Android 5.0). Official repository: https://github.com/ashi81nz/markeb-store

## Signing

The signing keystore is intentionally **not** included in this source.
`build.sh` generates a `debug.keystore` if none exists. An APK signed with a
newly generated keystore has a different signature, so it will not install
over a build signed with a different key — uninstall the old build first, or
sign with the original keystore. Never publish a private keystore in a public
repository.

## Layout

- `src/` — Java sources
- `res/` — Android resources (icons, layouts, themes)
- `assets/` — fonts
- `AndroidManifest.xml` — app manifest
- `build.sh` — portable Gradle-free build script
- `icon-master-1024.png` — master app icon

## Privacy & security

No required account, no backend of ours, and no analytics. GitHub sign-in is
read-only by default; write and profile-edit access are separate opt-ins.
Tokens/keys are encrypted with the Android Keystore and excluded from backup.
Downloads are HTTPS-only with SHA-256 verification, publisher identity lock,
and a consent-based local antivirus scan; VirusTotal is hash-only with the
user's own key. The assistant is local-only unless the user explicitly opts
in to external AI (Private mode sends only the current scrubbed question,
with an exact preview before each send). Channel-post translation likewise
needs consent and sends only scrubbed public post text plus the target
language. The first-run region choice is stored only on the device. Full details, third-party services,
permission justifications and release-signing instructions: see
[SECURITY.md](SECURITY.md). Run `python3 security_static_checks.py` for the
source-level regression checks.

Installing a release from GitHub may trigger a Play Protect warning because
the app is sideloaded; verify the release SHA-256 and use
"More details → Install anyway" only for builds from the official repository.

## Licence

Markeb Store is free software under the **GNU General Public License,
version 3 (GPL-3.0)**; see `LICENSE` for the copyright notice and the
full licence text. You may use, study, share and modify the code, and any
distributed modified version must also be released under GPL-3.0 with its
source code. Bundled fonts remain under the SIL Open Font License 1.1 (see
`assets/fonts/OFL.txt` and `NOTICE.md`).
