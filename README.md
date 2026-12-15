# Markeb Store

**Version 1.0 (versionCode 66)** · Package: `com.michael.githubstore` · Developer: ****

An Android app store with three main sections — GitHub, F-Droid, and
Patched & more sources (GitLab, Codeberg, open-source patched projects, and
user-added custom sources). Discover, download, install, and update apps with
a glassy App Store-style interface, a built-in multi-connection download
manager, architecture-aware file recommendations, installed-app/update
matching, publisher identity lock, a consent-based on-device antivirus scan,
an official channel with smart post translation, settings search, and a smart
in-app assistant. English by default, with Persian and other languages.
There is no bundled cracked-premium or mod catalog.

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

## About Markeb Store in detail

Markeb Store is a free and open-source Android app store (version 1.0, versionCode 66) that brings several app sources together in one simple app, so you do not need to visit many websites and repositories one by one. It has three main sections: GitHub, F-Droid, and Patched and more sources, which can include services such as GitLab, Codeberg, APKMirror, APKPure and Uptodown. You can browse and search apps, read their details, download and install them, and check for updates from inside the app. It works on Android 5.0 (API 21) and newer, in Persian and English with right-to-left support, and with light and dark themes.

### How to use it

1. Choose the sources you trust and disable the ones you do not want; advanced users can also add a custom source, but only a source they trust.
2. Browse categories or search by name across the enabled sources.
3. Open an app page and check its version, size, source and description before downloading.
4. Download the APK with the built-in download manager, then install it with the Android installer or, optionally, through Shizuku.
5. Use favorites and history to return to apps quickly, and let the app notify you about updates and downloads.

### Security and privacy

No account is required, there is no backend of ours and no analytics. Optional GitHub sign-in is read-only by default, and wider scopes are separate opt-ins. Before installing, you can see which source a file comes from; where available, file hashes and signing-certificate information help you confirm that a download and its updates really come from the same publisher. An optional VirusTotal check can be used with your own API key. These tools reduce risk but do not replace your judgement: check the publisher, source and requested permissions, and avoid unknown custom sources. Installing from GitHub may trigger a Play Protect warning because the app is sideloaded.

### Installation and updates

From the latest release, choose universal if you are not sure, arm64-v8a for most modern 64-bit phones, or armeabi-v7a for older 32-bit devices. If Android asks, allow Markeb Store to install apps. Updates are offered from the enabled sources; if Android refuses an update because the signing certificate differs, the two copies come from different publishers, and uninstalling the old copy usually removes its local data. If a download fails, check your connection, try another source, or use Iran/VPN mode when a source is unreachable. A parse error usually means the APK does not match your device or Android version, so try the universal build.

### Building

The project builds without Gradle, using JDK 17, Python 3, zip and the Android SDK command-line tools through build.sh, as described in the Build section above. The signing keystore is not included in the source; a locally built APK signed with a new key has a different signature from the official release.

## درباره مارکب استور با جزئیات بیشتر

مارکب استور یک فروشگاه اندرویدی رایگان و متن باز است (نسخه 1.0، کد نسخه 66) که چند منبع برنامه را در یک برنامه ساده کنار هم می آورد تا برای پیدا کردن هر برنامه مجبور نباشید به سایت ها و مخزن های مختلف سر بزنید. این برنامه سه بخش اصلی دارد: گیت هاب، اف دروید و بخش منابع دیگر و نسخه های پچ شده که می تواند سرویس هایی مانند گیت لب، کدبرگ، ای پی کی میرور، ای پی کی پیور و آپ تو داون را شامل شود. می توانید برنامه ها را مرور و جست وجو کنید، جزئیات آن ها را ببینید، دانلود و نصب کنید و به روزرسانی ها را از داخل خود برنامه بررسی کنید. مارکب استور روی اندروید 5.0 و جدیدتر کار می کند، فارسی و انگلیسی با پشتیبانی راست به چپ دارد و تم روشن و تیره ارائه می دهد.

### روش استفاده

1. منبع های مورد اعتماد خود را انتخاب کنید و منبع های ناخواسته را غیرفعال کنید؛ کاربران پیشرفته می توانند منبع سفارشی هم اضافه کنند، اما فقط منبعی که به آن اعتماد دارند.
2. دسته بندی ها را مرور کنید یا نام برنامه را در میان منبع های فعال جست وجو کنید.
3. صفحه هر برنامه را باز کنید و پیش از دانلود، نسخه، حجم، منبع و توضیحات آن را بررسی کنید.
4. فایل را با مدیر دانلود داخلی بگیرید و با نصب کننده اندروید یا به صورت اختیاری با شیزوکو نصب کنید.
5. با علاقه مندی ها و تاریخچه سریع به برنامه ها برگردید و از به روزرسانی ها و دانلودها با اعلان باخبر شوید.

### امنیت و حریم خصوصی

برای استفاده نیازی به حساب کاربری نیست، سرور اختصاصی و ابزار تحلیل رفتار وجود ندارد. ورود اختیاری با گیت هاب به صورت پیش فرض فقط خواندنی است و دسترسی های گسترده تر جداگانه و با انتخاب کاربر فعال می شوند. پیش از نصب می توانید ببینید هر فایل از کدام منبع می آید؛ هرجا موجود باشد، هش فایل و اطلاعات گواهی امضا کمک می کند مطمئن شوید دانلود و به روزرسانی آن واقعا از همان ناشر است. بررسی اختیاری ویروس توتال هم با کلید شخصی خودتان قابل استفاده است. این ابزارها خطر را کمتر می کنند اما جای قضاوت شما را نمی گیرند: ناشر، منبع و مجوزهای درخواستی را بررسی کنید و از منبع سفارشی ناشناخته دوری کنید. نصب از گیت هاب ممکن است به دلیل نصب خارج از فروشگاه، هشدار پلی پروتکت نشان دهد.

### نصب و به روزرسانی

از آخرین انتشار، اگر مطمئن نیستید نسخه یونیورسال را انتخاب کنید؛ نسخه آرم 64 برای بیشتر گوشی های جدید 64 بیتی و نسخه آرم 32 برای دستگاه های قدیمی تر است. اگر اندروید اجازه خواست، نصب برنامه از مارکب استور را فعال کنید. به روزرسانی ها از منبع های فعال پیشنهاد می شوند؛ اگر اندروید به دلیل متفاوت بودن گواهی امضا به روزرسانی را قبول نکرد، دو نسخه از دو ناشر متفاوت اند و حذف نسخه قبلی معمولا داده های محلی آن را هم پاک می کند. اگر دانلود ناموفق بود، اتصال را بررسی کنید، منبع دیگری را امتحان کنید یا وقتی منبعی در دسترس نیست از حالت ایران و وی پی ان استفاده کنید. خطای تجزیه معمولا یعنی فایل با دستگاه یا نسخه اندروید شما سازگار نیست، پس نسخه یونیورسال را امتحان کنید.

### ساخت برنامه

این پروژه بدون گریدل و با جاوا 17، پایتون 3، زیپ و ابزارهای خط فرمان اندروید از راه فایل ساخت ساخته می شود، همان طور که در بخش ساخت در بالا توضیح داده شده است. کلید امضا در سورس قرار ندارد؛ برنامه ای که محلی با کلید جدید ساخته شود امضایی متفاوت از انتشار رسمی خواهد داشت.

## Licence

Markeb Store is free software under the **GNU General Public License,
version 3 (GPL-3.0)**; see `LICENSE` for the copyright notice and the
full licence text. You may use, study, share and modify the code, and any
distributed modified version must also be released under GPL-3.0 with its
source code. Bundled fonts remain under the SIL Open Font License 1.1 (see
`assets/fonts/OFL.txt` and `NOTICE.md`).

## Two editions

Same source, two builds:

- **User edition** — package `com.michael.githubstore`, label
  "Markeb Store". Developer registration and all developer tools are
  completely hidden and disabled.
- **Developer edition** — package `com.michael.githubstore.dev`, label
  "Markeb Store Dev". For the owner only; installs beside the user
  edition. Contains the developer dashboard, send-notification,
  channel tools, stats and owner recovery, locked by owner
  registration + private code / phone password.

Build (JDK 17 + Android SDK required; release keystore stays outside
the source tree and is never committed):

```sh
RELEASE=1 EDITION=user ./build.sh   # apk/markeb-store-release.apk
RELEASE=1 EDITION=dev  ./build.sh   # apk/markeb-store-dev-release.apk
```

Release builds also need `RELEASE_KEYSTORE`, `RELEASE_KEY_ALIAS`,
`RELEASE_STORE_PASSWORD` and `RELEASE_KEY_PASSWORD` in the
environment. Without `RELEASE=1` a local debug-signed APK is built.

## Security hardening

Default OAuth is read-only (`read:user`); write and profile-edit scopes are separate opt-ins. Installs use a persistent owner/repository/package/signer identity lock, publisher-digest checks where available, hard signer-mismatch blocking, bounded API responses, a configurable download-size cap, redirect host restrictions, full split-set validation, and final hash/signer re-verification immediately before install. Sensitive/account/security preferences are stored separately from backupable settings. Runtime network/device validation remains a release gate; see `NETWORK_RUNTIME_VALIDATION.md`.

## Forking

This build is configured for the official Markeb Store repository and
developer. Forks must change the built-in official repository/owner,
OAuth Client ID, and pinned release-certificate fingerprint in the source,
or tickets, channel posts, acceptance records, forced-update checks and
sign-in will point at the original project.
