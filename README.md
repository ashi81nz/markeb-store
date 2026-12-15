# Markeb Store

**Version 1.0 · versionCode 66 · Android 5.0 (API 21) and newer · Package: com.michael.githubstore · Licence: GPL-3.0**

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
- **Built-in antivirus scanning based on evidence, with your consent:** scanning is evidence-based and runs with consent, not silently without your knowledge.
- **Quarantine** for files that should not be installed as they are.
- **VirusTotal is completely optional:** it works only with **your own personal VirusTotal API key**, and **only the file hash is sent — the file itself is not uploaded**. If you do not add a key, VirusTotal is not used.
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

Markeb Store has **no backend server of its own and no analytics**. No account is required for everyday use. Optional services work as described above: GitHub sign-in is read-only by default, VirusTotal only sends a hash and only with your own key, and the assistant private mode asks for consent before sending.

## Download and install Markeb Store

From the latest release, choose the build for your phone:

- **universal** — for all devices; choose this if you are not sure.
- **arm64-v8a** — for most modern 64-bit ARM phones.
- **armeabi-v7a** — for older 32-bit ARM devices.

Open the downloaded APK and allow installing apps from your browser or file manager if Android asks.

## Build from source and licence

The full source code is in this repository and in the source archive attached to the release. The project builds without Gradle, using JDK 17, Python 3, zip and the Android SDK command-line tools through build.sh; see the technical notes below. The signing keystore is not included in the source, so a locally built APK signed with a new key has a different signature from the official release. Markeb Store is free software under the **GNU General Public License, version 3 (GPL-3.0)**; see LICENSE for the full licence text.

<!-- FA -->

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
