# Markeb Store

**Version 1.0 (versionCode 65)** · Package: `com.michael.githubstore` · Developer: ****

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
