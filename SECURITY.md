# Security Policy — Markeb Store

Version 1.0 (versionCode 67) · Package `com.markeb.store` · Developer: ASHKAN

## Reporting a vulnerability

Please report security issues privately to the maintainer (for example via a
GitHub security advisory on this repository, if enabled) instead of opening a
public issue with exploit details. Include the app version, Android version,
steps to reproduce, and the impact you observed. Never include real tokens,
passwords, or private keys in a report.

## How your data is handled

- **First-run terms gate:** on first entry the full Terms of use and
  Privacy policy must be read and accepted (confirmation boxes plus an
  on-device "I am not a robot" captcha; nothing is sent to a captcha
  service), followed by a one-time mandatory region choice, before any
  part of the app, deep link, background job or download can run.
  Acceptance is stored on-device with the terms version and shown only
  once unless the terms version is raised for a material change. After
  acceptance, once the official repository is configured and you are
  signed in to GitHub, the acceptance record (date/time, terms and app
  version, chosen language, confirmation state, and its SHA-256
  fingerprint — no personal identifiers beyond your GitHub username as
  issue author) is automatically sent to the developer as a **public**
  GitHub issue in the official repository, as briefly disclosed in the
  Privacy policy. Until then it stays pending on-device. The
  region is stored only on the device and can be changed in Settings.
  Declining the terms exits the app.
- **No account, no server of ours.** Markeb Store has no backend and no
  analytics. Everything is stored on your device unless a feature below
  explicitly sends something.
- **GitHub token / AI key:** encrypted with an Android Keystore AES-256-GCM
  key (API 23+), bound to the secret's name (AAD), kept in a separate
  preferences file that is excluded from Android backup and device transfer.
  If encryption is unavailable the app fails closed — it never falls back to
  plaintext storage. On API 21–22 (no Keystore AES) secrets are kept in
  process memory only and are lost when the app process ends; sign in again
  after restarting. Legacy plaintext values are migrated only after the
  encrypted write succeeds.
- **Backup:** ordinary settings, favourites, saved apps, links and
  collections are in the backupable preferences file. Secrets, account/
  security/legal/developer state, identity locks, history/activity/notes,
  download state and other sensitive preferences are in separate files
  excluded from Android cloud backup and device transfer.
- **Downloads:** HTTPS only on every redirect hop (no downgrade to HTTP);
  redirects may stay on the explicitly chosen host or move only to known
  release/CDN hosts. A configurable per-download size cap (2 GiB default)
  is enforced at probe, while streaming, and at finalisation. SHA-256 is
  computed for every finished download and compared — constant-time, with
  strict format validation — against the publisher digest when GitHub,
  GitLab/Codeberg, or F-Droid provides one. If the hash cannot be computed,
  the download is not finalised. A computed hash without a publisher digest
  proves file identity only, not publisher authenticity.
- **Publisher identity lock:** first install locks owner/repository (when
  known), package, and the full signer set after explicit confirmation in
  strict mode. Later signer mismatch is a hard block in normal, SAF, split,
  and Shizuku-session install paths. Repository/owner identity changes and
  verified signing-key rotation require explicit reconfirmation before the
  lock updates. Split bundles require exactly one base, one package, one
  version, one signer set, compatible architecture splits, bounded entry/
  extracted sizes, and per-part hashes rechecked while streaming into the
  PackageInstaller session. Immediately before install, file hash, signer
  set, policy, and identity lock are recomputed (TOCTOU guard).
- **Pre-install antivirus scan (evidence-based, v66):** tracker and
  suspicious-behaviour detection requires strong evidence — real dex
  class descriptors (type table), real method references
  (e.g. `Runtime.exec`, `System.loadLibrary`), real manifest
  permissions, or real entry paths. A string literal that merely
  mentions a tracker/marker name (scanner dictionaries, blocklists,
  documentation) is never counted as containing it, and the serious
  verdict is reserved for strong evidence (low score, debuggable/
  testOnly, unsigned, new dangerous permissions, exec+root-shell or
  dynamic-loading+exec combinations, VirusTotal malicious), so a
  high-scoring file cannot be labelled dangerous from weak mentions.
- **Online hash check without any API key (v67):** with the same scan
  consent, only the file SHA-256 hash is sent over HTTPS to the exact
  host `hashlookup.circl.lu` (CIRCL hashlookup, free known-file
  databases incl. NSRL; no key, no account, no redirects, bounded
  response/timeout). A match is reported as a known file with its
  trust value — not proof of safety; a miss is unknown — not
  malicious; offline/failure leaves the local scan result standing.
  No VirusTotal key is embedded or required; VirusTotal remains an
  optional extra only with the user's own key.
- **Second no-key engine — Team Cymru Malware Hash Registry (v67):**
  with the same scan consent, only the file MD5 hash is queried over
  HTTPS DNS-over-HTTPS at the exact host `dns.google`
  (`<md5>.malware.hash.cymru.com` TXT). A registry hit is reported as
  a known malware hash with its antivirus detection percentage and
  escalates the verdict to dangerous; a miss is not proof of safety.
  The scan report also links to the file's VirusTotal report page
  (`virustotal.com/gui/file/<sha256>`), viewable without any key.
  Honest limit: online hash checks are not a full multi-engine
  VirusTotal scan, and an unknown hash is neither certainly safe nor
  certainly malicious.
- **Forced-update notes language (v67):** the update screen has a
  12-language picker (default: current app language; the choice is
  saved as the app language). Persian/English sections are extracted
  from the release notes and Markdown is rendered cleanly; other
  languages use the same consent/cache translation path as channel
  posts, with an honest English fallback — never a fake translation.
- **Network:** the GitHub token is sent only to the exact hosts
  `api.github.com` / `uploads.github.com`, over HTTPS, without following
  redirects on authenticated requests. Cleartext traffic is disabled.
- **Lock screen / screenshots:** sensitive-section screenshot blocking is
  on by default; global screenshot/recents protection is off by default so
  normal screens remain screenshotable. Both toggles are in Account >
  Command Centre > Maximum app security. Notifications hide content on the lock
  screen, sensitive clipboard copies are marked on Android 13+, and the PIN
  uses PBKDF2-HMAC-SHA256 with a random salt and a lockout after repeated
  failures. Biometric unlock is optional.

## Assistant, AI and web services (third parties)

The assistant works fully on-device in **Local only** mode — nothing is sent.
External AI is **opt-in**; in the default **Private** mode only your current
question is sent (no chat history, no saved taste/memory), after an automatic
scrubber removes emails, phone numbers, tokens, card-like numbers and URL
query strings, and you see an exact preview of what will be sent before each
send. Honest limits: the scrubber is pattern-based and cannot catch every
personal detail, and any external service necessarily sees the question text
and your IP address. Local only is the only zero-send mode.

Channel-post translation is consent-based: only scrubbed public post text
and the target language are sent to MyMemory or the configured AI chain;
no personal, account, or region data is sent, translations are cached
on-device, and the original remains available.

Services the app may contact, and what is sent:

| Service | When | Data sent |
| --- | --- | --- |
| `api.github.com`, `uploads.github.com`, `github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com` | Browsing, sign-in, starring, commenting, publishing, downloads | Your GitHub token (exact hosts only) for actions you start; search terms |
| OVHcloud AI Endpoints (`oai.endpoints.kepler.ai.cloud.ovh.net`) | External AI, after consent | Current scrubbed question only (Private mode) |
| Kilo AI Gateway (`ai-gateway.kilo.ai`) | AI fallback, after consent | Current scrubbed question only. Kilo's free tier may log prompts upstream — disclosed in-app |
| Pollinations (`text.pollinations.ai`) | AI fallback, after consent | Current scrubbed question via POST, never in the URL |
| DuckDuckGo (`api.duckduckgo.com`, `html.duckduckgo.com`) | Web-search fallback | Scrubbed search query only |
| MyMemory (`api.mymemory.translated.net`) | Translation | Scrubbed text you ask to translate |
| OSV (`api.osv.dev`) | Vulnerability lookup | Library coordinates (name/version), no personal data |
| GitLab (`gitlab.com`), Codeberg (`codeberg.org`), F-Droid (`f-droid.org`, `search.f-droid.org`) | Multi-source discovery | Search terms |
| GitHub content hosts (`release-assets.githubusercontent.com`, `codeload.github.com`, `avatars.githubusercontent.com`, `camo.githubusercontent.com`) | Release downloads, avatars, README images | Requested file/image only; no token |
| Hugging Face (`huggingface.co`, `cdn-lfs.huggingface.co`) or `hf-mirror.com` | Optional offline-AI model download you start | Requested model file only; pinned SHA-256 verified |
| OpenAI (`api.openai.com`) | Own-key AI mode default endpoint, only if you enable it | Question + your own key |
| `img.youtube.com`, `i.duckduckgo.com` | Video/search thumbnails | Requested thumbnail only |
| User-added custom-source hosts | Sources you add yourself | Search/download requests to the host you chose |
| `speed.cloudflare.com` | Speed test | Test traffic only |
| CIRCL hashlookup (`hashlookup.circl.lu`) | Default online known-file hash check, no API key | SHA-256 file hash only; never the file |
| Team Cymru Malware Hash Registry (via `dns.google` DoH) | Default online known-malware hash check, no API key | MD5 file hash only; never the file |
| VirusTotal | Optional extra lookup with the user's own API key (not required) | SHA-256 file hash only; never the file |
| Your own AI endpoint (optional) | Own-key mode | Question + your key, to the HTTPS host you configured |

## Permissions — why each is needed

- `INTERNET`, `ACCESS_NETWORK_STATE` — GitHub/API access and Wi-Fi-only
  download policy.
- `REQUEST_INSTALL_PACKAGES` — installing APKs you download (core purpose).
- `QUERY_ALL_PACKAGES` — matching installed apps to GitHub repos and update
  checks. Sensitive; explained in-app.
- `PACKAGE_USAGE_STATS` — optional usage statistics screen (special access,
  granted by you in system settings).
- `POST_NOTIFICATIONS` — update/download notifications (requested at runtime
  on Android 13+).
- `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC` — downloads continuing
  in the background with a visible notification and Stop action.
- `USE_BIOMETRIC` — optional fingerprint profile lock and phone-password
  developer-tools unlock, only if the user enables them.
- `VIBRATE` — haptic feedback.

No SMS, contacts, location, microphone, camera or accessibility permissions.
Settings search is on-device. Sensitive-section screenshot blocking is on by
default and can be turned off in Account > Command Centre > Maximum app
security; global screenshot/recents protection is separate and off by default.
No WebView, no shell/root execution, no dynamic code loading.

## GitHub sign-in scopes

Device-flow sign-in requests only `read:user` by default. Write scopes
(`user:follow public_repo notifications gist`) are requested only after the
separate write-access opt-in, and the broader classic `user` scope only
after the separate profile-editing opt-in. Private repositories are not
covered. If you use a personal access token instead, start with `read:user`
and add write scopes only for features you use, with an expiry date.

## Installing releases (Play Protect)

Markeb Store is distributed outside Google Play, so Android Play Protect may
warn that it hasn't seen this developer before. That warning is expected for
sideloaded apps and cannot be removed from inside the app. Only install
releases from the official repository, verify the release SHA-256, then use
"More details → Install anyway" if you trust the source.

## Building and signing releases

`./build.sh` builds a debug APK for local testing. For a public release use
`RELEASE=1` with your own keystore kept **outside** the source tree
(`RELEASE_KEYSTORE`, `RELEASE_KEY_ALIAS`, `RELEASE_STORE_PASSWORD`,
`RELEASE_KEY_PASSWORD`); the build refuses to generate a keystore or accept
one inside the tree, and passwords reach `apksigner` via 0600 temp files.
Never commit a keystore or passwords — `.gitignore` covers the usual names.
Keep the same release key for every update, or users cannot install updates
over the previous version.

## Source checks

`python3 security_static_checks.py` runs small source-level regression checks
for the hardening above. It is not a substitute for device testing or a full
audit. No security claim here is a guarantee; trust scores in the app are
evidence-based estimates, not proof that an app is safe.


## Signing-certificate rotation

The installer pre-check accepts an exact signer match or, on Android 9/API 28
and newer, a candidate APK whose verified Android signing-certificate history
contains the currently installed signer. Multi-signer packages require exact
signer-set equality. On older Android versions only exact equality is accepted.
This pre-check is not a substitute for Android PackageInstaller's signature
validation; PackageInstaller remains authoritative.

## OAuth least privilege

Default Device Flow scope is `read:user` only. Write scopes and the broader
classic `user` profile scope are separate explicit opt-ins.

## Runtime network verification status

Static checks do not prove runtime TLS, redirect, DNS, proxy, or token-handling
behavior. Follow `NETWORK_RUNTIME_VALIDATION.md` on a real device/emulator before
release. No runtime network test is claimed as passed unless its device log and
results are recorded.

## Bounded responses and account isolation

GitHub API JSON responses are capped at 2 MiB, README at 1 MiB, OAuth at
64 KiB, and error bodies at 256 KiB; parsed item lists are capped and
redirect chains are depth-limited to allowlisted API hosts. Signing out or
switching GitHub accounts clears ETag/API cache, disk repo cache, pending
device flow, and account-scoped notification/statistics cache. If the
Android Keystore key is invalidated, dead ciphertext is not decrypted with
a plaintext fallback: the key is recreated for future secrets and the user
must sign in again.

## Architecture note

`MainActivity.java` remains large. Version 67 extracts only safe, testable
helpers (`IdentityLock`, `DownloadSecurity`) and does not attempt a risky
rewrite. Further modularisation should be gradual, behaviour-preserving,
and covered by regression/device tests before release.

## Licence

Markeb Store is licensed under the GNU General Public License version 3
(GPL-3.0); see `LICENSE.md`. The licence does not include the private
release signing key, which is never published.


`RECEIVE_BOOT_COMPLETED` is declared so persisted JobScheduler work (update checks, scheduled downloads) survives reboot; no boot receiver runs app code at boot.
