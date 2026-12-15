> Historical document (pre-v67); kept for traceability, not current status.

# Markeb Store v62 — Security Audit (for v63)

- **Scope:** security only — manifest/exported components, network, token handling, crypto, download/install, content provider, backup, logging, secrets. Static source review of `~/workspace/github-store-manual-build` (versionCode 62, `AndroidManifest.xml:4`). No on-device/runtime testing was performed; exploitability statements are from code reading.
- **Explicitly out of scope per assignment:** QR/`qrserver` (already removed) and `openUrl` private-range tightening (already done) — not re-audited.
- **Path convention:** `src/com/markeb/store/` is abbreviated below; e.g. `MainActivity.java:10158` = `src/com/markeb/store/MainActivity.java:10158`.

## Executive summary

The app has genuinely strong controls in places (exact-host token allowlist, Keystore AES-GCM secret store, fail-closed install gate, cleartext off, no WebView/exec/dynamic loading, no hardcoded secrets found). However, four issues undermine the core promise "the file we verified is the file that gets installed / only the owner can become developer":

1. **CRITICAL (dev edition): owner recovery by key file accepts the public certificate alone** — no private-key possession is proven, so anyone can forge a "release key file" from the cert inside any APK.
2. **HIGH: the system installer is handed a URI built from the file's basename only**, resolved in a different directory than the verified file in several flows — a different same-named file can be installed than the one that passed hash/signer/policy checks.
3. **HIGH: backup import is denylist-based** and misses security-relevant prefs (`auto_install`, `av_scan_mode`, permission-warning toggles, custom sources, channel avatar URL, AI toggles…), so a crafted backup can weaken install/scan behaviour. The same keys sit in the Android-backupable main prefs file.
4. **HIGH: arbitrary initial HTTPS hosts** (including private/loopback literals and DNS-rebinding names) are accepted by the download manager and the image loader; the allowlists only constrain redirects.

Fix order suggestion: C1 → H1/H2 (install-file binding) → H3 (backup allowlist) → H4/H5 (host policy) → the rest.

---

## Critical

### C1. Owner-recovery key file: public certificate is enough, private key never proven
- **Evidence:** `OwnerRecovery.java:178-198` (`keystoreMatches`) loads a PKCS12/JKS with the user-supplied password and returns true if *any* alias's certificate fingerprint equals the pinned official cert. It never checks `ks.isKeyEntry(alias)`, never calls `ks.getKey(...)`, and never signs a challenge. Caller: `MainActivity.java:2211-2247` → `completeOwnerRecovery()` at `MainActivity.java:2110-2139` registers the holder as owner/developer and lets them set a new developer code.
- **Impact:** The release certificate is public — it is inside every distributed APK. Anyone can extract it, create a fresh PKCS12/JKS containing only that cert as a trusted-cert entry with a password they choose, and pass "offline owner recovery" in the developer edition. This is a complete owner-registration bypass for anyone with physical access to a phone running the dev edition (recovery buttons are shown pre-registration, `MainActivity.java:11469-11486`, `2249-2281`). Publishing still needs GitHub auth, but local developer tools, channel drafts, inbox and settings unlock.
- **Fix:** Require a key entry whose certificate chain matches the pin **and** prove possession: `ks.getKey(alias, password)` non-null, then sign a random challenge with the private key and verify with the cert's public key. Reject trusted-cert-only entries.

---

## High

### H1. Installer receives basename-only URI; verified file ≠ installed file
- **Evidence:** `MainActivity.java:10158-10174` (`launchInstaller`) builds `content://…provider/downloads/<apkFile.getName()>` regardless of where `apkFile` actually is. `ApkProvider.java:38` always resolves under `getExternalFilesDir(null)/downloads`.
- **Impact:** Whenever the verified APK lives elsewhere — cache copy (`policy-check.apk`, see H2), custom/SAF destination, internal fallback, `pro/`, quarantine — the installer either fails or, worse, installs a *different* same-named file that happens to be in external `downloads/`. All hash/signer/identity re-verification immediately before install (`MainActivity.java:9846-10019`, `10397`) is then verifying a file that is not the one installed. External-files `downloads/` is also a weaker location than internal storage (other apps with storage access / user file managers can plant files there on older Android versions).
- **Fix:** Serve the exact verified file: copy it (hash-checked) into a private internal `install/` dir under a unique name, have the provider resolve only there, and/or pass the verified SHA-256 and re-check in `openFile`. At minimum, refuse to launch if `apkFile`'s canonical parent is not the provider directory.

### H2. SAF install copy is not bound to the downloaded file's digest or repo identity
- **Evidence:** After scanning internal `task.destFile`, flows at `MainActivity.java:9626-9633`, `14599-14605`, `15419-15423` call `installApkUri(task.destUri, …)`. `MainActivity.java:9659-9677` copies the SAF document to the fixed cache name `policy-check.apk` and calls `installApk(verifiedCopy)` without comparing its hash to the internal file or the task's expected digest. Because the copy is renamed, `identityCandidate` (`MainActivity.java:9736-9772`) generally cannot match the originating task by filename, so repo identity + expected digest are dropped; only generic policy/first-trust remains. The fixed filename also allows concurrent installs to overwrite each other.
- **Impact:** If the file in the user-selected SAF folder is swapped (another app with access to that folder, sync client, user error), a different APK than the one scanned/downloaded is installed. Combined with H1, the SAF path currently cannot install the verified copy at all (it is not in provider `downloads/`), so behaviour is either broken or installs a same-named stranger.
- **Fix:** Hash the SAF copy and require equality with the task's final digest before `installApk`; carry repo/digest explicitly into the install call instead of re-deriving by filename; use a unique temp filename per install.

### H3. Backup export/import denylist misses security-relevant prefs; same keys are Android-backupable
- **Evidence:** `Store.java:384-427` exports nearly all main prefs except `isSensitivePrefKey`; denylist at `Store.java:432-475`; import at `Store.java:539-556` writes arbitrary non-denylisted prefs. `Store.java:106-108` (`prefsFor`) routes non-sensitive keys to backupable `github_store.xml`; backup rules exclude only secrets/downloads/sensitive/crash files.
- **Not blocked (verified against denylist):** `auto_install`, `av_scan_mode`, `cap_sec_autoscan`, `cap_sec_perm_warn`, `hold_suspicious_updates`, `security_scan`, `cap_dl_confirm_large`, `cap_dl_data_warn`, `dl_max_mb`, `channel_avatar_url` (+ channel name/profile/welcome/joined/notify keys), `more_sources_tracked`, `variant_lock`, `store_source`, `region`, `offline_model_source`, `ai_provider_order`, AI capability toggles (`ai_github_data`, `ai_web_search`, `ai_media_send`, `ai_action_execution`), `assistant_reminders`, `pro_profile*`, `pro_clipboard_auto`, `pro_sync_online`, `app_note_*`, `channel_saved_*`/`channel_local_*`/`channel_views_*`, `perm_hist_*`, `intel_*`, `profile_favourites_*`.
- **Impact:** A crafted backup (shared by a third party, restored from cloud/device transfer) can silently disable the AV scan (`av_scan_mode=off` bypasses the gate at `MainActivity.java:10026-10030`), enable auto-install, suppress new-permission warnings (gate honours `cap_sec_perm_warn`/`hold_suspicious_updates`), add tracked custom sources, point the channel avatar at an attacker image host (see H5), raise download size caps, etc. Note `Store.java:553-555` tries to reset `ai_consent_given` on import but writes it to main `prefs` while readers use `prefsFor` → sensitive prefs, so the reset is ineffective.
- **Fix:** Switch export **and** import to an explicit allowlist of cosmetic/user-data keys; classify new prefs as sensitive by default; validate value types/ranges per key on import; fix the consent reset to write through `prefsFor`.

### H4. Download manager accepts arbitrary initial HTTPS hosts, incl. private addresses
- **Evidence:** `DownloadSecurity.java:19-29` checks HTTPS/no-userinfo/port 443 only — no private/loopback/link-local rejection. `DownloadSecurity.java:48-53` allows redirects to stay on the initial host, so any initial host is fully trusted. Entry points accepting bare `https://`: GitLab asset URLs `MoreSources.java:196-202`, imported download state `DownloadManager.java:1924-1935`, legacy pipe import `MainActivity.java:26066-26072` (enqueues immediately).
- **Impact:** SSRF-like requests from the phone to LAN/loopback HTTPS services, tracking beacons, and downloads from attacker hosts presented with spoofed repo identity (see M6). DNS rebinding (public name → private IP) is not addressed anywhere. TLS validation limits some private-IP cases but not services with valid certs on internal names, nor metadata-style endpoints reachable by name.
- **Fix:** Apply one shared host policy to initial URLs too: known-host allowlist for store sources; for user-added custom sources require explicit per-host confirmation and still reject private/loopback/link-local literals and resolved addresses.

### H5. Image loader fetches arbitrary initial HTTPS hosts
- **Evidence:** `ImageLoader.java:278-292` defines an allowlist but applies it only to redirects (`ImageLoader.java:330-343`); the initial request at `ImageLoader.java:313-317` checks only `url.startsWith("https://")` — no host allowlist, private-range, userinfo or port check. Inputs include remote avatar URLs, README/channel images, screenshots, and the `channel_avatar_url` pref (importable per H3).
- **Impact:** Any repo/README/channel post can make every viewer's phone issue HTTPS requests to arbitrary hosts (tracking, LAN probing, bandwidth), despite the redirect allowlist giving a false sense of restriction.
- **Fix:** Enforce `isAllowedImageUrl` (plus private-range rejection) on the initial URL, not just redirects.

### H6. Download-state import starts downloads before pausing; identity/digest attacker-controlled
- **Evidence:** `DownloadManager.java:1924-1962` parses an unbounded JSON array, enqueues each HTTPS URL (enqueue schedules work immediately), and only afterwards restores offsets and calls `pause()` — a race where network activity has already begun. Imported `repo`, `tag`, `expectedDigest` are trusted as-is. Export (`DownloadManager.java:1891-1921`) includes full URLs (possibly signed query strings), repo/tag/digest/ETag; `MainActivity.java:26049-26051` shares it as plain text.
- **Impact:** Importing a crafted state file starts fetching attacker URLs before the user can review, and the attacker's own digest becomes the "expected publisher digest", defeating digest verification and poisoning first-trust identity locking with a spoofed repo.
- **Fix:** Import in paused state atomically (create tasks without scheduling), cap count/size, mark imported identity/digest as untrusted (require re-confirmation), strip query strings on export or warn clearly.

---

## Medium

### M1. Package→repo link saved before verification; identity inherited by filename
- `MainActivity.java:9609-9619` saves `saveLink(archive.packageName, fullName)` on download completion, before scan/install. A mismatched/malicious APK claiming another package poisons future update/identity decisions; `identityCandidate` (`MainActivity.java:9765-9772`) later trusts the link. Separately, `MainActivity.java:9736-9760` matches a download task by exact path **or mere filename** (first match wins) and inherits its repo/source/expected digest — a local APK sharing a filename with an old task inherits the wrong publisher identity. Installed-backup import also calls `saveLink` before user confirmation (`MainActivity.java:23961-23965`).
- **Fix:** Save links only after successful verified install; bind identity to the task object/digest, never to filename.

### M2. Split install auto-trusts first-seen publisher; no AV/permission gate
- `MainActivity.java:27529-27551`: on `FIRST_TRUST` the identity lock is saved immediately without the explicit confirmation dialog used in the normal path; no AV gate or new-dangerous-permission warning runs for splits. Signer-rotation handling is inconsistent (`27524-27528` permits valid rotation vs installed app, `27538-27542` then blocks lock mismatch even for valid rotation).
- **Fix:** Route splits through the same confirmation + warnings as single APKs.

### M3. Unbounded copies/imports → storage/memory exhaustion
- `MainActivity.java:27325-27344` (`proCopyUri`): copies picked URI with no size cap, provider display-name basename, overwrites existing file in external `pro/`, follows symlinks. `MainActivity.java:27365-27367`: Obtainium import then `Files.readAllBytes` unbounded. `Store.java:477-570` backup import: unbounded lists/maps/prefs (2 MB file cap at `MainActivity.java:15818-15821` helps, but entry counts/values unvalidated). `DownloadManager.java:1687-1760` persisted tasks/segments unbounded; import enqueues+persist per item (O(n²)). Assistant media: size limit trusts provider-reported size (`MainActivity.java:20564-20577`, `-1` bypasses), decode sampling can still produce huge bitmaps for panoramas, video frame decoded full-res (`20591-20633`).
- **Fix:** Hard caps on bytes, entries, and decoded pixels everywhere a file/URI/JSON enters.

### M4. Deep-link regex unanchored; auto-opens repo; exported extras
- Manifest allows browsable `https://github.com` VIEW with no path restriction (`AndroidManifest.xml:52-57`). `MainActivity.java:26417-26439` regex `github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)` is unanchored — shared text/lookalike hosts containing the substring match; segments may be `.`/`..`; result auto-opens via `openRepo` without confirmation. Any app can also send `open_tab`/`shortcut` extras (`MainActivity.java:18834-18853`). Legal/region gates do hold deep links (`10363-10368`, `18836`) — good. Check guest-PIN interaction: shortcut handling should not bypass `requirePin` screens.
- **Fix:** Anchor to parsed URI host/path, validate owner/repo charset strictly (no dot segments), confirm before opening from SEND text.

### M5. Provider serves any file in external downloads, always as APK
- `ApkProvider.java:29-56` path/canonical/read-only checks are good, exported=false + grantUriPermissions correct (`AndroidManifest.xml:84-88`). But the directory is external-files `downloads/`, any regular file there can be served to a grant holder, no `.apk` restriction, `getType` always returns APK MIME (`ApkProvider.java:60-62`), and there is TOCTOU between provider open and installer read.
- **Fix:** Internal private dir, `.apk`-only, unique per-install names (see H1).

### M6. Download integrity/resume gaps
- Redirect policy is rebased to `finalUrl` for segment requests (`DownloadManager.java:1159-1160`), losing the original host constraint. Resume can splice same-size changed content when ETag/Last-Modified are absent (no `If-Range`). Digest is optional — GitLab/Codeberg/F-Droid may provide none, so the computed hash proves identity, not publisher authenticity (acknowledged `DownloadManager.java:1516-1518`). `setLength(total)` preallocation (`1012-1037`) with no free-space check or aggregate quota; queue unbounded, each item up to the 2 GiB cap, completed files never expire. Pre-existing destination/`.part` of correct length can be accepted without revalidation when no digest (`773-786`, `1465-1518`). Persisted `partPath`/`destFilePath`/`destDirPath`/`treeUri` trusted on load (`1687-1755`) — tampered prefs could aim truncate/delete/move at arbitrary paths within app permissions. Final move silently overwrites (`1653-1683`), copy fallback follows symlinks; SAF/internal copy after hashing is not rehashed (`1529-1566`). HTTP error strings embed the full URL and are persisted in task error (`173-180`) — signed URLs leak into prefs/UI/diagnostics. Filename sanitisation (`1853-1885`) ignores Unicode bidi/homoglyph spoofing and `.part` collisions.
- **Fix:** Pin redirect chain to original policy, `If-Range`, quota + free-space check, rehash after every copy/move, redact query strings in errors, validate persisted paths under app dirs.

### M7. F-Droid stale cache + unsigned index path
- `FdroidApi.java:216-222`, `276-282`: on fetch failure, cache is served stale with **no maximum age** (TTL 12 h/24 h only gates refresh) — an old vulnerable version can be presented/installed indefinitely. `ExtraTools.java:1222-1261` fetches unsigned `index-v1.json` (not the signed index jar), auto-follows redirects, gzip parse has no total compressed/decompressed cap or total time cap; `apkName` from the index flows to `MainActivity.java:28931-28965` (verify traversal/query handling there). `officialIconUrl` (`FdroidApi.java:99-108`) rewrites any URL containing `/fdroid/repo/` to f-droid.org but may keep traversal segments.
- **Fix:** Cap stale age for install decisions, verify signed index or pin hashes, bound decompression.

### M8. ExtraTools network helpers
- `ExtraTools.java:1147-1188` (`speedTest(url, maxBytes)`): arbitrary URL, auto-redirects, no HTTPS/host/private check (verify all callers pass only the default Cloudflare URL); error message includes exception text (may contain URL). F-Droid index issue in M7.

### M9. Image decoding memory exhaustion
- `ImageLoader.java:346-356` 4 MB compressed cap (checked after chunk write, still bounded), but sample size capped at 16 (`384-418`) — a highly-compressed huge-dimension image can decode to a very large bitmap. Memory cache is count-based (90 bitmaps, `33`, `71-77`), not byte-based. `failures` map never trimmed. Disk cache write non-atomic, follows existing file/symlink in cache dir (key itself is SHA-256(URL) — good).

### M10. Encrypted-backup crypto parameters
- `ExtraTools.java:685-830`: AES-GCM, random 16-byte salt/12-byte IV — good skeleton. But PBKDF2-HMAC-SHA256 at 310k iterations is below current OWASP-style 600k guidance; decrypt accepts iterations as low as 1, salt length 1, arbitrary IV length, unknown algo ID treated as SHA1 (`742-779`); header not authenticated as GCM AAD; no max blob size in `decryptString`; key/plaintext copies not wiped. Verify minimum password strength at the caller (`MainActivity.java:29212-29244`). Plain backup export is unencrypted JSON, and the encrypted variant wraps the same export, so H3 applies after decryption too.

### M11. PIN / developer-code weaknesses
- 6-digit minimum PIN, PBKDF2 120k (`MainActivity.java:23183-23201`, set at `11524-11545`, `23376-23388`): if the hash is ever extracted, 10⁶ × 120k is GPU-feasible. Lockout is 5 tries/60 s (`23237-23250`), shared between guest and developer code, based on wall clock (set clock forward to bypass), counters persisted with async `apply()`. `pinMatches` (`23203-23235`) accepts unbounded stored iteration counts (tampered-hash DoS), algorithm not recorded in format (SHA256 on API 26+ vs SHA1 below — hash created on one side may not verify on the other; same flaw in `OwnerRecovery` hash). Legacy-hash upgrade at `23215` always writes `guest_pin_hash` even when verifying the *developer* code — a legacy dev hash would overwrite the guest PIN hash with the dev PIN. `pinHash` failure returns `""` and callers store it, silently clearing the credential. `guestUnlocked` never re-locks on pause/timeout and is shared: unlocking guest mode also satisfies developer enable (`11553`), device-credential unlock sets it too (`2337`, `10213`). PIN dialog (`23334-23351`) is not FLAG_SECURE and doesn't disable autofill.
- **Fix:** Longer passphrase option / higher iterations with recorded algo, monotonic-clock lockout with `commit()`, separate unlock flags with timeout, fail-closed on hash error.

### M12. SecretStore residual risks
- Positives: AES-256-GCM, Android Keystore, randomized encryption required, AAD binds ciphertext to key name, separate backup-excluded prefs, API 21–22 memory-only with no plaintext fallback, legacy migration only after encrypted write succeeds. Issues: key is not user-authentication-bound and no StrongBox/unlocked-device requirement — the app process can decrypt the token while the device is locked if background work runs. Legacy no-AAD ciphertext fallback on decrypt permits ciphertext swapping between secret keys until rewritten (if prefs are tampered). Encrypt/decrypt retry after key invalidation **deletes the shared Keystore key**, rendering all other stored secrets undecryptable (availability). IV length not stored; decrypt assumes 12 bytes (fragile format). Static in-memory secrets take precedence — verify every logout/account-switch path clears *all* secrets, not just token/device code (`Store.java:700-720` clears token/username/pending + caches; AI/VT keys, channel drafts, identity locks, assistant memory are device-local by design — confirm that's intended).
- **Fix:** Versioned ciphertext format with IV length + AAD always; per-secret keys or non-destructive invalidation handling; consider `setUserAuthenticationRequired` for the token key with a background-work fallback design.

### M13. OAuth scope breadth; verification URI handling
- `GitHubApi.java:709-718`: default `read:user` — good. Write elevation `read:user user:follow public_repo notifications gist`; profile elevation `public_repo user notifications gist`. Classic `user` and `public_repo`/`gist` are broad; a leaked token at write scope can publish/star/follow/gist as the user. Device-code `verification_uri` from the server is accepted unvalidated in `GitHubApi.java:724-725`; one caller checks `https://github.com/` prefix (`MainActivity.java:12447-12450`), another hardcodes — verify all callers before opening. Pending device code is encrypted via SecretStore; user code/expiry/client ID in sensitive prefs (`Store.java:984-1044`) — good. Built-in OAuth client ID (`Store.java:967-973`) is a public identifier, not a secret.
- **Fix:** Narrow scopes (drop `gist`/`notifications` if unused), validate verification URI host exactly.

### M14. MoreSources path construction / asset trust
- `MoreSources.java:213-215`, `249-251`: Codeberg/GitHub `fullName` concatenated into API paths without segment encoding — crafted project data containing `../` can alter the API path on the same host (GitLab encodes correctly, `175-176`). Asset URLs accepted on `https://` prefix only (`198`, `233`, `269`) feeding H4. `htmlUrl` from API not consistently validated before open. `parseUserLink` (`293-340`) checks exact host but ignores userinfo/port in pasted links (normalises them away) and its regex allows `..` segments. Positives: exact-host API GETs, no redirects, 1 MB bound, timeouts (`62-106`); VirusTotal key only via fixed VT URL (`409-417`), hash-only lookup.

### M15. IntelNet private-host checks incomplete
- `IntelNet.java:750-801` covers common IPv4 private ranges, localhost/.local, userinfo, port. Misses IPv4-mapped IPv6 (`::ffff:127.0.0.1`), expanded loopback forms, non-decimal IPv4 forms if the resolver accepts them, and DNS rebinding (acknowledged in comment `32-34`). `safeHttpsGet`/`mirrorProbe` fetch/probe arbitrary public HTTPS URLs — verify consent at callers (`MainActivity.java:31275`, `31987`). Positive: provenance token only to exact `api.github.com`, no redirects (`482-603`, `650-706`).

### M16. Install policy gaps
- `SecurityPolicyEngine.java:36-39`: strict default rejects debuggable/testOnly and requires package/signer/digest/known target SDK, but `minimumTargetSdk=0` — ancient-target apps with legacy cleartext/exported defaults pass with warnings only (`87-90`). No explicit downgrade/versionCode check in the gate (Android normally blocks downgrade; rescue/rollback path intentionally offers old versions, `MainActivity.java:26089-26123`, and its `app.fileName` is joined to downloads without traversal check, `26108-26109`). AV gate: `av_scan_mode=off` bypasses (importable, H3); serious results still offer "Install despite danger" (`10114-10116`); VirusTotal serious check tests `contains("malicious")` (`10084`) which matches even `malicious=0` (false positive, not bypass). `suspiciousStrings` (`10128-10156`) scans only first 12 dex/manifest entries, skips entries >16 MB — easily evaded. `IntelSecurity.inspectApk` fallback (`139-146`) retries with only `GET_PERMISSIONS`, yielding exported-count 0 and incomplete facts that can still pass policy. Zip entry count capped at 20,000 but entry-name length / permission-list size not capped.
- **Fix:** Minimum target SDK floor (or explicit warning + confirmation), scan-coverage honesty (fail/warn when entries skipped), complete-facts requirement.

### M17. Signer comparison flaws
- `ExtraTools.java:562-591` signer-set fingerprint (sorted certs) is good, but single-signer fingerprint (`536-560`, `665-683`) uses only the first signer, so `sameSigner` (`594-598`) doesn't compare full multi-signer sets. `sameSignatureSet` (`646-656`) allows duplicate matching — `[X,X]` vs `[X,Y]` passes. `sameSignerOrValidRotation` (`611-644`) is the better implementation; use it everywhere. (Android/PackageInstaller remains final authority, but the precheck is what the UI promises.)

### M18. Session installs (split / "Shizuku")
- Positives: stream-while-rehashing, compared against verified hash (`MainActivity.java:27556-27603`, `33900-33958`). Issues: `verifiedInstallHashes` keyed only by absolute path, never expires/cleared — concurrent same-path installs can race. Session params don't set package name/install reason/require-user-action. Callback `PendingIntent` is mutable on API 31+ and targets exported `MainActivity` (`33941-33949`) — verify status-extra handling can't be steered into shortcut/deep-link handling via fill-in extras. Split path doesn't check `canRequestPackageInstalls` first. The "Shizuku" path doesn't use the Shizuku API at all — it's a normal PackageInstaller session when the Shizuku package exists; misleading assurance, not privilege escalation.

### M19. Forced update / channel / notifications trust the user-editable repo
- `appRepo()` (`MainActivity.java:1872-1879`) and `DevNotifications.officialRepo` (`DevNotifications.java:49-58`) derive from editable `self_update_repo` (default official, `Store.java:924-930`), **not** the pinned `OFFICIAL_REPO`/`OFFICIAL_OWNER` (`MainActivity.java:1884-1885`) that correctly protect developer registration. Whoever owns the configured repo can force-update-lock the app (versionCode parsed from release body first match, `7356-7373`; asset = first name match else largest, `7375-7389`; no escape except recheck against same repo, `7613-7644`), push developer notifications (`DevNotifications.java:94-151`, owner-of-configured-repo check only), and feed the "official channel". Install gate signer check prevents installing a differently-signed self-update, so impact is lockout/phishing-content, not code exec — but the blue-tick "official" framing overstates trust when the repo setting is changed. `self_update_repo` is sensitive/denylisted for backup — good.
- **Fix:** Pin forced-update/channel/notifications to `OFFICIAL_REPO`, or clearly rebrand as "configured repository" with a warning when it differs.

### M20. External-AI data flow vs preview
- Consent flow exists (`MainActivity.java:19299-19326`, per-send default on) and free providers are exact-host (`21901-21953`, `22069-22084`), key only in Authorization header, redirects off, response capped 500 KB. Gaps: (a) own-endpoint host policy (`22073-22078`) misses 100.64/10, most IPv6 forms, and DNS rebinding; the user's AI key is sent to whatever endpoint is configured (by design, but `ai_endpoint` must stay denylisted — it is). (b) Media-to-own-AI (`20725-20760+`) checks only `https://` prefix — no host/private/userinfo/port policy — while sending image + key. (c) Preview (`18911-18934`) understates non-private mode: system prompt also includes taste memory, pending-update count, recently suggested apps (`21977-22013`), and synthesis may add web/GitHub data; scrubber (`18893-18909`) is regex-based (Bearer/GitHub/`sk-`/JWT/email/phone/card/long-token) and will miss names, addresses, repo names, and split/obfuscated secrets. (d) Channel translation sends post text to the free-AI chain — consent-gated, but ensure the consent text names the actual providers.
- **Fix:** Reuse one endpoint policy everywhere, make preview enumerate exactly what is sent, treat scrubbing as best-effort in UI copy.

### M21. Crash/bug reports
- Stack trace written plaintext to internal `last_crash.txt` (`MainActivity.java:1774-1801`, backup-excluded — good); exception messages may embed URLs/paths/repo names. Share path scrubs (`1834-1835`), but `openBugIssue` (`1844-1863`) puts the scrubbed report in a GitHub issue **URL query** (browser history/logs exposure) and truncates the encoded body at 6000 chars, potentially splitting percent-encoding. Verify crash-file retention/deletion after send.
- **Fix:** POST via API when signed in; otherwise clipboard/share sheet instead of URL query.

### M22. GitHub APK download helper
- `GitHubApi.java:840-930`: known-host initial URL, manual redirects ≤6, token only to `api.github.com`, size cap — good. But predictable `.part` path with symlink-following `FileOutputStream`, deletes destination before rename (race/TOCTOU), no digest check inside the helper (caller/gate must enforce). Verify whether it's live or dead code; delete if dead.

---

## Low / hardening

- **Manifest** (`AndroidManifest.xml`): `debuggable=false`, `testOnly=false`, cleartext off, network security config system-CAs-only, no pinning (acceptable; consider pinning `api.github.com` if threat model includes CA compromise). Permissions are mostly justified; `QUERY_ALL_PACKAGES` (14) + `PACKAGE_USAGE_STATS` (17) are sensitive — ensure Play-policy/privacy copy matches actual use, and installed-app inventory never leaves the device. `targetSdkVersion=34` (9) is behind current; `minSdkVersion=21` keeps old TLS/Keystore behaviour in scope. Widget receiver exported for `APPWIDGET_UPDATE` (63-72) — handler only reads badge/language prefs and schedules jobs (`UpdatesWidgetProvider.java:14-44`), PendingIntent immutable — fine. `AppJobs` exported with `BIND_JOB_SERVICE` (79-82) — correct. `DownloadService` not exported (74-77) — correct.
- **Logging:** No direct token/secret logging found. Many `Log.w(TAG, …, throwable)` calls; risk is indirect via exception messages (signed URLs, paths). Repo names logged at `MainActivity.java:7691` and `AppJobs.java:312`; offline-action type at `AppJobs.java:224`. `SecretStore` logs are generic. Consider stripping throwables in release or redacting URLs in messages (see M6).
- **Secrets in repo:** No hardcoded credentials/API keys/private keys found by pattern scan (GitHub tokens, `sk-`, AWS keys, PEM blocks, Bearer literals). OAuth client ID is public. `debug.keystore` exists in the tree (gitignored via `.gitignore`, standard debug password in `build.sh:175-189`) — ensure source zips shared for support exclude it. Release signing in `build.sh:148-173` is good: out-of-tree keystore enforced, passwords via 0600 temp files, never on command line.
- **Recovery code handling:** Code entropy is strong (~158 bits, `OwnerRecovery.java:57-112`), published-hash fetch correctly requires owner-authored issue (`MainActivity.java:2165-2181`). But: PBKDF2 algo not recorded (cross-SDK verify failure, see M11), verifier accepts iterations down to 10,000 and unvalidated salt/expected lengths (downgrade if published hash is replaced), recovery code can be copied/shared (`2038-2073`, clipboard marked sensitive on API 33+ — good, still clipboard exposure), lockout is wall-clock based (`1985-1998`). Key-file read truncates silently at 4 MB instead of failing (`2229-2234`); zip scan bounded (20 entries/2 MB) — good.
- **Store/cache:** Disk repo cache filename is SHA-256(key), read capped 2 MB (`Store.java:332-365`), write uncapped/non-atomic; verify cache keys never embed token/private data and private-repo cache is cleared on logout (`clearAccountScopedCache`, `Store.java:709-720`). Imported repo strings are not format-validated before later URL construction (see M14). ETag cache key includes truncated SHA-256(token) (`GitHubApi.java:160-171`) — in-memory; verify size bound.
- **GitHub API paths:** Generic request restricts full URLs to `api.github.com` (`GitHubApi.java:1069-1195`); path resolution should still be checked for backslash/control/encoded-traversal edge cases. Upload restricted to `uploads.github.com` (`1797-1889`) — good.
- **Background work:** `AppJobs.runAll` respects legal/region gates (`AppJobs.java:109-162`) — good. Offline queue executes queued star/follow with the stored token (`200-232`); `offline_actions_json` is backup-blocked, but `pro_sync_online` is importable (H3). Source-refresh probes are exact-host, no token (`170-198`) — good.

## Positive controls (keep)

- Cleartext disabled in manifest + network security config; system trust anchors only; no trust-manager/hostname-verifier bypasses anywhere.
- Token handling: exact HTTPS host allowlist (`api.github.com`/`uploads.github.com`), Authorization header only, manual redirects re-checked per hop, token never in URL, never sent to F-Droid/GitLab/Codeberg/custom sources.
- OAuth device flow: exact `github.com` host, no redirects, pending device code encrypted, read-only scope by default with separate write/profile opt-ins.
- SecretStore: Keystore AES-256-GCM + AAD, no plaintext fallback, backup-excluded, memory-only on API 21–22.
- Sensitive-prefs split + backup exclusions for secrets/downloads/sensitive/crash; identity locks and consent keys denylisted.
- Install gate fail-closed on exception, installed-signer mismatch hard-blocked, expected digest enforced when present, identity first-trust confirmation in strict mode, re-verification before proceed; session installs rehash while streaming.
- Download size caps, segment range validation, ETag change detection, final SHA-256.
- No WebView/JavaScript bridge, no `Runtime.exec`/`ProcessBuilder`, no dynamic code loading (those strings exist only as scanner markers, `MainActivity.java:10130-10132`); no `http://` endpoints in code.
- Developer registration requires live GitHub `/user` verification against pinned owner (`MainActivity.java:1914-1949`), stored username never trusted; recovery-hash fetch requires owner-authored issue.
- Assistant media: EXIF stripped by re-encode, explicit send confirmation, free AI never receives photos.
- Release build: out-of-tree keystore enforced, passwords via 0600 files.

## Residual risks / not verified

- No runtime/device testing: provider/installer interaction (H1/H2), Keystore behaviour across OEMs, PackageInstaller session callbacks, and deep-link routing should be confirmed on a Galaxy A05s-class device.
- Server-side behaviour of free-AI providers, GitLab/Codeberg asset redirects, and F-Droid index signing was assessed from client code only.
- Whether `GitHubApi` APK-download helper (M22) and `ExtraTools.speedTest` arbitrary-URL parameter (M8) have live callers should be confirmed by the maintainer.
- Third-party APK safety itself is out of scope: the gate checks identity/integrity/policy, not behaviour of correctly-signed apps.
