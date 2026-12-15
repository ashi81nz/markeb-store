#!/usr/bin/env python3
"""Small source-level regression checks for the security hardening patch.
Not a substitute for Android build, device tests, or a full security audit.
"""
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent

def read(path):
    return (ROOT / path).read_text(encoding="utf-8")

def check(name, condition):
    print(("PASS" if condition else "FAIL") + " - " + name)
    if not condition:
        raise SystemExit(1)

for xml in [ROOT / "AndroidManifest.xml", * (ROOT / "res").rglob("*.xml")]:
    ET.parse(xml)
print("PASS - XML files parse")
manifest = read("AndroidManifest.xml")
build = read("build.sh")
secrets = read("src/com/markeb/store/SecretStore.java")
downloads = read("src/com/markeb/store/DownloadManager.java")
github_api = read("src/com/markeb/store/GitHubApi.java")
extra_tools = read("src/com/markeb/store/ExtraTools.java")
main_activity = read("src/com/markeb/store/MainActivity.java")
wow = read("src/com/markeb/store/WowSecurity.java")
fdroid = read("src/com/markeb/store/FdroidApi.java")
iran_vpn = read("src/com/markeb/store/IranVpn.java")
smart = read("src/com/markeb/store/SmartCollections.java")
backup_rules = read("res/xml/backup_rules.xml") + read("res/xml/data_extraction_rules.xml")
checks = [
    ("No third-party QR service", "api.qrserver.com" not in main_activity),
    ("GPL-3.0 licence and notices present", (ROOT / "LICENSE").exists() and read("LICENSE").lstrip().startswith("GNU GENERAL PUBLIC LICENSE") and "Version 3, 29 June 2007" in read("LICENSE") and "GNU GENERAL PUBLIC LICENSE" in read("LICENSE.md") and "Version 3, 29 June 2007" in read("LICENSE.md") and "Copyright (C) 2026 ASHKAN" in read("LICENSE.md") and "GPL-3.0" in read("README.md") and (ROOT / "NOTICE.md").exists()),
    ("Gitignore covers edition build and keystores", ".edition-build/" in read(".gitignore") and "*.keystore" in read(".gitignore")),
    ("Acceptance auto-send disclosed in SECURITY", "automatically sent to the developer" in read("SECURITY.md")),
    ("Offline model mirror is known host", "https://hf-mirror.com" in main_activity and "https://huggingface.co" in main_activity),
    ("Offline model SHA-256 pinned", "34c03032b8697e0f2be00a51fc87309cddf284ed03b670ef51b656f0560b291f" in main_activity),
    ("Region setting present", "openRegionPicker" in main_activity and "regionPrefersMirror" in main_activity),
    # Deliberate policy: settings/favourites may back up; only the secrets
    # file (and download state) is excluded. Blanket allowBackup=false was
    # reviewed and rejected because it loses user data on device change.
    ("Secrets excluded from backup", "github_store_secrets" in backup_rules),
    ("Release keystore required in RELEASE mode", "RELEASE_KEYSTORE:?Set RELEASE_KEYSTORE" in build),
    ("Release keystore kept out of tree", "outside the source tree" in build),
    ("Static process-wide memory secrets", "private static final Map<String, String> memoryOnly" in secrets),
    ("No re-encrypt on every read", "lastDecryptWasLegacy" in secrets),
    ("API 21-22 secrets memory-only", "memoryOnly.put(key, value)" in secrets and "Build.VERSION.SDK_INT < 23" in secrets),
    ("API 23 Keystore code isolated", "private static final class Api23KeyStore" in secrets),
    ("Download hash failure is fatal", "Unable to calculate SHA-256; refusing to finalize download" in downloads),
    ("Release digest format validated", 'expected.matches("[0-9a-f]{64}")' in downloads),
    ("Digest comparison uses constant-time API", "MessageDigest.isEqual" in downloads),
    ("OAuth default scope read-only, write opt-in", ': "read:user";' in github_api and 'read:user user:follow public_repo notifications gist' in github_api),
    ("OAuth profile-write scope is opt-in", 'profileWrite\n                ? "public_repo user notifications gist"' in github_api),
    ("Signing rotation history is checked", "getSigningCertificateHistory()" in extra_tools),
    ("Installer uses rotation-aware signer check", main_activity.count("sameSignerOrValidRotation(") >= 2),
    ("Runtime network matrix is clearly marked unrun", "NOT RUN" in read("NETWORK_RUNTIME_VALIDATION.md")),
    ("Strict install policy is integrated", "SecurityPolicyEngine.evaluate(" in main_activity),
    ("Install policy fails closed", "verification fails closed" in read("src/com/markeb/store/SecurityPolicyEngine.java")),
    ("Wow destination log is host-only", "getHost()" in wow and "wow_dest_log" in wow),
    ("Wow sharing is scrubbed", "WowSecurity.scrubShare(body)" in main_activity),
    ("Wow lockdown restores previous settings", "wow_prev_ai_mode" in main_activity),
    ("Manifest components fully-qualified (dev edition crash guard)", all(f'android:name="com.markeb.store.{c}"' in manifest for c in ["MainActivity","UpdatesWidgetProvider","DownloadService","AppJobs","ApkProvider"]) and 'android:name=".' not in manifest),
    ("Device login screenshot allowed while pending", "hasPendingDeviceUi" in main_activity and "account_login_screen" in main_activity),
    ("Device login diagnostics + fresh code", "deviceDetailText" in main_activity and "cancelDeviceFlowForFreshCode" in main_activity and "checkDeviceNow" in main_activity),
    ("Device code storage verified", "getPendingDeviceCode().equals" in read("src/com/markeb/store/Store.java")),
    ("Search sort chips single parent (v55 crash fix)", "sortRow.addView(sortStars)" not in main_activity and "toolsRow.addView(sortStars)" in main_activity),
    ("Assistant composer full width fixed icons", "tidy chat composer" in main_activity and "dp(48), dp(48)" in main_activity),
    ("Channel telegram top/bottom bars", "Telegram-channel top bar" in main_activity and "Pinned Message" in main_activity and "Invite Link" in main_activity),
    ("Manifest/build version metadata matches", 'android:versionCode="67"' in manifest and '--version-code 67' in build),
    ("Third patched source segment persisted", '"patched"' in main_activity and "patchedSource()" in main_activity and "Patched & more" in main_activity),
    ("Settings magnifier search fa/en", "openSettingsSearch" in main_activity and "settingsSearchHeader" in main_activity and "Block screenshots on sensitive sections" in main_activity),
    ("Patched tab screens scrollable (v57 stuck-page fix)", main_activity.count("return scrollWith(col);") >= 11 and "bare column was" in main_activity),
    ("Patched section loads GitHub+GitLab+Codeberg", "buildPatchedSectionScreen" in main_activity and "searchRepositories(q" in main_activity),
    ("Orion non-duplicate additions", "variant_lock" in main_activity and "Shizuku apps" in main_activity and "Magisk modules" in main_activity and "Ignore this version" in main_activity),
    ("First-run region gate after legal gate", "regionGateRequired()" in main_activity and "showRegionGate();" in main_activity and main_activity.index("showLegalGate();") < main_activity.index("showRegionGate();")),
    ("Region gate mandatory no skip", "regionGateSelection = code;" in main_activity and "First choose a country (or Global)" in main_activity and "if (regionGateActive) { finish(); return; }" in main_activity),
    ("Region gate detected suggestion + full country list", "detectedRegionCode()" in main_activity and "Locale.getISOCountries()" in main_activity and "Detected from your phone: " in main_activity),
    ("Region gate durable + existing users migrated", "completeRegionGate" in read("src/com/markeb/store/Store.java") and "markRegionGateDoneForExistingRegion" in main_activity and "region_gate_done_v53" in read("src/com/markeb/store/Store.java")),
    ("Region gate blocks deep links and jobs", "legalGateActive || regionGateActive" in main_activity and "regionGateSatisfied()" in read("src/com/markeb/store/AppJobs.java")),
    ("Backup cannot forge region gate", "region_gate_done_v53" in read("src/com/markeb/store/Store.java").split("boolean isSensitivePrefKey")[1]),
    ("Channel smart translation present", "channelTranslatePost" in main_activity and "channel_auto_translate" in main_activity and "channelTargetLang()" in main_activity),
    ("Channel translation consent public text only", "channelAskTranslateConsent" in main_activity and "channel_translate_consent" in main_activity and "No personal data, account data or region is sent" in main_activity),
    ("Channel translation cache + original toggle", "channel_translation_cache" in main_activity and "channelShowOriginal" in main_activity and "Show original" in main_activity),
    ("Channel translation offline fallback", "Translation unavailable; original shown." in main_activity and "isDeviceOnline()" in main_activity),
    ("Channel AI translation private-only", "askFreeAi(prompt, true)" in main_activity and "privateOnly" in main_activity),
    ("More sources GitLab/Codeberg exact hosts", "gitlab.com" in read("src/com/markeb/store/MoreSources.java") and "codeberg.org" in read("src/com/markeb/store/MoreSources.java") and "openMoreSources" in main_activity),
    ("More sources user-added labelled, no pirated catalog", "userAdded" in read("src/com/markeb/store/MoreSources.java") and "no bundled pirated premium" in main_activity),
    ("More sources arch suggestion", "archScore" in read("src/com/markeb/store/MoreSources.java") and "recommended for your phone" in main_activity),
    ("VirusTotal user key hash only", "virusTotalHash" in read("src/com/markeb/store/MoreSources.java") and "getVirusTotalKey" in main_activity),
    ("Shizuku detection present", "moe.shizuku.privileged.api" in main_activity and "shizukuSessionInstall" in main_activity),
    ("Official channel present", "openChannel()" in main_activity and "channel_joined" in main_activity),
    ("Channel posts owner-only announcements", "owner.equalsIgnoreCase(issue.userLogin)" in main_activity),
    ("Channel posting developer-only scrubbed", "sendChannelPost" in main_activity and "WowSecurity.scrubShare" in main_activity),
    ("Channel honest sample", "welcome-sample" in main_activity),
    ("First-run legal gate before main UI", "if (!legalGateAccepted())" in main_activity and "showLegalGate();" in main_activity),
    ("Legal gate language picker present", "gateLanguages" in main_activity and "Choose your language" in main_activity),
    ("Legal gate language persists and re-renders", "store.setLanguage(code);" in main_activity and "showLegalGate();" in main_activity),
    ("Legal gate fallback honest for untranslated text", "complete translation is not available yet" in main_activity),
    ("Legal gate needs acceptance + captcha", "acceptBox.isChecked() && gateRobotChecked" in main_activity),
    ("Legal gate captcha on-device", "makeCaptchaBitmap" in main_activity and "gateCaptchaLockedUntil" in main_activity),
    ("Offline AI engine present", "OfflineAi.answer" in main_activity),
    ("Offline AI centre honest", "openOfflineAiCentre" in main_activity),
    ("Legal gate Back exits, never enters", "if (legalGateActive) { finish(); return; }" in main_activity),
    ("Legal gate blocks deep links", "forcedUpdateActive || legalGateActive" in main_activity),
    ("Legal acceptance committed durably", ".commit()" in read("src/com/markeb/store/Store.java") and "acceptLegalGate" in read("src/com/markeb/store/Store.java")),
    ("Backup cannot forge legal acceptance", "legal_gate_accepted_version" in read("src/com/markeb/store/Store.java")),
    ("Acceptance record is hashed and local", "legal_gate_record_hash" in read("src/com/markeb/store/Store.java") and "verifyLegalGateRecord" in read("src/com/markeb/store/Store.java")),
    ("Acceptance record viewable/exportable", "legalGateRecordCard" in main_activity and "Export acceptance record" in main_activity),
    ("Acceptance record auto-sends, disclosed in detailed text", "maybeAutoSendAcceptanceRecord" in main_activity and "sent to the developer as proof of acceptance" in main_activity),
    ("Developer inbox lists acceptance records", "terms-acceptance" in main_activity),
    ("Pending record retries on sign-in/open", main_activity.count("maybeAutoSendAcceptanceRecord();") >= 3 and "legal_gate_record_last_attempt" in main_activity),
    ("Background jobs blocked before acceptance", "legalGateAcceptedVersion() < 2" in read("src/com/markeb/store/AppJobs.java")),
    ("Forced update cannot be dismissed with Back", "if (forcedUpdateActive) return;" in main_activity),
    ("Forced update installs through install gate", "installApk(f);" in main_activity),
    ("Forced update asset must be HTTPS", 'asset.downloadUrl.startsWith("https://")' in main_activity),
    ("Bug report preview before send", "Exact report preview" in main_activity),
    ("Bug report scrubbed before send", "WowSecurity.scrubShare(" in main_activity and "sendBugReportToDeveloper(" in main_activity),
    ("Developer inbox is gated", "isDeveloper()" in main_activity and "openDeveloperBugInbox" in main_activity),
    ("No publishing/signing section in About", "Publishing & signing" not in main_activity),
    ("Developer label, not creator", "Developer: ASHKAN" in main_activity and "Creator: ASHKAN" not in main_activity),
    ("Material 3 Expressive design present", '"expressive", "Material 3 Expressive"' in main_activity),
    ("Assistant settings grouped with reset", "resetAssistantSection" in main_activity and "openAssistantSettings" in main_activity),
    ("Web search exact DuckDuckGo hosts only", 'host.equals("api.duckduckgo.com")' in main_activity and "setInstanceFollowRedirects(false)" in main_activity),
    ("Assistant media metadata stripped by re-encode", "CompressFormat.JPEG" in main_activity and "handleAssistantMediaPick" in main_activity),
    ("Assistant media consent before external send", "What should I do with this media?" in main_activity),
    ("App photo intent uses real repo images", "assistantMediaIntent" in main_activity and "extractScreenshotUrls" in main_activity),
    ("Backup import blocks sensitive keys", "isSensitivePrefKey" in read("src/com/markeb/store/Store.java")),
    ("Local mode web search zero-send", 'if (!assistantNetworkAllowed()) return "";' in main_activity),
    ("Forced update needs explicit versionCode", "never force" in main_activity),
    ("Media toggles in assistant settings", "ai_media_send" in main_activity and "ai_media_receive" in main_activity),
    ("Ticket settings row present", "Online chat / Ticket to the developer" in main_activity and "openSupportTickets()" in main_activity),
    ("Ticket is public GitHub issue, honest", "support-ticket" in main_activity and "not private instant chat" in main_activity),
    ("Ticket preview and scrub before send", "Exact ticket preview" in main_activity and "sendTicketToDeveloper(" in main_activity),
    ("Ticket reply preview and scrub", "Exact reply preview" in main_activity and "createIssueComment(repo," in main_activity),
    ("Ticket rate/spam guard fail-closed", "ticketRateGuardOk" in main_activity and "Anti-spam" in main_activity),
    ("Developer inbox hard-gated", "Developer inbox only for the repository owner" in main_activity),
    ("Ticket has no attachments", "Tickets have no attachments" in main_activity),
    ("Assistant ticket intent", "support ticket" in main_activity and "contact developer" in main_activity),
    ("Ticket screens always FLAG_SECURE", "ticket_secure_screen" in main_activity and "applyScreenSecureFlag" in main_activity),
    ("Sensitive screens always FLAG_SECURE", main_activity.count("ticketSecureScreen(") >= 20),
    ("F-Droid source toggle persists", '"store_source"' in main_activity and "sourceToggleView()" in main_activity),
    ("F-Droid exact HTTPS hosts only", 'host.equals("f-droid.org")' in fdroid and 'host.equals("search.f-droid.org")' in fdroid and "setInstanceFollowRedirects(false)" in fdroid),
    ("F-Droid no token sent", "Authorization" not in fdroid and "no token" in fdroid.lower()),
    ("F-Droid bounded parsing", "MAX_SEARCH_BYTES" in fdroid and "response too large" in fdroid),
    ("F-Droid cache-first offline", "SEARCH_TTL_MS" in fdroid and "allowStale" in fdroid),
    ("F-Droid install uses security gate", "scanThenInstall(task.destFile" in main_activity and "https://f-droid.org/repo/" in main_activity),
    ("F-Droid assistant intent", "F-Droid section" in main_activity),
    ("Iran VPN section Iran-region only", "IranVpn.isIranRegion(store)" in main_activity and "iranVpnHomeCard" in main_activity),
    ("Iran VPN daily cache-first refresh", "TTL_MS = 24L" in iran_vpn and "IranVpn.refreshDue(store)" in read("src/com/markeb/store/AppJobs.java")),
    ("Iran VPN categories and periods", all(x in main_activity for x in ("CAT_BEST", "CAT_HOT", "CAT_NEW", "CAT_DOWNLOADS", "CAT_VIEWED", "CAT_TRENDING", "CAT_FEATURES")) and "iranVpnPeriodDays" in main_activity),
    ("Iran VPN viewed is labelled estimate", "popularity estimate" in iran_vpn and "count is ever invented" in iran_vpn),
    ("Iran VPN downloads measured not invented", "downloads = -1" in iran_vpn and "downloadCount" in iran_vpn),
    ("Iran VPN AI public data only with consent", "publicSummary" in iran_vpn and "ai_consent_given" in main_activity and "confirmIranVpnAi" in main_activity),
    ("Iran VPN assistant intent", "Best VPNs for Iran" in main_activity and "openIranVpn()" in main_activity),
    ("Smart collections all six present", all(x in smart for x in ("REGION", "LIGHT", "OFFLINE", "PERSIAN", "QUICKSTART", "PRIVACY")) and "smartCollectionsHomeCard" in main_activity),
    ("Smart collections daily cache-first", "TTL_MS = 24L" in smart and "dailyBackgroundRefresh" in read("src/com/markeb/store/AppJobs.java")),
    ("Smart collections GitHub+F-Droid data", "searchRepositories" in smart and "SmartCollections.fdroidQuery" in main_activity and "FdroidApi.search" in main_activity),
    ("Smart collections honest ranking", "no count is invented" in smart and "unknown size is never treated as tiny" in main_activity),
    ("Privacy security score labelled estimate", "securityScore" in smart and "not a guarantee and not an audit" in main_activity),
    ("Offline internet-cut warning present", "Internet-cut warning" in main_activity),
    ("Region picks honest no country stats", "does not publish per-country download stats" in main_activity),
    ("Smart collections assistant intents", all(x in main_activity for x in ("Lightweight apps for weak internet", "Offline essentials", "Persian-language apps", "New-phone quick start", "Popular in your region"))),
    ("Smart collections no token to F-Droid", "no token or" in main_activity and "Authorization" not in smart),
    ("Screenshot global default off v40", 'store.getBoolPref("secure_screens", false)' in main_activity and 'store.getBoolPref("secure_screens", true)' not in main_activity),
    ("Screenshot v40 migration resets global block", "migrated_secure_screens_v40" in main_activity),
    ("Settings browsing screenshots allowed", "normal browsing: screenshots allowed (v40)" in main_activity),
    ("Assistant settings sensitive FLAG_SECURE", "sensitive: assistant settings" in main_activity),
    ("Device flow persisted encrypted", "savePendingDeviceFlow" in main_activity and "KEY_OAUTH_PENDING_CODE" in read("src/com/markeb/store/Store.java") and "secrets.put(KEY_OAUTH_PENDING_CODE" in read("src/com/markeb/store/Store.java")),
    ("Device flow resumes on return", "startDevicePolling(); } catch" in main_activity and "hasPendingDeviceFlow" in main_activity),
    ("Device flow transient errors retried", "retrying automatically" in main_activity and "slow_down" in main_activity),
    ("Developer registration owner-verified live", "verifyOfficialOwnerThen" in main_activity and "OFFICIAL_OWNER.equalsIgnoreCase(me.login.trim())" in main_activity and "api().currentUser()" in main_activity),
    ("Developer official owner not user-editable", 'OFFICIAL_REPO = "ashi81nz/markeb-store"' in main_activity and 'OFFICIAL_OWNER = "ashi81nz"' in main_activity),
    ("Developer card quiet for normal users", "App owner sign-in" in main_activity and "Normal users cannot register themselves as developer" in main_activity),
    ("Developer forgot-code owner recovery", "Forgot my code; set a new one as the owner" in main_activity),
    ("Existing developer registration migrates", "developerRegistered()" in main_activity and "developer_unlock_hash" in main_activity),
    ("Backup cannot forge developer identity", "developer_owner_verified" in read("src/com/markeb/store/Store.java")),
    ("Device flow pending error body parsed", "authorization_pending" in github_api and 'body.contains' in github_api),
    ("Dev notifications owner-only", "Only the repository owner's announcements count" in read("src/com/markeb/store/DevNotifications.java") and "isDeveloperNotification" in read("src/com/markeb/store/DevNotifications.java")),
    ("Dev notifications checked on open and periodic job", "DevNotifications.check(this, store, true)" in main_activity and "DevNotifications.check(this, store, false)" in read("src/com/markeb/store/AppJobs.java")),
    ("Dev notification Android private lockscreen", "VISIBILITY_PRIVATE" in read("src/com/markeb/store/DevNotifications.java") and "setPublicVersion" in read("src/com/markeb/store/DevNotifications.java") and "POST_NOTIFICATIONS" in read("src/com/markeb/store/DevNotifications.java")),
    ("Dev notification tap opens list", '"dev_notifications".equals(shortcut)' in main_activity and "openNotifications()" in main_activity),
    ("Dev notification compose preview scrub consent", "Exact notification preview" in main_activity and "sendDevNotification(" in main_activity and "WowSecurity.scrubShare(" in main_activity),
    ("Dev notification anti-spam rate limit", "dev_notif_last_sent" in main_activity and "at most 10 notifications per day" in main_activity),
    ("Dev notification draft local, publish needs owner sign-in", "dev_notif_draft_title" in main_activity and "Not the owner account" in main_activity),
    ("Dev stats real repo numbers", "fetchDeveloperStats" in main_activity and "apk_downloads" in main_activity and "acceptance_records" in main_activity and "channel_reactions" in main_activity),
    ("Dev stats no fake user count", "no fake user count" in main_activity and "cannot be known without a server and tracking" in main_activity),
    ("Dev stats watchers are subscribers", "subscribers_count" in github_api),
    ("Dev notif keys blocked in backup", "dev_notif_seen_ids" in read("src/com/markeb/store/Store.java")),
    ("Owner recovery code hash only stored", "developer_recovery_hash" in main_activity and "OwnerRecovery.hashCode(code)" in main_activity),
    ("Owner recovery hash in encrypted secrets", '"developer_recovery_hash".equals(key)' in read("src/com/markeb/store/Store.java")),
    ("Owner recovery publish hash only owner", "publishRecoveryHash" in main_activity and "OwnerRecovery.issueBody(hash)" in main_activity and "the code itself was not published" in main_activity),
    ("Owner recovery fresh install owner-authored hash", "[OwnerRecovery]" in main_activity and "OFFICIAL_OWNER.equalsIgnoreCase(" in main_activity and "OwnerRecovery.extractHash(issue.body)" in main_activity),
    ("Owner recovery key file pinned cert offline", "PINNED_CERT_SHA256" in read("src/com/markeb/store/OwnerRecovery.java") and "keyFileMatchesPinnedCert" in main_activity),
    ("Owner recovery no hardcoded secret", "generateCode()" in read("src/com/markeb/store/OwnerRecovery.java") and "SecureRandom" in read("src/com/markeb/store/OwnerRecovery.java")),
    ("Owner recovery rate limited", "recovery_lock_until" in main_activity and "recoveryFailed()" in main_activity),
    ("Backup cannot forge recovery", "developer_recovery_hash" in read("src/com/markeb/store/Store.java")),
    ("Developer phone-password unlock", "DEVICE_CREDENTIAL" in main_activity and "createConfirmDeviceCredentialIntent" in main_activity),
    ("Developer no fingerprint unlock", "DeveloperBiometric" not in main_activity and "No fingerprint" in main_activity),
    ("Developer code fallback remains", "promptDeveloperCode" in main_activity and "confirmDeviceCredential" in main_activity),
    ("User edition hides developer tools", "if (!Edition.DEVELOPER_EDITION) return false;" in main_activity and "if (Edition.DEVELOPER_EDITION) col.addView(developerCard());" in main_activity),
    ("Dev edition separate package", "com.markeb.store.dev" in build and "markeb-store-dev-release.apk" in build),
    ("Edition flag set at build time", "DEVELOPER_EDITION = {dev}" in build and "DEVELOPER_EDITION = false" in read("src/com/markeb/store/Edition.java")),
]
for name, condition in checks:
    check(name, condition)
check("Star trend single point no empty chart", "Only one point recorded so far" in main_activity and "dp(18), height" in main_activity)

# v58 audit hardening checks
identity_lock = read("src/com/markeb/store/IdentityLock.java")
download_security = read("src/com/markeb/store/DownloadSecurity.java")
store_src = read("src/com/markeb/store/Store.java")
secret_src = read("src/com/markeb/store/SecretStore.java")
dm_src = read("src/com/markeb/store/DownloadManager.java")
check("OAuth default read:user only", ': "read:user"' in github_api and "writeScope" in main_activity)
check("Identity lock persistent signer hard block", "SIGNER_BLOCK" in identity_lock and "publisher_identity_locks_v58" in store_src and "Publisher signer does not match" in main_activity)
check("Identity transfer reconfirm", "IDENTITY_RECONFIRM" in identity_lock and "repositoryId" in identity_lock and "ownerId" in identity_lock)
check("Bounded GitHub responses", all(x in github_api for x in ("MAX_API_RESPONSE_BYTES","MAX_README_BYTES","MAX_OAUTH_RESPONSE_BYTES","MAX_RESPONSE_ITEMS")))
check("Download cap setting enforced", "dl_max_mb" in main_activity and "enforceSizeCap" in dm_src)
check("Redirect host allowlist", "isAllowedRedirect" in download_security and "release-assets.githubusercontent.com" in download_security)
check("Publisher digest passed at enqueue", "asset.digest" in main_activity and "detail.apkSha256" in main_activity)
check("TOCTOU final reverify", "reverifyThenProceed" in main_activity and "verifiedInstallHashes" in main_activity)
check("Split full validation", "Exactly one base APK is required" in main_activity and "Split parts have different versions" in main_activity and "signerSetFingerprint" in main_activity)
check("Sensitive prefs separated from backup", "github_store_sensitive" in store_src and "github_store_sensitive.xml" in read("res/xml/backup_rules.xml"))
check("Secret key invalidation recovery", "key-invalidated-relogin-required" in secret_src)
check("Account switch cache clearing", "clearAccountScopedCache" in store_src and "clearEtagCache" in github_api)
check("Docs versionCode 67", "versionCode 67" in read("README.md") and "versionCode 67" in read("SECURITY.md"))
check("Network validation honest NOT RUN", "NOT RUN on a physical Android device" in read("NETWORK_RUNTIME_VALIDATION.md"))

# v59 legal-gate captcha fix checks
check("Captcha input normalised fa/ar digits", "normalizeCaptchaInput" in main_activity and "\\u06F0" in main_activity and "TYPE_TEXT_FLAG_NO_SUGGESTIONS" in main_activity)
check("Captcha error not erased, same code retry", "tries left. Type the same code again" in main_activity and "if (!gateRobotChecked) captchaStatus.setText" not in main_activity)
check("Captcha empty input burns no attempt", "Empty input is not a wrong try" in main_activity)
check("Accept button verifies typed code on spot", "a correct code typed in the box passes right" in main_activity and "acceptBtn.setEnabled(true)" in main_activity)
check("Captcha code preserved across re-render", "renderCaptcha" in main_activity and "gateCaptchaMathText" in main_activity)

# v60 legal/region gate prefs-split root-cause checks
check("Gate safe getters read prefsFor file", all(x in store_src for x in ("prefsFor(key).getInt(key, def)","prefsFor(key).getBoolean(key, def)","prefsFor(key).getLong(key, def)")) and "return prefs.getInt(key" not in store_src)
check("Gate acceptance read-back verified", "legalGateAcceptedVersion() >= version" in store_src and ".commit() && regionGateDone()" in store_src)
check("Gate failure status on screen", "Your acceptance could not be saved; tap" in main_activity and "regionStatus" in main_activity)
check("Docs versionCode 67", "versionCode 67" in read("README.md") and "versionCode 67" in read("SECURITY.md"))

# v62 full user-text review checks
check("Texts three sources and patched", all(x in main_activity for x in ("three main sections: GitHub, F-Droid", "Patched & more sources", "no bundled cracked-premium")))
check("Texts region translation settings search", all(x in main_activity for x in ("chosen once, mandatorily", "Smart channel-post translation", "settings search", "magnifier at the top of Account")))
check("Texts antivirus identity OAuth screenshot", all(x in main_activity for x in ("consent-based on-device antivirus scan", "publisher identity lock", "read-only by default (read:user)", "Block screenshots on sensitive sections")))
check("Boot permission for persisted jobs documented", "RECEIVE_BOOT_COMPLETED" in read("AndroidManifest.xml") and "RECEIVE_BOOT_COMPLETED" in read("SECURITY.md"))

# v66 scanner false-positive fix checks
check("Scanner evidence-based trackers", "DESCRIPTOR_TOKEN" in extra_tools and "parseDexTables" in extra_tools and "matchTrackers(tail + chunk" not in extra_tools and "lowerHaystack.contains(sig[i])" not in extra_tools)
check("Scanner suspicious evidence strong only", "suspiciousEvidence" in extra_tools and "Ljava/lang/Runtime;" in extra_tools and "suspiciousStrings(apkFile)" not in main_activity)
check("Serious verdict consistent with score", "suspicious.size() >= 3" not in main_activity and 'suspicious.contains("Runtime.exec")' in main_activity)
check("Scanner evidence documented", "evidence-based, v66" in read("SECURITY.md"))
# v67 no-key online hash check (CIRCL hashlookup)
_ms = read("src/com/markeb/store/MoreSources.java")
check("CIRCL hashlookup no-key endpoint", "https://hashlookup.circl.lu/lookup/sha256/" in _ms and "hashLookupUrl" in _ms and "parseHashLookup" in _ms)
check("Hashlookup host allowlisted exactly", 'h.equals("hashlookup.circl.lu")' in _ms and "isAllowedHost" in _ms)
check("No embedded VirusTotal key", "x-apikey" in _ms and "virusTotalHash" in _ms)
check("Scan uses no-key check by default", "MoreSources.hashLookup(r.sha256)" in main_activity and "no key needed (CIRCL hashlookup)" in main_activity)
check("Hashlookup documented", "hashlookup.circl.lu" in read("SECURITY.md") and "no API key" in read("README.md"))
check("Cymru MHR second no-key engine", "malware.hash.cymru.com" in _ms and "cymruMhr" in _ms and 'h.equals("dns.google")' in _ms)
check("VT report page no-key button", "virusTotalPageUrl" in _ms and "Full VirusTotal report in browser" in main_activity)
check("Complete scan report recommendation", "Recommendation: " in main_activity and "not a full multi-engine VirusTotal scan" in main_activity)

_rn = read("src/com/markeb/store/ReleaseNotes.java")
check("Release notes section extraction", "extractSection" in _rn and "renderMarkdown" in _rn)
check("Forced update language picker", "Store.LANGUAGES" in main_activity and "forcedUpdateNotes" in main_activity and "store.setLanguage(code)" in main_activity)

check("Package renamed com.markeb.store", 'package="com.markeb.store"' in read("AndroidManifest.xml") and 'com.markeb.store.MainActivity' in read("AndroidManifest.xml") and "com.michael" not in read("AndroidManifest.xml") and "com.michael" not in main_activity)
