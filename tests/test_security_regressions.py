import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class OAuthScopeTests(unittest.TestCase):
    def test_default_oauth_scope_is_least_privilege(self):
        src = (ROOT / 'src/com/markeb/store/GitHubApi.java').read_text()
        self.assertIn('String scopes = profileWrite', src)
        self.assertIn(': "read:user";', src)
        self.assertIn('return requestDeviceCode(clientId, false);', src)

    def test_broad_profile_scope_is_opt_in(self):
        src = (ROOT / 'src/com/markeb/store/GitHubApi.java').read_text()
        self.assertIn('profileWrite\n                ? "public_repo user notifications gist"', src)
        ui = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('profileWriteScope.isChecked()', ui)

class SigningRotationTests(unittest.TestCase):
    def test_rotation_check_uses_android_signing_history(self):
        src = (ROOT / 'src/com/markeb/store/ExtraTools.java').read_text()
        self.assertIn('sameSignerOrValidRotation', src)
        self.assertIn('getSigningCertificateHistory()', src)
        self.assertIn('sameSignatureSet(nextCurrent, installedCurrent)', src)

    def test_installer_uses_rotation_aware_check(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertGreaterEqual(src.count('sameSignerOrValidRotation('), 2)

class RuntimeNetworkGateTests(unittest.TestCase):
    def test_runtime_test_plan_is_explicitly_unrun(self):
        doc = (ROOT / 'NETWORK_RUNTIME_VALIDATION.md').read_text()
        self.assertIn('NOT RUN', doc)
        self.assertIn('Redirect credential isolation', doc)
        self.assertIn('Sensitive-data logging', doc)


class AdvancedSecurityPolicyTests(unittest.TestCase):
    def test_policy_engine_is_fail_closed_for_missing_facts(self):
        src = (ROOT / 'src/com/markeb/store/SecurityPolicyEngine.java').read_text()
        self.assertIn('if (apk == null || policy == null)', src)
        self.assertIn('verification fails closed', src)

    def test_strict_policy_rejects_debug_and_test_builds(self):
        src = (ROOT / 'src/com/markeb/store/SecurityPolicyEngine.java').read_text()
        self.assertIn('new Policy(true, true, true, true, true, true, 0)', src)
        self.assertIn('APK is marked debuggable.', src)
        self.assertIn('APK is marked testOnly.', src)

    def test_install_path_enforces_policy_before_package_installer(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        start = src.index('private void verifyBeforeInstall(')
        end = src.index('private void launchInstaller(', start)
        segment = src[start:end]
        self.assertIn('SecurityPolicyEngine.evaluate(', segment)
        self.assertIn('blockingReason', segment)
        self.assertIn('This policy block cannot be bypassed in-app.', segment)

    def test_apk_trust_report_includes_policy_decision(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        start = src.index('private void intelApkReport(')
        end = src.index('private void intelOsvTool(', start)
        self.assertIn('Install security policy decision:', src[start:end])
        self.assertIn('SecurityPolicyEngine.evaluate(', src[start:end])

    def test_manifest_and_manual_build_metadata_match(self):
        import re
        manifest = (ROOT / 'AndroidManifest.xml').read_text()
        build = (ROOT / 'build.sh').read_text()
        self.assertEqual(re.search(r'android:versionCode="(\d+)"', manifest).group(1),
                         re.search(r'--version-code (\d+)', build).group(1))
        self.assertIn('android:versionName="1.0"', manifest)
        self.assertIn('--version-name 1.0', build)


class MergedPolicyFixTests(unittest.TestCase):
    def test_min_sdk_unavailable_on_old_android_is_warning_not_block(self):
        src = (ROOT / 'src/com/markeb/store/SecurityPolicyEngine.java').read_text()
        self.assertIn('Minimum SDK metadata is unavailable', src)
        self.assertNotIn('apk.minSdk < 1 || apk.targetSdk < 1', src)

    def test_verify_exception_fails_closed(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('Pre-install verification failed; ', src)

    def test_pending_and_split_installs_use_policy_gate(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('verifyBeforeInstall(file, () -> launchInstaller(file))', src)
        self.assertGreaterEqual(src.count('SecurityPolicyEngine.evaluate('), 3)


class FirstRunLegalGateTests(unittest.TestCase):
    def main(self):
        return (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()

    def test_gate_before_main_ui_and_downloads(self):
        src = self.main()
        gate = src.index('if (!legalGateAccepted())')
        self.assertLess(gate, src.index('images = new ImageLoader(this);'))
        self.assertLess(gate, src.index('new DownloadManager(this,'))
        self.assertLess(gate, src.index('showTab(0);'))

    def test_acceptance_and_captcha_required(self):
        src = self.main()
        self.assertIn('acceptBox.isChecked() && gateRobotChecked', src)
        self.assertIn('من ربات نیستم', src)
        self.assertIn('I am not a robot', src)

    def test_back_and_decline_exit_never_enter(self):
        src = self.main()
        self.assertIn('if (legalGateActive) { finish(); return; }', src)
        self.assertIn('finishAndRemoveTask()', src)

    def test_deep_links_held_until_acceptance(self):
        src = self.main()
        self.assertIn('forcedUpdateActive || legalGateActive', src)
        self.assertIn('if (!legalGateActive && !regionGateActive) handleShortcutIntent(intent);', src)

    def test_acceptance_persisted_once_with_version(self):
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        self.assertIn('legal_gate_accepted_version', store)
        self.assertIn('.commit()', store)
        self.assertIn('LEGAL_GATE_VERSION = 2', self.main())

    def test_backup_cannot_forge_acceptance(self):
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        blocked = store[store.index('String[] blocked'):]
        self.assertIn('legal_gate_accepted_version', blocked)

    def test_background_jobs_blocked_before_acceptance(self):
        jobs = (ROOT / 'src/com/markeb/store/AppJobs.java').read_text()
        self.assertIn('legalGateAcceptedVersion() < 2', jobs)

    def test_gate_state_survives_recreate(self):
        src = self.main()
        self.assertIn('onSaveInstanceState', src)
        self.assertIn('legal_gate_terms', src)
        self.assertIn('legal_gate_robot', src)
        self.assertIn('legal_gate_scroll', src)

    def test_liability_disclaimer_fa_en(self):
        src = self.main()
        self.assertIn('سلب مسئولیت توسعه‌دهنده', src)
        self.assertIn('Developer liability disclaimer', src)
        self.assertIn('not legal advice', src)
        self.assertIn('at your own responsibility and risk', src)


    def test_acceptance_record_fields_and_hash(self):
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        for key in ('legal_gate_accepted_at', 'legal_gate_app_version_code',
                    'legal_gate_language', 'legal_gate_terms_checked',
                    'legal_gate_robot_checked', 'legal_gate_record_hash'):
            self.assertIn(key, store)
        self.assertIn('MessageDigest.isEqual', store)
        self.assertIn('legalGateRecordCard', self.main())
        self.assertIn('not conclusive legal proof', self.main())


    def test_acceptance_record_auto_send_and_inbox(self):
        src = self.main()
        self.assertIn('maybeAutoSendAcceptanceRecord', src)
        self.assertIn('[Terms acceptance]', src)
        self.assertIn('terms-acceptance', src)
        self.assertIn('sent to the developer as proof of acceptance', src)
        self.assertIn('acceptanceSendStatusText', src)
        self.assertIn('acceptanceSendInFlight', src)


    def test_pending_record_auto_send_after_signin(self):
        src = self.main()
        self.assertGreaterEqual(src.count('maybeAutoSendAcceptanceRecord();'), 3)
        self.assertIn('() -> maybeAutoSendAcceptanceRecord()', src)
        self.assertIn('legal_gate_record_last_attempt', src)
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        self.assertIn('legal_gate_record_sent_issue", 0', store)


class SupportTicketTests(unittest.TestCase):
    def main(self):
        return (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()

    def test_ticket_settings_and_public_issue_honesty(self):
        src = self.main()
        self.assertIn('Online chat / Ticket to the developer', src)
        self.assertIn('support-ticket', src)
        self.assertIn('not private instant chat', src)
        self.assertIn('public GitHub issue', src)

    def test_ticket_preview_scrub_and_no_silent_send(self):
        src = self.main()
        self.assertIn('Exact ticket preview', src)
        self.assertIn('Exact reply preview', src)
        seg = src[src.index('private void sendTicketToDeveloper('):
                  src.index('private void shareTicketText(')]
        self.assertIn('appRepo()', seg)
        self.assertIn('isSignedIn()', seg)
        self.assertIn('ticketRateGuardOk(false)', seg)

    def test_ticket_rate_guard_and_length_caps(self):
        src = self.main()
        self.assertIn('ticketRateGuardOk', src)
        self.assertIn("today's limit of 10 tickets", src)
        self.assertIn('title.length() > 120', src)
        self.assertIn('raw.length() > 4000', src)

    def test_developer_inbox_hard_gate_and_reply(self):
        src = self.main()
        seg = src[src.index('private void openDeveloperBugInbox('):
                  src.index('private View bugReportCard(')]
        self.assertIn('if (!isDeveloper())', seg)
        self.assertIn('isTicketIssue(issue)', seg)
        self.assertIn('ticketCard(issue)', seg)
        self.assertIn('createIssueComment(repo,', src)

    def test_ticket_screens_forced_flag_secure(self):
        src = self.main()
        self.assertIn('ticket_secure_screen', src)
        self.assertIn('applyScreenSecureFlag(screen)', src)
        self.assertIn('applyScreenSecureFlag(previous)', src)
        self.assertIn('secureTicketDialog(ticketPreview)', src)
        self.assertIn('another camera can still photograph', src)

    def test_sensitive_screens_forced_flag_secure(self):
        src = self.main()
        self.assertGreaterEqual(src.count('ticketSecureScreen('), 20)
        self.assertIn('account_login_screen', src)
        self.assertIn('hasPendingDeviceUi', src)
        self.assertIn('secureTicketDialog(pinDialog)', src)


class LegalGateLanguageTests(unittest.TestCase):
    def test_gate_has_language_picker_all_languages(self):
        ui = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('gateLanguages', ui)
        for code in ['"en", "English"', '"fa", "فارسی"', '"ar", "العربية"']:
            self.assertIn(code, ui)
        self.assertIn('store.setLanguage(code);', ui)

    def test_gate_ui_translated_and_fallback_honest(self):
        i18n = (ROOT / 'src/com/markeb/store/I18n.java').read_text()
        self.assertGreaterEqual(i18n.count('"Choose your language"'), 10)
        self.assertGreaterEqual(i18n.count('"I am not a robot."'), 10)
        ui = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('complete translation is not available yet', ui)


class CaptchaOfflineTests(unittest.TestCase):
    def test_captcha_real_on_device(self):
        ui = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('makeCaptchaBitmap', ui)
        self.assertIn('gateCaptchaLockedUntil', ui)
        self.assertIn('acceptBox.isChecked() && gateRobotChecked', ui)
        self.assertNotIn('robotBox.isChecked()', ui)

    def test_name_removed_from_terms_kept_in_about(self):
        ui = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertNotIn('developer of this store (ASHKAN)', ui)
        self.assertIn('Developer: ASHKAN', ui)

    def test_offline_ai_engine_and_centre(self):
        ui = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('OfflineAi.answer', ui)
        self.assertIn('openOfflineAiCentre', ui)
        self.assertIn('ai_offline_engine', ui)
        eng = (ROOT / 'src/com/markeb/store/OfflineAi.java').read_text()
        self.assertIn('NOT a', eng)


class FdroidSectionTests(unittest.TestCase):
    def test_source_toggle_persists(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('"store_source"', src)
        self.assertIn('sourceToggleView()', src)
        self.assertIn('buildFdroidHomeScreen()', src)
        self.assertIn('buildFdroidSearchScreen()', src)
        self.assertIn('buildFdroidUpdatesScreen()', src)

    def test_fdroid_exact_hosts_no_token_bounded(self):
        src = (ROOT / 'src/com/markeb/store/FdroidApi.java').read_text()
        self.assertIn('host.equals("f-droid.org")', src)
        self.assertIn('host.equals("search.f-droid.org")', src)
        self.assertIn('setInstanceFollowRedirects(false)', src)
        self.assertNotIn('Authorization', src)
        self.assertIn('MAX_SEARCH_BYTES', src)
        self.assertIn('response too large', src)

    def test_fdroid_cache_first_and_install_gate(self):
        api = (ROOT / 'src/com/markeb/store/FdroidApi.java').read_text()
        self.assertIn('SEARCH_TTL_MS', api)
        self.assertIn('allowStale', api)
        ui = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        start = ui.index('private void fdroidDownloadInstall(')
        segment = ui[start:start + 4000]
        self.assertIn('https://f-droid.org/repo/', segment)
        self.assertIn('scanThenInstall(task.destFile', segment)


class IranVpnSectionTests(unittest.TestCase):
    def main(self):
        return (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
    def iran(self):
        return (ROOT / 'src/com/markeb/store/IranVpn.java').read_text()

    def test_iran_region_only_home_entry(self):
        src = self.main()
        self.assertIn('IranVpn.isIranRegion(store)', src)
        self.assertIn('iranVpnHomeCard()', src)
        self.assertIn('openIranVpn()', src)
        self.assertIn('"IR".equals(r)', self.iran())

    def test_daily_cache_first_and_background_refresh(self):
        self.assertIn('TTL_MS = 24L * 60 * 60 * 1000', self.iran())
        self.assertIn('cache-first', self.iran())
        jobs = (ROOT / 'src/com/markeb/store/AppJobs.java').read_text()
        self.assertIn('IranVpn.isIranRegion(store) && IranVpn.refreshDue(store)', jobs)

    def test_categories_periods_and_honest_estimates(self):
        src = self.main()
        for cat in ('CAT_BEST','CAT_HOT','CAT_NEW','CAT_DOWNLOADS',
                    'CAT_VIEWED','CAT_TRENDING','CAT_FEATURES'):
            self.assertIn(cat, src)
        for days in ('"1"', '"7"', '"30"', '"365"'):
            self.assertIn(days, src)
        self.assertIn('popularity estimate', self.iran())
        self.assertIn('downloads = -1', self.iran())

    def test_ai_enrichment_public_data_and_consent(self):
        src = self.main()
        self.assertIn('confirmIranVpnAi', src)
        self.assertIn('ai_per_send_consent', src)
        self.assertIn('publicSummary(top, 12)', src)
        self.assertIn('no personal data or token', src)


class SmartCollectionsTests(unittest.TestCase):
    def smart(self):
        return (ROOT / 'src/com/markeb/store/SmartCollections.java').read_text()
    def main(self):
        return (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()

    def test_all_six_collections_present(self):
        src = self.smart()
        for name in ('REGION', 'LIGHT', 'OFFLINE', 'PERSIAN',
                     'QUICKSTART', 'PRIVACY'):
            self.assertIn(name, src)
        self.assertIn('smartCollectionsHomeCard', self.main())
        self.assertGreaterEqual(self.main().count('smartCollectionsHomeCard()'), 3)

    def test_daily_cache_first_and_background_rotation(self):
        self.assertIn('TTL_MS = 24L', self.smart())
        self.assertIn('dailyBackgroundRefresh', self.smart())
        jobs = (ROOT / 'src/com/markeb/store/AppJobs.java').read_text()
        self.assertIn('SmartCollections.dailyBackgroundRefresh', jobs)
        self.assertIn('legalGateAcceptedVersion() < 2', jobs)

    def test_github_and_fdroid_data_install_gate(self):
        self.assertIn('searchRepositories', self.smart())
        self.assertIn('SmartCollections.fdroidQuery', self.main())
        self.assertIn('fillFdroidList(fdroidBody, apps, 8)', self.main())
        self.assertIn('openRepo(repo.fullName)', self.main())

    def test_honest_ranking_and_security_score(self):
        self.assertIn('no count is invented', self.smart())
        self.assertIn('downloads = -1', self.smart())
        self.assertIn('securityScore', self.smart())
        self.assertIn('not a guarantee and not an audit', self.main())
        self.assertIn('does not publish per-country download stats', self.main())

    def test_assistant_intents(self):
        src = self.main()
        for phrase in ('Lightweight apps for weak internet',
                       'Offline essentials', 'Persian-language apps',
                       'New-phone quick start', 'Popular in your region',
                       'Privacy & security'):
            self.assertIn(phrase, src)


class DeveloperRegistrationOwnerOnlyTests(unittest.TestCase):
    def test_developer_registration_owner_only(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('OFFICIAL_OWNER = "ashi81nz"', src)
        self.assertIn('verifyOfficialOwnerThen(setNewCode)', src)
        self.assertIn('OFFICIAL_OWNER.equalsIgnoreCase(me.login.trim())', src)
        self.assertIn('App owner sign-in', src)
        self.assertIn('Forgot my code; set a new one as the owner', src)
        self.assertIn('developerRegistered()', src)
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        self.assertIn('developer_owner_verified', store)


class OwnerRecoveryKitTests(unittest.TestCase):
    def test_owner_recovery_kit(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        rec = (ROOT / 'src/com/markeb/store/OwnerRecovery.java').read_text()
        self.assertIn('generateAndShowRecoveryCode', src)
        self.assertIn('publishRecoveryHash', src)
        self.assertIn('promptRecoveryCode', src)
        self.assertIn('handleRecoveryKeyFile', src)
        self.assertIn('PINNED_CERT_SHA256', rec)
        self.assertIn('SecureRandom', rec)
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        self.assertIn('developer_recovery_hash', store)


class DeveloperDeviceCredentialTests(unittest.TestCase):
    def test_developer_phone_password_no_fingerprint(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('DEVICE_CREDENTIAL', src)
        self.assertIn('createConfirmDeviceCredentialIntent', src)
        self.assertNotIn('DeveloperBiometric', src)
        self.assertIn('promptDeveloperCode', src)


class RegionGateTests(unittest.TestCase):
    def test_mandatory_first_run_region_gate(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        jobs = (ROOT / 'src/com/markeb/store/AppJobs.java').read_text()
        self.assertIn('showRegionGate()', src)
        self.assertIn('regionGateRequired()', src)
        self.assertLess(src.index('showLegalGate();'), src.index('showRegionGate();'))
        self.assertIn('detectedRegionCode()', src)
        self.assertIn('Locale.getISOCountries()', src)
        self.assertIn('Choose a region first', src)
        self.assertIn('if (regionGateActive) { finish(); return; }', src)
        self.assertIn('completeRegionGate', store)
        self.assertIn('region_gate_done_v53', store)
        self.assertIn('markRegionGateDoneForExistingRegion', src)
        self.assertIn('regionGateSatisfied()', jobs)

class ChannelTranslationTests(unittest.TestCase):
    def test_smart_channel_translation(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        store = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        for phrase in ('channelTranslatePost', 'channel_auto_translate',
                       'channel_translate_consent', 'channel_translation_cache',
                       'channelShowOriginal', 'Show original',
                       'Translation unavailable; original shown.',
                       'askFreeAi(prompt, true)'):
            self.assertIn(phrase, src)
        self.assertIn('channel_translate_consent', store)


class AuditV58Tests(unittest.TestCase):
    def read(self, name):
        return (ROOT / 'src/com/markeb/store' / name).read_text()
    def test_oauth_default_read_only_write_opt_in(self):
        api = self.read('GitHubApi.java'); main = self.read('MainActivity.java')
        self.assertIn('boolean writeAccess,', api)
        self.assertIn('writeScope', main)
        self.assertIn('read:user', main)
    def test_identity_lock_hard_block_and_reconfirm(self):
        lock = self.read('IdentityLock.java'); main = self.read('MainActivity.java'); store = self.read('Store.java')
        for x in ('SIGNER_BLOCK','IDENTITY_RECONFIRM','FIRST_TRUST','repositoryId','ownerId'):
            self.assertIn(x, lock)
        self.assertIn('publisher_identity_locks_v58', store)
        self.assertIn('Publisher signer does not match', main)
        self.assertIn('identity_lock_strict', main)
    def test_bounded_api_and_item_caps(self):
        api = self.read('GitHubApi.java')
        for x in ('MAX_API_RESPONSE_BYTES','MAX_README_BYTES','MAX_OAUTH_RESPONSE_BYTES','MAX_ERROR_RESPONSE_BYTES','MAX_RESPONSE_ITEMS','clearEtagCache'):
            self.assertIn(x, api)
    def test_download_cap_redirect_digest_toctou_split(self):
        main = self.read('MainActivity.java'); dm = self.read('DownloadManager.java'); ds = self.read('DownloadSecurity.java')
        self.assertIn('setMaxDownloadBytes', dm); self.assertIn('enforceSizeCap', dm)
        self.assertIn('isAllowedRedirect', ds); self.assertIn('release-assets.githubusercontent.com', ds)
        self.assertIn('reverifyThenProceed', main); self.assertIn('asset.digest', main)
        self.assertIn('Exactly one base APK is required', main); self.assertIn('Split parts have different versions', main)
        self.assertIn('verifiedInstallHashes', main)
    def test_backup_sensitive_separation(self):
        store = self.read('Store.java')
        self.assertIn('github_store_sensitive', store); self.assertIn('migrateSensitivePrefs', store)
        for name in ('backup_rules.xml','data_extraction_rules.xml'):
            xml = (ROOT / 'res/xml' / name).read_text()
            self.assertIn('github_store_sensitive.xml', xml)
            self.assertNotIn('github_store.xml', xml.replace('github_store_sensitive.xml','').replace('github_store_secrets.xml','').replace('github_store_downloads.xml',''))
    def test_secret_recovery_account_isolation(self):
        sec = self.read('SecretStore.java'); store = self.read('Store.java')
        self.assertIn('key-invalidated-relogin-required', sec)
        self.assertIn('clearAccountScopedCache', store)
        self.assertIn('GitHubApi.clearEtagCache()', store)
    def test_docs_current_and_honest(self):
        self.assertIn('versionCode 67', (ROOT/'README.md').read_text())
        self.assertIn('versionCode 67', (ROOT/'SECURITY.md').read_text())
        self.assertIn('NOT RUN on a physical Android device', (ROOT/'NETWORK_RUNTIME_VALIDATION.md').read_text())
        self.assertIn('sensitive-section screenshot blocking is', (ROOT/'SECURITY.md').read_text())


class CaptchaV59Tests(unittest.TestCase):
    def main(self):
        return (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
    def test_normalisation_and_input(self):
        main = self.main()
        for x in ('normalizeCaptchaInput','TYPE_TEXT_FLAG_NO_SUGGESTIONS',
                  'TYPE_TEXT_FLAG_CAP_CHARACTERS','IME_ACTION_DONE'):
            self.assertIn(x, main)
    def test_error_visible_and_retry_same_code(self):
        main = self.main()
        self.assertIn('tries left. Type the same code again', main)
        self.assertIn('Empty input is not a wrong try', main)
        # old bug: regenerating cleared the just-set error message
        self.assertNotIn('if (!gateRobotChecked) captchaStatus.setText("")', main)
    def test_accept_verifies_typed_code_and_never_silent(self):
        main = self.main()
        self.assertIn('a correct code typed in the box passes right', main)
        self.assertIn('verifyCaptcha.run();', main)
        self.assertIn('renderCaptcha', main)
        self.assertIn('gateCaptchaMathText', main)


class GateV60Tests(unittest.TestCase):
    """v60 root cause: sensitive prefs split (v58) wrote legal/region
    gate state to github_store_sensitive, but safeGetInt/Boolean/Long
    read the MAIN prefs file, so legalGateAcceptedVersion() was always
    0 and buildRootUi re-rendered the legal gate forever."""
    def store(self):
        return (ROOT / 'src/com/markeb/store/Store.java').read_text()
    def test_safe_getters_read_same_file_as_writers(self):
        store = self.store()
        for getter in ('prefsFor(key).getInt(key, def)',
                       'prefsFor(key).getBoolean(key, def)',
                       'prefsFor(key).getLong(key, def)',
                       'prefsFor(key).getString(key, def)'):
            self.assertIn(getter, store)
        for bug in ('return prefs.getInt(key', 'return prefs.getBoolean(key',
                    'return prefs.getLong(key'):
            self.assertNotIn(bug, store)
    def test_gate_write_read_paths_match(self):
        store = self.store()
        # writers: sensitive file; readers must route via prefsFor,
        # and both gate keys are classified sensitive.
        self.assertIn('sensitivePrefs.edit()\n                    .putInt("legal_gate_accepted_version"', store)
        self.assertIn('lower.startsWith("legal_gate_")', store)
        self.assertIn('"region_gate_done_v53"', store)
        self.assertIn('safeGetInt("legal_gate_accepted_version", 0)', store)
        self.assertIn('safeGetBoolean("region_gate_done_v53", false)', store)
    def test_gate_save_readback_verified(self):
        store = self.store()
        self.assertIn('legalGateAcceptedVersion() >= version', store)
        self.assertIn('verifyLegalGateRecord()', store)
        self.assertIn('.commit() && regionGateDone()', store)
    def test_gate_status_never_silent(self):
        main = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('Your acceptance could not be saved; tap', main)
        self.assertIn('regionStatus', main)
        self.assertIn('First choose a country (or Global)', main)


class TextsV62Tests(unittest.TestCase):
    def test_user_texts_current_features(self):
        main = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        for x in ('three main sections: GitHub, F-Droid',
                  'Patched & more sources',
                  'no bundled cracked-premium',
                  'chosen once, mandatorily',
                  'Smart channel-post translation',
                  'magnifier at the top of Account',
                  'consent-based on-device antivirus scan',
                  'publisher identity lock',
                  'read-only by default (read:user)',
                  'Block screenshots on sensitive sections'):
            self.assertIn(x, main)
        self.assertNotIn('connected live to GitHub: search apps', main)
        self.assertNotIn('GitHub / F-Droid switch', main)
    def test_docs_current_features(self):
        readme = (ROOT / 'README.md').read_text()
        security = (ROOT / 'SECURITY.md').read_text()
        for x in ('Patched & more sources', 'publisher identity lock',
                  'antivirus scan', 'channel with smart post translation',
                  'settings search'):
            self.assertIn(x, readme)
        self.assertNotIn('RECEIVE_BOOT_COMPLETED', security)
        self.assertIn('mandatory region choice', security)
        self.assertIn('VirusTotal', security)

class AuditV63Tests(unittest.TestCase):
    def test_owner_recovery_requires_private_key_proof(self):
        src = (ROOT / 'src/com/markeb/store/OwnerRecovery.java').read_text()
        self.assertIn('ks.isKeyEntry(alias)', src)
        self.assertIn('ks.getKey(alias, password)', src)
        self.assertIn('initSign', src)
    def test_installer_bound_to_verified_file(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('install-" + System.nanoTime()', src)
        self.assertIn('Selected file does not match the downloaded file', src)
    def test_backup_blocks_security_switches_and_resets_consent(self):
        src = (ROOT / 'src/com/markeb/store/Store.java').read_text()
        self.assertIn('"auto_install", "av_scan_mode"', src)
        self.assertIn('prefsFor("ai_consent_given")', src)
    def test_no_third_party_qr_and_image_host_allowlist(self):
        main = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertNotIn('api.qrserver.com', main)
        img = (ROOT / 'src/com/markeb/store/ImageLoader.java').read_text()
        self.assertIn('if (!isAllowedImageUrl(url)) return null;', img)
    def test_assistant_local_choice_immutable(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('forceLocal ? "local" : aiMode()', src)
    def test_channel_deleted_posts_hidden_and_real_refresh(self):
        src = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('Deleted posts are closed issues', src)
        self.assertIn('channelFetch(feedForChannel, renderChannelAgain, true)', src)


class ScannerEvidenceV66Tests(unittest.TestCase):
    """v66: the app's own antivirus labelled the official v65 update
    dangerous (score 91/100) because tracker/marker detection was raw
    substring matching over dex strings, so the scanner's own dictionary
    literals counted as containing every tracker + suspicious behaviour.
    Detection now requires strong evidence (dex type/method references,
    manifest permissions, entry paths)."""
    def test_no_raw_substring_tracker_matching(self):
        src = (ROOT / 'src/com/markeb/store/ExtraTools.java').read_text()
        self.assertIn('DESCRIPTOR_TOKEN', src)
        self.assertIn('parseDexTables', src)
        self.assertIn('suspiciousEvidence', src)
        self.assertNotIn('matchTrackers(tail + chunk', src)
        self.assertNotIn('lowerHaystack.contains(sig[i])', src)
    def test_serious_verdict_consistent_with_score(self):
        main = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertNotIn('suspicious.size() >= 3', main)
        self.assertNotIn('suspiciousStrings(apkFile)', main)
        self.assertIn('ExtraTools.suspiciousEvidence(', main)
        self.assertIn('suspicious.contains("Runtime.exec")', main)
    def test_jvm_dictionary_vs_real_evidence(self):
        import os, shutil, subprocess, tempfile
        home = pathlib.Path.home()
        javac = shutil.which('javac')
        java = shutil.which('java')
        if not javac:
            for cand in sorted((home / 'workspace/tools').glob('jdk-*/bin/javac')):
                javac = str(cand); java = str(cand.parent / 'java'); break
        jars = sorted((home / 'Android/sdk/platforms').glob('*/android.jar'))
        if not javac or not jars:
            self.skipTest('JDK/android.jar not available')
        with tempfile.TemporaryDirectory() as td:
            cp = f"{td}:{jars[-1]}"
            subprocess.run([javac, '-encoding', 'UTF-8', '-cp', str(jars[-1]),
                            '-d', td,
                            str(ROOT / 'src/com/markeb/store/Compat.java'),
                            str(ROOT / 'src/com/markeb/store/ExtraTools.java'),
                            str(ROOT / 'tests/ScannerEvidenceTest.java')],
                           check=True, capture_output=True, text=True)
            r = subprocess.run([java, '-cp', cp, 'ScannerEvidenceTest'],
                               check=True, capture_output=True, text=True)
        self.assertIn('dictionary strings are not trackers', r.stdout)
        self.assertIn('real tracker descriptors flagged', r.stdout)
        self.assertIn('ALL SCANNER EVIDENCE TESTS PASS', r.stdout)


class HashLookupV67Tests(unittest.TestCase):
    """v67: online hash reputation check must work with NO user API
    key (CIRCL hashlookup); VirusTotal stays optional own-key extra,
    no shared key embedded."""
    def test_no_key_check_wired_into_scan(self):
        main = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        ms = (ROOT / 'src/com/markeb/store/MoreSources.java').read_text()
        self.assertIn('https://hashlookup.circl.lu/lookup/sha256/', ms)
        self.assertIn('MoreSources.hashLookup(r.sha256)', main)
        self.assertIn('no key needed (CIRCL hashlookup)', main)
        self.assertIn('unknown does not mean malicious', main)
        self.assertIn('not a guarantee of safety', main)
        self.assertNotIn('No VirusTotal key set; this report is the local', main)
    def test_jvm_hashlookup_parsing_and_allowlist(self):
        import os, shutil, subprocess, tempfile
        home = pathlib.Path.home()
        javac = shutil.which('javac'); java = shutil.which('java')
        if not javac:
            for cand in sorted((home / 'workspace/tools').glob('jdk-*/bin/javac')):
                javac = str(cand); java = str(cand.parent / 'java'); break
        jars = sorted((home / 'Android/sdk/platforms').glob('*/android.jar'))
        if not javac or not jars:
            self.skipTest('JDK/android.jar not available')
        with tempfile.TemporaryDirectory() as td:
            cp = f"{td}:{jars[-1]}"
            subprocess.run([javac, '-encoding', 'UTF-8', '-cp', str(jars[-1]),
                            '-d', td,
                            str(ROOT / 'src/com/markeb/store/MoreSources.java'),
                            str(ROOT / 'tests/HashLookupTest.java')],
                           check=True, capture_output=True, text=True)
            r = subprocess.run([java, '-cp', cp, 'HashLookupTest'],
                               check=True, capture_output=True, text=True)
        self.assertIn('parse trust value', r.stdout)
        self.assertIn('parse miss as unknown', r.stdout)
        self.assertIn('cymru parse malware hit', r.stdout)
        self.assertIn('ALL HASHLOOKUP TESTS PASS', r.stdout)

    def test_second_no_key_engine_and_vt_page(self):
        main = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        ms = (ROOT / 'src/com/markeb/store/MoreSources.java').read_text()
        self.assertIn('malware.hash.cymru.com', ms)
        self.assertIn('MoreSources.cymruMhr(md5)', main)
        self.assertIn('known malware hash', main)
        self.assertIn('virusTotalPageUrl', ms)
        self.assertIn('Full VirusTotal report in browser', main)
        self.assertIn('Recommendation: ', main)
        self.assertIn('not a full multi-engine VirusTotal scan', main)

    def test_forced_update_language_picker(self):
        main = (ROOT / 'src/com/markeb/store/MainActivity.java').read_text()
        self.assertIn('ReleaseNotes.extractSection', main)
        self.assertIn('ReleaseNotes.renderMarkdown', main)
        self.assertIn('for (final String code : Store.LANGUAGES)', main)
        self.assertIn('store.setLanguage(code)', main)
        self.assertIn('TEXT_DIRECTION_RTL', main)
        self.assertIn('Translate these notes into my language', main)
    def test_jvm_release_notes(self):
        import shutil, subprocess, tempfile
        home = pathlib.Path.home()
        javac = shutil.which('javac'); java = shutil.which('java')
        if not javac:
            for cand in sorted((home / 'workspace/tools').glob('jdk-*/bin/javac')):
                javac = str(cand); java = str(cand.parent / 'java'); break
        if not javac:
            self.skipTest('JDK not available')
        with tempfile.TemporaryDirectory() as td:
            subprocess.run([javac, '-encoding', 'UTF-8', '-d', td,
                            str(ROOT / 'src/com/markeb/store/ReleaseNotes.java'),
                            str(ROOT / 'tests/ReleaseNotesTest.java')],
                           check=True, capture_output=True, text=True)
            r = subprocess.run([java, '-cp', td, 'ReleaseNotesTest'],
                               check=True, capture_output=True, text=True)
        self.assertIn('extract Persian section', r.stdout)
        self.assertIn('markdown rendered without raw syntax', r.stdout)
        self.assertIn('ALL RELEASE NOTES TESTS PASS', r.stdout)

    def test_package_renamed(self):
        man = (ROOT / 'AndroidManifest.xml').read_text()
        self.assertIn('package="com.markeb.store"', man)
        self.assertIn('com.markeb.store.MainActivity', man)
        self.assertNotIn('com.michael', man)
        self.assertTrue((ROOT / 'src/com/markeb/store/MainActivity.java').exists())
        self.assertIn('installs beside the old one', (ROOT / 'README.md').read_text())

class AuditV67FixTests(unittest.TestCase):
    def read(self, p):
        return (ROOT / p).read_text()
    def test_api21_compat(self):
        main = self.read('src/com/markeb/store/MainActivity.java')
        self.assertNotIn('String.join(', main)
        self.assertTrue((ROOT / 'src/com/markeb/store/Compat.java').exists())
        for p in (ROOT / 'src/com/markeb/store').glob('*.java'):
            src = p.read_text()
            self.assertNotIn(').getOrDefault(', src, p.name)
            self.assertNotIn('String.join(', src, p.name)
            self.assertNotIn('java.nio.file.Files', src, p.name)
    def test_vt_zero_not_serious(self):
        main = self.read('src/com/markeb/store/MainActivity.java')
        self.assertIn('vtMaliciousCount(vt) > 0', main)
    def test_assistant_force_local_network_gate(self):
        main = self.read('src/com/markeb/store/MainActivity.java')
        self.assertIn('assistantNetworkAllowed()', main)
        self.assertIn('assistantForceLocal.set(forceLocal)', main)
    def test_backup_and_download_import_caps(self):
        store = self.read('src/com/markeb/store/Store.java')
        self.assertIn('list.size() < 500', store)
        self.assertIn('prefCount < 300', store)
        dm = self.read('src/com/markeb/store/DownloadManager.java')
        self.assertIn('enqueuePaused', dm)
        self.assertIn('imported < 50', dm)
    def test_official_repo_pinned_for_trust_paths(self):
        main = self.read('src/com/markeb/store/MainActivity.java')
        self.assertIn('final String repo = OFFICIAL_REPO;', main)
        dn = self.read('src/com/markeb/store/DevNotifications.java')
        self.assertIn('ashi81nz/markeb-store', dn)
    def test_split_first_trust_confirmation(self):
        main = self.read('src/com/markeb/store/MainActivity.java')
        self.assertIn('splitTrustConfirmedKey', main)
        self.assertIn('Trust this bundle', main)
    def test_region_and_dest_log_sensitive_prefs(self):
        store = self.read('src/com/markeb/store/Store.java')
        self.assertIn('sensitivePrefs.edit().putString("region"', store)
