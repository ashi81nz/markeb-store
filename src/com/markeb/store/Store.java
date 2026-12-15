package com.markeb.store;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/** App-private storage: GitHub token + saved apps list. Token is never logged. */
public class Store {

    private static final String PREFS = "github_store";
    private static final String KEY_TOKEN = "github_token";
    private static final String KEY_USERNAME = "github_username";
    private static final String KEY_SAVED = "saved_apps_json";
    private static final String KEY_LINKS = "package_links_json";
    private static final String KEY_LANGUAGE = "language";      // "fa" or "en"
    private static final String KEY_THEME = "theme";            // "amoled", "light", "auto"
    private static final String KEY_SELF_REPO = "self_update_repo";
    private static final String KEY_AUTOMATCH = "automatch_cache_json";
    private static final String KEY_ACCENT = "neon_accent";
    private static final String KEY_FONT = "font_family";
    private static final String KEY_OAUTH_CLIENT = "oauth_client_id";
    private static final String KEY_OAUTH_PENDING_CODE = "oauth_pending_device_code";
    private static final String KEY_OAUTH_PENDING_USER = "oauth_pending_user_code";
    private static final String KEY_OAUTH_PENDING_EXPIRY = "oauth_pending_expiry";
    private static final String KEY_OAUTH_PENDING_INTERVAL = "oauth_pending_interval";
    private static final String KEY_OAUTH_PENDING_CLIENT = "oauth_pending_client_id";
    private static final String KEY_AUTO_UPDATE = "auto_update_check";
    private static final String KEY_LAST_UPDATE_CHECK = "last_update_check";
    private static final String KEY_FAVOURITES = "favourites_json";
    private static final String KEY_RECENTLY_VIEWED = "recently_viewed_json";
    private static final String KEY_NOTIFICATIONS = "notifications_json";
    private static final String KEY_DOWNLOAD_FOLDER_URI = "download_folder_uri";
    private static final String KEY_DOWNLOAD_FOLDER_NAME = "download_folder_name";
    private static final String KEY_DOWNLOAD_THREADS = "download_threads";
    private static final String KEY_IMAGE_QUALITY = "image_quality";
    private static final String KEY_AUTO_CHECK_INTERVAL = "auto_check_interval_hours";
    private static final String KEY_NOTIFICATIONS_ENABLED = "notifications_enabled";
    private static final String KEY_DOWNLOADED = "downloaded_json";

    public static class SavedApp {
        public String fullName;   // owner/repo
        public String tag;        // installed / last known release tag, may be ""

        public SavedApp(String fullName, String tag) {
            this.fullName = fullName == null ? "" : fullName;
            this.tag = tag == null ? "" : tag;
        }
    }

    private final SharedPreferences prefs;
    private final SharedPreferences sensitivePrefs;
    private List<SavedApp> cachedSavedApps;
    private Map<String, String> cachedLinks;
    private List<String> cachedFavourites;
    private final Context appContext;
    private final SecretStore secrets;

    public Store(Context context) {
        prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        Context app = context.getApplicationContext();
        appContext = app != null ? app : context;
        sensitivePrefs = appContext.getSharedPreferences(
                "github_store_sensitive", Context.MODE_PRIVATE);
        secrets = new SecretStore(appContext);
        migrateSensitivePrefs();
    }

    /** Sensitive/account/security state lives in a separate prefs file
     *  excluded from Android backup/transfer. Ordinary settings,
     *  favourites, saved apps, links and collections stay in the main
     *  backupable prefs file. Existing sensitive keys are moved once. */
    private void migrateSensitivePrefs() {
        try {
            SharedPreferences.Editor sensitive = sensitivePrefs.edit();
            SharedPreferences.Editor main = prefs.edit();
            boolean changed = false;
            for (Map.Entry<String, ?> e : prefs.getAll().entrySet()) {
                String key = e.getKey();
                if (key == null || !isSensitivePrefKey(key)) continue;
                Object v = e.getValue();
                if (v instanceof String) sensitive.putString(key, (String) v);
                else if (v instanceof Boolean) sensitive.putBoolean(key, (Boolean) v);
                else if (v instanceof Integer) sensitive.putInt(key, (Integer) v);
                else if (v instanceof Long) sensitive.putLong(key, (Long) v);
                else if (v instanceof Float) sensitive.putFloat(key, (Float) v);
                else continue;
                main.remove(key);
                changed = true;
            }
            if (changed && sensitive.commit()) main.commit();
        } catch (Throwable ignored) {}
    }

    private SharedPreferences prefsFor(String key) {
        return isSensitivePrefKey(key) ? sensitivePrefs : prefs;
    }

    // ---- Generic v6 settings (type-safe) ----
    private boolean isSecretKey(String key) {
        return "ai_api_key".equals(key) || KEY_TOKEN.equals(key)
                || KEY_OAUTH_PENDING_CODE.equals(key)
                || "developer_unlock_hash".equals(key)
                || "developer_recovery_hash".equals(key)
                || "virustotal_api_key".equals(key)
                || "guest_pin_hash".equals(key);
    }
    public String getStringPref(String key, String def) {
        if (isSecretKey(key)) {
            String v = secrets.get(key);
            return v.isEmpty() ? def : v;
        }
        return safeGetString(key, def);
    }
    public void setStringPref(String key, String value) {
        if (isSecretKey(key)) { secrets.put(key, value); return; }
        prefsFor(key).edit().putString(key, value == null ? "" : value).apply();
    }
    public int getIntPref(String key, int def) { return safeGetInt(key, def); }
    public void setIntPref(String key, int value) { prefsFor(key).edit().putInt(key, value).apply(); }
    public boolean getBoolPref(String key, boolean def) { return safeGetBoolean(key, def); }
    public void setBoolPref(String key, boolean value) { prefsFor(key).edit().putBoolean(key, value).apply(); }
    public long getLongPref(String key, long def) { return safeGetLong(key, def); }
    public void setLongPref(String key, long value) { prefsFor(key).edit().putLong(key, value).apply(); }

    // ---- First-run legal gate acceptance (v31) ----
    /** Accepted terms version; 0 = never accepted. Type-safe. */
    public int legalGateAcceptedVersion() {
        return safeGetInt("legal_gate_accepted_version", 0);
    }

    /** Persist acceptance durably (commit, not apply) so the gate is
     *  shown only once even if the process dies right after accepting.
     *  Also stores a local acceptance record (date/time, terms version,
     *  app version, language, both confirmations) with a SHA-256 hash of
     *  the record so later tampering with a field is detectable
     *  (tamper-evident, not tamper-proof). No personal identifiers are
     *  collected. The record is pending on this device until it is
     *  sent to the developer (disclosed in the detailed Privacy/Terms
     *  text); a fresh acceptance resets the sent status.
     *  Returns false if the write failed; caller must stay on the gate. */
    public boolean acceptLegalGate(int version, long appVersionCode,
                                   String appVersionName, String language) {
        try {
            long now = System.currentTimeMillis();
            String name = appVersionName == null ? "" : appVersionName;
            String lang = language == null ? "" : language;
            String hash = legalGateRecordHash(version, now, appVersionCode,
                    name, lang);
            if (hash.isEmpty()) return false;
            return sensitivePrefs.edit()
                    .putInt("legal_gate_accepted_version", version)
                    .putLong("legal_gate_accepted_at", now)
                    .putLong("legal_gate_app_version_code", appVersionCode)
                    .putString("legal_gate_app_version_name", name)
                    .putString("legal_gate_language", lang)
                    .putBoolean("legal_gate_terms_checked", true)
                    .putBoolean("legal_gate_robot_checked", true)
                    .putString("legal_gate_record_hash", hash)
                    .putInt("legal_gate_record_sent_issue", 0)
                    .putLong("legal_gate_record_last_attempt", 0)
                    .remove("legal_gate_record_prompt_declined")
                    .commit()
                    // v60 read-back: acceptance must be readable through
                    // the same path buildRootUi checks, otherwise the
                    // gate re-renders forever (sensitive-prefs split bug).
                    && legalGateAcceptedVersion() >= version
                    && verifyLegalGateRecord();
        } catch (Throwable e) {
            return false;
        }
    }

    private static String legalGateRecordHash(int version, long at,
            long appVersionCode, String appVersionName, String language) {
        try {
            String canonical = "GitHubStoreLegalAcceptance|termsVersion="
                    + version + "|acceptedAt=" + at
                    + "|appVersion=" + appVersionName
                    + "(" + appVersionCode + ")|language=" + language
                    + "|termsChecked=true|robotChecked=true";
            byte[] digest = java.security.MessageDigest
                    .getInstance("SHA-256").digest(canonical.getBytes(
                            java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format(
                    java.util.Locale.US, "%02x", b & 0xff));
            return sb.toString();
        } catch (Throwable e) {
            return "";
        }
    }

    /** Local acceptance record as JSON, or null if never accepted.
     *  Contains no personal identifiers. */
    public JSONObject legalGateRecord() {
        try {
            int version = legalGateAcceptedVersion();
            if (version < 1) return null;
            JSONObject o = new JSONObject();
            o.put("terms_version", version);
            o.put("accepted_at_epoch_ms",
                    safeGetLong("legal_gate_accepted_at", 0));
            o.put("app_version_code",
                    safeGetLong("legal_gate_app_version_code", 0));
            o.put("app_version_name",
                    safeGetString("legal_gate_app_version_name", ""));
            o.put("language", safeGetString("legal_gate_language", ""));
            o.put("terms_checked",
                    safeGetBoolean("legal_gate_terms_checked", false));
            o.put("robot_checked",
                    safeGetBoolean("legal_gate_robot_checked", false));
            o.put("record_sha256",
                    safeGetString("legal_gate_record_hash", ""));
            o.put("record_integrity_verified", verifyLegalGateRecord());
            return o;
        } catch (Throwable e) {
            return null;
        }
    }

    /** Recompute the record hash; false if any field was altered. */
    public boolean verifyLegalGateRecord() {
        try {
            String stored = safeGetString("legal_gate_record_hash", "");
            if (stored.isEmpty()) return false;
            String recomputed = legalGateRecordHash(
                    legalGateAcceptedVersion(),
                    safeGetLong("legal_gate_accepted_at", 0),
                    safeGetLong("legal_gate_app_version_code", 0),
                    safeGetString("legal_gate_app_version_name", ""),
                    safeGetString("legal_gate_language", ""));
            return java.security.MessageDigest.isEqual(
                    stored.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    recomputed.getBytes(
                            java.nio.charset.StandardCharsets.UTF_8));
        } catch (Throwable e) {
            return false;
        }
    }

    // ---- First-run region gate (v53) ----
    /** True once the user has explicitly chosen a region on the
     *  mandatory first-entry screen (or had one already set before
     *  v53, migrated in MainActivity). */
    public boolean regionGateDone() {
        return safeGetBoolean("region_gate_done_v53", false);
    }

    /** Persist an explicit region choice durably (commit, not apply)
     *  together with the first-run gate completion flag, so the gate
     *  is shown only once even if the process dies right after.
     *  An empty code means the user explicitly chose Automatic in
     *  Settings; the gate itself always passes a concrete code.
     *  Returns false if the write failed; caller must stay gated. */
    public boolean completeRegionGate(String code) {
        try {
            String value = code == null ? "" : code.trim().toUpperCase(java.util.Locale.US);
            if (!value.isEmpty() && !"GLOBAL".equals(value)
                    && !value.matches("[A-Z]{2}")) return false;
            if (!sensitivePrefs.edit().putString("region", value).commit()) return false;
            return sensitivePrefs.edit()
                    .putBoolean("region_gate_done_v53", true)
                    .putLong("region_gate_completed_at", System.currentTimeMillis())
                    .commit() && regionGateDone();
        } catch (Throwable e) {
            return false;
        }
    }

    /** Migration for existing users who already set a region before
     *  v53: mark the gate done without forcing them through it. */
    public boolean markRegionGateDoneForExistingRegion() {
        try {
            String existing = safeGetString("region", "");
            if (existing == null || existing.trim().isEmpty()) return false;
            if (regionGateDone()) return true;
            return sensitivePrefs.edit()
                    .putBoolean("region_gate_done_v53", true)
                    .putLong("region_gate_completed_at", System.currentTimeMillis())
                    .commit();
        } catch (Throwable e) {
            return false;
        }
    }

    /** Background work may run only after the region gate is done,
     *  or for existing users who already had a region set pre-v53. */
    public boolean regionGateSatisfied() {
        if (regionGateDone()) return true;
        String existing = safeGetString("region", "");
        return existing != null && !existing.trim().isEmpty();
    }

    // ---- Search history / followed developers (string lists) ----
    public List<String> getSearchHistory() { return readStringList("search_history_json"); }
    public void addSearchHistory(String query) {
        if (query == null || query.trim().isEmpty()) return;
        List<String> list = getSearchHistory();
        Compat.removeIf(list, q -> q.equalsIgnoreCase(query.trim()));
        list.add(0, query.trim());
        while (list.size() > 12) list.remove(list.size() - 1);
        writeStringList("search_history_json", list);
    }
    public void clearSearchHistory() { writeStringList("search_history_json", new ArrayList<>()); }
    public List<String> getFollowedDevs() { return readStringList("followed_devs_json"); }
    public boolean isFollowingDev(String login) {
        if (login == null) return false;
        for (String d : getFollowedDevs()) if (d.equalsIgnoreCase(login)) return true;
        return false;
    }
    public void toggleFollowDev(String login) {
        if (login == null || login.trim().isEmpty()) return;
        List<String> list = getFollowedDevs();
        boolean removed = Compat.removeIf(list, d -> d.equalsIgnoreCase(login.trim()));
        if (!removed) list.add(0, login.trim());
        writeStringList("followed_devs_json", list);
    }

    // ---- Disk cache for repo lists (survives restart; rate-limit friendly) ----
    private File cacheFileFor(String key) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(key.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            File dir = new File(appContext.getCacheDir(), "repocache");
            if (!dir.exists()) dir.mkdirs();
            return new File(dir, sb.toString() + ".json");
        } catch (Exception e) { return null; }
    }
    /** Returns {ageMs as string, json} or null. */
    public String[] readDiskCache(String key) {
        try {
            File f = cacheFileFor(key);
            if (f == null || !f.isFile() || f.length() == 0 || f.length() > 2_000_000) return null;
            byte[] data = new byte[(int) f.length()];
            FileInputStream in = new FileInputStream(f);
            int off = 0; int n;
            while (off < data.length && (n = in.read(data, off, data.length - off)) > 0) off += n;
            in.close();
            return new String[]{String.valueOf(System.currentTimeMillis() - f.lastModified()),
                    new String(data, 0, off, "UTF-8")};
        } catch (Exception e) { return null; }
    }
    public void writeDiskCache(String key, String json) {
        try {
            File f = cacheFileFor(key);
            if (f == null || json == null) return;
            FileOutputStream out = new FileOutputStream(f);
            out.write(json.getBytes("UTF-8"));
            out.close();
        } catch (Exception ignored) {}
    }
    public long diskCacheBytes() {
        long total = 0;
        try {
            File dir = new File(appContext.getCacheDir(), "repocache");
            File[] files = dir.listFiles();
            if (files != null) for (File f : files) total += f.length();
        } catch (Exception ignored) {}
        return total;
    }
    public void clearDiskCache() {
        try {
            File dir = new File(appContext.getCacheDir(), "repocache");
            File[] files = dir.listFiles();
            if (files != null) for (File f : files) f.delete();
        } catch (Exception ignored) {}
    }

    // ---- Backup / restore (favourites, saved, links, settings; NO token) ----
    public String exportBackupJson() {
        try {
            JSONObject root = new JSONObject();
            root.put("app", "Markeb Store");
            root.put("version", 7);
            root.put("favourites", new JSONArray(getFavourites()));
            JSONArray saved = new JSONArray();
            for (SavedApp a : getSavedApps()) {
                JSONObject o = new JSONObject();
                o.put("full_name", a.fullName); o.put("tag", a.tag);
                saved.put(o);
            }
            root.put("saved", saved);
            JSONObject links = new JSONObject();
            for (Map.Entry<String, String> e : getLinks().entrySet()) links.put(e.getKey(), e.getValue());
            root.put("links", links);
            root.put("followed_devs", new JSONArray(getFollowedDevs()));
            JSONArray cols = new JSONArray();
            for (Collection c : getCollections()) { JSONObject co = new JSONObject(); co.put("name", c.name); co.put("repos", new JSONArray(c.repos)); cols.put(co); }
            root.put("collections", cols);
            JSONObject settings = new JSONObject();
            String[] keys = {"language","theme","neon_accent","font_family",
                "download_folder_name","image_quality"};
            for (String k : keys) settings.put(k, safeGetString(k, ""));
            root.put("settings", settings);
            // Full non-secret preferences: history, searches, activity,
            // assistant memory, download/UI settings. Secrets and PIN
            // hashes are never exported.
            JSONObject allPrefs = new JSONObject();
            for (Map.Entry<String, ?> e : prefs.getAll().entrySet()) {
                String k = e.getKey();
                if (k == null || isSensitivePrefKey(k)) continue;
                Object v = e.getValue();
                if (v instanceof String || v instanceof Integer
                        || v instanceof Long || v instanceof Boolean
                        || v instanceof Float) {
                    allPrefs.put(k, v);
                }
            }
            root.put("prefs", allPrefs);
            root.put("search_history", new JSONArray(getSearchHistory()));
            root.put("recently_viewed", new JSONArray(getRecentlyViewed()));
            return root.toString(2);
        } catch (Exception e) { return ""; }
    }
    /** Keys a backup must never carry: credentials, consent, security
     *  switches, endpoints and identity. Importing them from a file
     *  would let a crafted backup hijack AI/update destinations. */
    boolean isSensitivePrefKey(String k) {
        if (k == null) return true;
        String lower = k.toLowerCase(java.util.Locale.US);
        if (lower.startsWith("legal_gate_")) return true;
        if (isSecretKey(k) || lower.contains("pin") || lower.contains("token")
                || lower.contains("api_key") || lower.contains("password")
                || lower.contains("secret")) return true;
        if (lower.startsWith("developer_") || lower.startsWith("recovery_")
                || lower.startsWith("pin_") || lower.startsWith("oauth_")
                || lower.startsWith("legal_gate_")
                || lower.startsWith("channel_draft")
                || lower.startsWith("channel_scheduled")
                || lower.startsWith("wow_") || lower.startsWith("guest_")
                || lower.startsWith("assistant_memory")
                || lower.startsWith("dev_notif_")
                || lower.startsWith("dev_stats_")
                || lower.startsWith("app_note_")
                || lower.startsWith("channel_saved_")
                || lower.startsWith("channel_local_")
                || lower.startsWith("channel_views_")
                || lower.startsWith("perm_hist_")
                || lower.startsWith("intel_")
                || lower.startsWith("profile_favourites_")
                || lower.startsWith("pro_profile")) return true;
        String[] blocked = {"self_update_repo", "ai_endpoint", "ai_mode",
                "ai_consent_given", "ai_per_send_consent", "secure_screens",
                "developer_mode", "developer_owner_verified",
                "developer_name", "developer_github_username", "developer_recovery_hash",
                "recovery_fail_count", "recovery_lock_until",
                "developer_device_credential", "oauth_client_id", "oauth_pending_user_code",
                "oauth_pending_expiry", "oauth_pending_interval", "download_folder_uri",
                "guest_mode", "assistant_memory", "assistant_memory_notes",
                "legal_gate_accepted_version", "legal_gate_accepted_at",
                "wow_dest_log", "pro_encrypted_backup", "pin_lock_until",
                "dev_notif_seen_ids", "dev_notif_initialized",
                "dev_notif_last_check", "dev_notif_last_sent",
                "dev_notif_sent_day", "dev_notif_sent_count",
                "dev_notif_draft_title", "dev_notif_draft_body",
                "dev_stats_cache", "dev_stats_cache_at",
                "pin_fail_count", "github_username", "ai_model",
                "region_gate_done_v53", "region_gate_completed_at",
                "channel_translate_consent", "publisher_identity_locks_v58",
                "identity_lock_strict", "sensitive_screenshot_block",
                "search_history_json", "recently_viewed_json",
                "notifications_json", "downloaded_json", "activity_json",
                "notes_json", "weekly_events_json", "automatch_cache_json",
                "pro_encrypted_backup", "pro_restore_point",
                "offline_actions_json", "channel_cache", "channel_seen_ids",
                "channel_translation_cache", "sources_last_refresh",
                "auto_install", "av_scan_mode", "cap_sec_autoscan",
                "cap_sec_perm_warn", "hold_suspicious_updates",
                "security_scan", "cap_dl_confirm_large", "cap_dl_data_warn",
                "dl_max_mb", "channel_avatar_url", "channel_name",
                "channel_profile_name", "more_sources_tracked",
                "variant_lock", "offline_model_source", "ai_provider_order",
                "ai_github_data", "ai_web_search", "ai_media_send",
                "ticket_send_count", "ticket_send_day", "dl_allow_mobile",
                "dl_wifi_only", "dl_schedule_hour", "channel_auto_translate",
                "smart_update", "pending_apk_delete", "release_notes_translation_cache",
                "ai_action_execution", "pro_clipboard_auto",
                "pro_sync_online", "region", "store_source"};
        for (String b : blocked) if (b.equals(lower)) return true;
        return false;
    }

    public boolean importBackupJson(String json) {
        try {
            JSONObject root = new JSONObject(json);
            if (!root.has("favourites") && !root.has("saved")
                    && !root.has("collections") && !root.has("settings")) {
                return false;
            }
            JSONArray favs = root.optJSONArray("favourites");
            if (favs != null) {
                List<String> list = new ArrayList<>();
                for (int i = 0; i < favs.length() && list.size() < 500; i++) {
                    String v = favs.optString(i, "").trim();
                    if (v.matches("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")) list.add(v);
                }
                writeStringList(KEY_FAVOURITES, list);
            }
            JSONArray saved = root.optJSONArray("saved");
            if (saved != null) {
                List<SavedApp> apps = new ArrayList<>();
                for (int i = 0; i < saved.length() && apps.size() < 500; i++) {
                    JSONObject o = saved.optJSONObject(i);
                    if (o != null && !o.optString("full_name","").isEmpty())
                        apps.add(new SavedApp(o.optString("full_name",""), o.optString("tag","")));
                }
                writeSavedApps(apps);
            }
            JSONObject links = root.optJSONObject("links");
            if (links != null) {
                Map<String,String> map = new HashMap<>();
                Iterator<String> it = links.keys();
                while (it.hasNext() && map.size() < 500) {
                    String k = it.next();
                    String v = links.optString(k, "").trim();
                    // Only well-formed package -> owner/repo links;
                    // a crafted backup must not poison update matching.
                    if (k != null && k.matches("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+")
                            && v.matches("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")) {
                        map.put(k, v);
                    }
                }
                writeLinks(map);
            }
            JSONArray devs = root.optJSONArray("followed_devs");
            if (devs != null) {
                List<String> list = new ArrayList<>();
                for (int i = 0; i < devs.length() && list.size() < 500; i++) {
                    String v = devs.optString(i, "");
                    if (!v.isEmpty()) list.add(v);
                }
                writeStringList("followed_devs_json", list);
            }
            JSONArray cols = root.optJSONArray("collections");
            if (cols != null) {
                List<Collection> list = new ArrayList<>();
                for (int i = 0; i < cols.length() && list.size() < 100; i++) {
                    JSONObject co = cols.optJSONObject(i);
                    if (co == null) continue;
                    String name = co.optString("name", "").trim();
                    if (name.isEmpty()) continue;
                    Collection c = new Collection(); c.name = name;
                    JSONArray repos = co.optJSONArray("repos");
                    if (repos != null) {
                        for (int j = 0; j < repos.length() && c.repos.size() < 200; j++) {
                            String v = repos.optString(j, "").trim();
                            if (v.contains("/") && !c.repos.contains(v)) c.repos.add(v);
                        }
                    }
                    list.add(c);
                }
                writeCollections(list);
            }
            JSONObject allPrefs = root.optJSONObject("prefs");
            if (allPrefs != null) {
                SharedPreferences.Editor ed = prefs.edit();
                Iterator<String> it = allPrefs.keys();
                int prefCount = 0;
                while (it.hasNext() && prefCount < 300) {
                    String k = it.next();
                    if (k == null || isSensitivePrefKey(k)) continue;
                    Object v = allPrefs.opt(k);
                    prefCount++;
                    if (v instanceof String) {
                        if (((String) v).length() > 10000) continue;
                        ed.putString(k, (String) v);
                    }
                    else if (v instanceof Boolean) ed.putBoolean(k, (Boolean) v);
                    else if (v instanceof Integer) ed.putInt(k, (Integer) v);
                    else if (v instanceof Long) ed.putLong(k, (Long) v);
                    else if (v instanceof Double) ed.putFloat(k, ((Double) v).floatValue());
                }
                ed.apply();
                // Restoring a backup never restores consent. The key is
                // sensitive, so write it where readers actually read it.
                prefsFor("ai_consent_given").edit()
                        .putBoolean("ai_consent_given", false).commit();
                prefsFor("channel_translate_consent").edit()
                        .putBoolean("channel_translate_consent", false).commit();
                cachedSavedApps = null; cachedLinks = null; cachedFavourites = null;
            }
            JSONObject settings = root.optJSONObject("settings");
            if (settings != null) {
                String[] keys = {"language","theme","neon_accent","font_family",
                    "download_folder_name","image_quality"};
                SharedPreferences.Editor ed = prefs.edit();
                for (String k : keys) {
                    String v = settings.optString(k, "");
                    if (!v.isEmpty()) ed.putString(k, v);
                }
                ed.apply();
            }
            return true;
        } catch (Exception e) { return false; }
    }


    /** Type-safe read: if an older version stored a different type under
     *  this key, drop it and return the default instead of crashing. */
    private String safeGetString(String key, String def) {
        try {
            String v = prefsFor(key).getString(key, def);
            return v == null ? def : v;
        } catch (ClassCastException e) {
            try {
                prefsFor(key).edit().remove(key).apply();
            } catch (Exception ignored) {
            }
            return def;
        } catch (Exception e) {
            return def;
        }
    }

    /** Type-safe int read, same contract as {@link #safeGetString}. */
    private int safeGetInt(String key, int def) {
        try {
            return prefsFor(key).getInt(key, def);
        } catch (ClassCastException e) {
            try {
                prefsFor(key).edit().remove(key).apply();
            } catch (Exception ignored) {
            }
            return def;
        } catch (Exception e) {
            return def;
        }
    }

    /** Type-safe boolean read, same contract as {@link #safeGetString}. */
    private boolean safeGetBoolean(String key, boolean def) {
        try {
            return prefsFor(key).getBoolean(key, def);
        } catch (ClassCastException e) {
            try {
                prefsFor(key).edit().remove(key).apply();
            } catch (Exception ignored) {
            }
            return def;
        } catch (Exception e) {
            return def;
        }
    }

    /** Type-safe long read, same contract as {@link #safeGetString}. */
    private long safeGetLong(String key, long def) {
        try {
            return prefsFor(key).getLong(key, def);
        } catch (ClassCastException e) {
            try {
                prefsFor(key).edit().remove(key).apply();
            } catch (Exception ignored) {
            }
            return def;
        } catch (Exception e) {
            return def;
        }
    }

    /** Read a JSON string-array pref, dropping blanks and case-insensitive
     *  duplicates (first occurrence wins). Corrupt data reads as empty. */
    private List<String> readStringList(String key) {
        List<String> out = new ArrayList<>();
        String raw = safeGetString(key, "[]");
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                if (arr.isNull(i)) continue;
                String v = arr.optString(i, "");
                if (v == null) continue;
                v = v.trim();
                if (v.isEmpty()) continue;
                boolean dup = false;
                for (String existing : out) {
                    if (v.equalsIgnoreCase(existing)) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) out.add(v);
            }
        } catch (JSONException e) {
            return new ArrayList<>();
        }
        return out;
    }

    private void writeStringList(String key, List<String> values) {
        if (KEY_FAVOURITES.equals(key)) {
            cachedFavourites = values == null ? new ArrayList<>()
                    : new ArrayList<>(values);
        }
        JSONArray arr = new JSONArray();
        if (values != null) {
            for (String v : values) {
                if (v != null && !v.trim().isEmpty()) arr.put(v.trim());
            }
        }
        prefsFor(key).edit().putString(key, arr.toString()).apply();
    }

    // ---- Token ----

    public String getToken() {
        String t = secrets.get(KEY_TOKEN);
        return t == null ? "" : t.trim();
    }

    public String getUsername() {
        String u = safeGetString(KEY_USERNAME, "");
        return u == null ? "" : u;
    }

    public void saveAccount(String token, String username) {
        String next = username == null ? "" : username.trim();
        String previous = getUsername();
        boolean changed = !previous.isEmpty() && !previous.equalsIgnoreCase(next);
        secrets.put(KEY_TOKEN, token == null ? "" : token.trim());
        sensitivePrefs.edit().putString(KEY_USERNAME, next).commit();
        if (changed) clearAccountScopedCache();
    }

    public void clearAccount() {
        secrets.remove(KEY_TOKEN);
        sensitivePrefs.edit().remove(KEY_USERNAME).commit();
        clearPendingDeviceFlow();
        clearAccountScopedCache();
    }

    /** Account isolation: cached API/disk/notification data from one
     *  GitHub account must never be served to the next account. */
    public void clearAccountScopedCache() {
        try { GitHubApi.clearEtagCache(); } catch (Throwable ignored) {}
        clearDiskCache();
        sensitivePrefs.edit()
                .remove(KEY_NOTIFICATIONS)
                .remove("dev_stats_cache")
                .remove("dev_stats_cache_at")
                .remove("dev_notif_seen_ids")
                .remove("dev_notif_initialized")
                .remove("dev_notif_last_check")
                .apply();
    }

    // ---- Publisher identity lock (v58) ----
    public JSONArray getPublisherIdentityLocks() {
        try {
            String raw = sensitivePrefs.getString(
                    "publisher_identity_locks_v58", "[]");
            JSONArray arr = new JSONArray(raw == null ? "[]" : raw);
            JSONArray out = new JSONArray();
            for (int i = 0; i < arr.length() && out.length() < 500; i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null) out.put(o);
            }
            return out;
        } catch (Throwable e) {
            return new JSONArray();
        }
    }

    public boolean savePublisherIdentityLock(IdentityLock.Candidate candidate) {
        if (candidate == null) return false;
        JSONArray locks = IdentityLock.upsert(getPublisherIdentityLocks(),
                candidate, System.currentTimeMillis());
        return sensitivePrefs.edit().putString(
                "publisher_identity_locks_v58", locks.toString()).commit();
    }

    // VirusTotal: user's own API key, encrypted like other secrets.
    public void saveVirusTotalKey(String key) {
        secrets.put("virustotal_api_key", key == null ? "" : key.trim());
    }
    public String getVirusTotalKey() {
        String k = secrets.get("virustotal_api_key");
        return k == null ? "" : k;
    }

    public boolean secretStoragePersistent() { return SecretStore.lastPutPersistent(); }
    public String secretStorageError() { return SecretStore.lastError(); }
    public boolean isSignedIn() {
        return !getToken().isEmpty();
    }

    // ---- Saved apps ----

    public List<SavedApp> getSavedApps() {
        if (cachedSavedApps != null) return new ArrayList<>(cachedSavedApps);
        List<SavedApp> out = new ArrayList<>();
        String raw = safeGetString(KEY_SAVED, "[]");
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                String name = o.optString("full_name", "");
                if (name.isEmpty()) continue;
                out.add(new SavedApp(name, o.optString("tag", "")));
            }
        } catch (JSONException e) {
            // Corrupt data: return empty rather than crash.
            return new ArrayList<>();
        }
        cachedSavedApps = new ArrayList<>(out);
        return out;
    }

    public boolean isSaved(String fullName) {
        if (fullName == null) return false;
        for (SavedApp app : getSavedApps()) {
            if (fullName.equalsIgnoreCase(app.fullName)) return true;
        }
        return false;
    }

    /** Add or update a saved app. A null/empty tag keeps the previous tag. */
    public void saveApp(String fullName, String tag) {
        if (fullName == null || fullName.isEmpty()) return;
        List<SavedApp> apps = getSavedApps();
        boolean found = false;
        for (SavedApp app : apps) {
            if (fullName.equalsIgnoreCase(app.fullName)) {
                if (tag != null && !tag.isEmpty()) app.tag = tag;
                found = true;
                break;
            }
        }
        if (!found) apps.add(new SavedApp(fullName, tag));
        writeSavedApps(apps);
    }

    public void removeApp(String fullName) {
        if (fullName == null) return;
        List<SavedApp> apps = getSavedApps();
        List<SavedApp> kept = new ArrayList<>();
        for (SavedApp app : apps) {
            if (!fullName.equalsIgnoreCase(app.fullName)) kept.add(app);
        }
        writeSavedApps(kept);
    }

    // ---- Installed-package -> GitHub repo links ----

    /** Map of Android package name -> "owner/repo". */
    public Map<String, String> getLinks() {
        if (cachedLinks != null) return new HashMap<>(cachedLinks);
        Map<String, String> out = new HashMap<>();
        String raw = safeGetString(KEY_LINKS, "{}");
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONObject obj = new JSONObject(raw);
            Iterator<String> keys = obj.keys();
            while (keys.hasNext()) {
                String pkg = keys.next();
                String repo = obj.optString(pkg, "");
                if (!pkg.isEmpty() && !repo.isEmpty()) out.put(pkg, repo);
            }
        } catch (JSONException e) {
            return new HashMap<>();
        }
        cachedLinks = new HashMap<>(out);
        return out;
    }

    public String getLink(String packageName) {
        if (packageName == null) return "";
        String repo = getLinks().get(packageName);
        return repo == null ? "" : repo;
    }

    public void saveLink(String packageName, String fullName) {
        if (packageName == null || packageName.isEmpty()
                || fullName == null || fullName.isEmpty()) return;
        Map<String, String> links = getLinks();
        links.put(packageName, fullName);
        writeLinks(links);
    }

    public void removeLink(String packageName) {
        if (packageName == null) return;
        Map<String, String> links = getLinks();
        if (links.remove(packageName) != null) writeLinks(links);
    }

    private void writeLinks(Map<String, String> links) {
        JSONObject obj = new JSONObject();
        for (Map.Entry<String, String> e : links.entrySet()) {
            try {
                obj.put(e.getKey(), e.getValue());
            } catch (JSONException ignored) {
            }
        }
        cachedLinks = new HashMap<>(links);
        prefs.edit().putString(KEY_LINKS, obj.toString()).apply();
    }

    private void writeSavedApps(List<SavedApp> apps) {
        JSONArray arr = new JSONArray();
        for (SavedApp app : apps) {
            JSONObject o = new JSONObject();
            try {
                o.put("full_name", app.fullName);
                o.put("tag", app.tag);
            } catch (JSONException ignored) {
            }
            arr.put(o);
        }
        cachedSavedApps = new ArrayList<>(apps);
        prefs.edit().putString(KEY_SAVED, arr.toString()).apply();
    }

    // ---- Settings: language / theme / self-update source ----

    public static final String[] LANGUAGES = {
            "en", "fa", "zh", "ru", "es", "pt", "de", "fr", "ja", "ko", "hi", "ar"};

    public String getLanguage() {
        String v = safeGetString(KEY_LANGUAGE, "en");
        for (String lang : LANGUAGES) {
            if (lang.equals(v)) return v;
        }
        return "en";
    }

    public void setLanguage(String lang) {
        String v = "en";
        for (String l : LANGUAGES) {
            if (l.equals(lang)) v = l;
        }
        prefs.edit().putString(KEY_LANGUAGE, v).apply();
    }

    public String getTheme() {
        String v = safeGetString(KEY_THEME, "amoled");
        if ("light".equals(v) || "auto".equals(v) || "schedule".equals(v)) return v;
        return "amoled";
    }

    public void setTheme(String theme) {
        String v = ("light".equals(theme) || "auto".equals(theme)
                || "schedule".equals(theme)) ? theme : "amoled";
        prefs.edit().putString(KEY_THEME, v).apply();
    }

    /** "owner/repo" that publishes updates of this store app, or "". */
    public String getSelfUpdateRepo() {
        String v = safeGetString(KEY_SELF_REPO, "");
        v = v == null ? "" : v.trim();
        // The official repo was renamed a-store -> markeb-store.
        // GitHub redirects renamed-repo API writes with 307, which
        // non-GET requests do not follow, so heal a stored old name.
        if ("ashi81nz/a-store".equalsIgnoreCase(v)) {
            v = "ashi81nz/markeb-store";
            try { sensitivePrefs.edit().putString(KEY_SELF_REPO, v).apply(); }
            catch (Exception ignored) { }
        }
        // Built-in official default so channel/tickets/forced update
        // work out of the box; editable in Settings.
        return v.isEmpty() ? "ashi81nz/markeb-store" : v;
    }

    public void setSelfUpdateRepo(String repo) {
        sensitivePrefs.edit().putString(KEY_SELF_REPO, repo == null ? "" : repo.trim()).apply();
    }

    // ---- Accent / font / OAuth / auto-update ----

    /** One-time v4 migration: default interface language becomes English. */
    public void migrateV4LanguageDefault() {
        try {
            if (!prefs.getBoolean("v4_lang_default_done", false)) {
                prefs.edit().putString(KEY_LANGUAGE, "en")
                        .putBoolean("v4_lang_default_done", true).apply();
            }
        } catch (Exception ignored) {
        }
    }

    public String getAccent() {
        String v = safeGetString(KEY_ACCENT, "purple-cyan");
        return v == null || v.isEmpty() ? "purple-cyan" : v;
    }

    public void setAccent(String accent) {
        prefs.edit().putString(KEY_ACCENT, accent == null ? "purple-cyan" : accent).apply();
    }

    public String getFont() {
        String v = safeGetString(KEY_FONT, "default");
        return v == null || v.isEmpty() ? "default" : v;
    }

    public void setFont(String font) {
        prefs.edit().putString(KEY_FONT, font == null ? "default" : font).apply();
    }

    public String getOAuthClientId() {
        String v = safeGetString(KEY_OAUTH_CLIENT, "");
        v = v == null ? "" : v.trim();
        // Built-in official Client ID (public identifier, not a
        // secret) so browser-code sign-in works out of the box;
        // editable in Account/Settings.
        return v.isEmpty() ? "Ov23li6WxznxBXrCZR0l" : v;
    }

    public void setOAuthClientId(String clientId) {
        sensitivePrefs.edit().putString(KEY_OAUTH_CLIENT,
                clientId == null ? "" : clientId.trim()).commit();
    }

    // ---- Pending OAuth device flow (survives leaving to the browser) ----
    // device_code is a credential: encrypted in SecretStore, never in
    // plain prefs, backups or logs. Cleared on success/denial/expiry.
    public boolean savePendingDeviceFlow(String deviceCode, String userCode,
                                      long expiresAtMs, int intervalSeconds) {
        return savePendingDeviceFlow(deviceCode, userCode, expiresAtMs,
                intervalSeconds, getOAuthClientId());
    }
    public boolean savePendingDeviceFlow(String deviceCode, String userCode,
                                      long expiresAtMs, int intervalSeconds,
                                      String clientId) {
        if (!secrets.put(KEY_OAUTH_PENDING_CODE,
                deviceCode == null ? "" : deviceCode.trim())) return false;
        // Verify the encrypted device_code can actually be read back;
        // otherwise polling would silently never run while the UI
        // says "waiting" forever.
        if (!getPendingDeviceCode().equals(
                deviceCode == null ? "" : deviceCode.trim())) return false;
        return sensitivePrefs.edit()
                .putString(KEY_OAUTH_PENDING_USER, userCode == null ? "" : userCode.trim())
                .putLong(KEY_OAUTH_PENDING_EXPIRY, expiresAtMs)
                .putInt(KEY_OAUTH_PENDING_INTERVAL, Math.max(5, intervalSeconds))
                .putString(KEY_OAUTH_PENDING_CLIENT,
                        clientId == null ? "" : clientId.trim())
                .commit();
    }
    public String getPendingDeviceClientId() {
        String v = safeGetString(KEY_OAUTH_PENDING_CLIENT, "");
        v = v == null ? "" : v.trim();
        return v.isEmpty() ? getOAuthClientId() : v;
    }
    /** UI-level pending state (user code + expiry), even if the
     *  encrypted device_code cannot be read: screenshot must stay
     *  allowed so the user can show us the screen. */
    public boolean hasPendingDeviceUi() {
        return !getPendingUserCode().isEmpty()
                && getPendingDeviceExpiry() > System.currentTimeMillis();
    }
    public String getPendingDeviceCode() {
        String v = secrets.get(KEY_OAUTH_PENDING_CODE);
        return v == null ? "" : v.trim();
    }
    public String getPendingUserCode() {
        String v = safeGetString(KEY_OAUTH_PENDING_USER, "");
        return v == null ? "" : v.trim();
    }
    public long getPendingDeviceExpiry() {
        try { return sensitivePrefs.getLong(KEY_OAUTH_PENDING_EXPIRY, 0L); }
        catch (Exception e) { return 0L; }
    }
    public int getPendingDeviceInterval() {
        return Math.max(5, safeGetInt(KEY_OAUTH_PENDING_INTERVAL, 5));
    }
    public boolean hasPendingDeviceFlow() {
        return !getPendingDeviceCode().isEmpty()
                && getPendingDeviceExpiry() > System.currentTimeMillis();
    }
    public void clearPendingDeviceFlow() {
        secrets.remove(KEY_OAUTH_PENDING_CODE);
        sensitivePrefs.edit().remove(KEY_OAUTH_PENDING_USER)
                .remove(KEY_OAUTH_PENDING_EXPIRY)
                .remove(KEY_OAUTH_PENDING_INTERVAL)
                .remove(KEY_OAUTH_PENDING_CLIENT).commit();
    }

    public boolean isAutoUpdateCheck() {
        try {
            return prefs.getBoolean(KEY_AUTO_UPDATE, true);
        } catch (Exception e) {
            return true;
        }
    }

    public void setAutoUpdateCheck(boolean enabled) {
        prefs.edit().putBoolean(KEY_AUTO_UPDATE, enabled).apply();
    }

    public long getLastUpdateCheck() {
        return safeGetLong(KEY_LAST_UPDATE_CHECK, 0L);
    }

    public void setLastUpdateCheck(long when) {
        prefs.edit().putLong(KEY_LAST_UPDATE_CHECK, when).apply();
    }

    // ---- Auto-match cache: package -> "repo|timestamp" (repo may be
    // empty for a negative result, retried after a week) ----

    public Map<String, String> getAutoMatchCache() {
        Map<String, String> out = new HashMap<>();
        String raw = safeGetString(KEY_AUTOMATCH, "{}");
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONObject obj = new JSONObject(raw);
            Iterator<String> keys = obj.keys();
            while (keys.hasNext()) {
                String pkg = keys.next();
                String v = obj.optString(pkg, "");
                if (!pkg.isEmpty()) out.put(pkg, v == null ? "" : v);
            }
        } catch (JSONException e) {
            return new HashMap<>();
        }
        return out;
    }

    public void saveAutoMatch(String packageName, String repoOrEmpty) {
        if (packageName == null || packageName.isEmpty()) return;
        Map<String, String> cache = getAutoMatchCache();
        cache.put(packageName,
                (repoOrEmpty == null ? "" : repoOrEmpty) + "|" + System.currentTimeMillis());
        JSONObject obj = new JSONObject();
        for (Map.Entry<String, String> e : cache.entrySet()) {
            try {
                obj.put(e.getKey(), e.getValue());
            } catch (JSONException ignored) {
            }
        }
        sensitivePrefs.edit().putString(KEY_AUTOMATCH, obj.toString()).apply();
    }

    // ---- Favourites: list of "owner/repo", case-insensitive dedupe ----

    public List<String> getFavourites() {
        if (cachedFavourites != null) return new ArrayList<>(cachedFavourites);
        cachedFavourites = readStringList(KEY_FAVOURITES);
        return new ArrayList<>(cachedFavourites);
    }

    public boolean isFavourite(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) return false;
        String name = fullName.trim();
        for (String fav : getFavourites()) {
            if (name.equalsIgnoreCase(fav)) return true;
        }
        return false;
    }

    public void addFavourite(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) return;
        String name = fullName.trim();
        List<String> favs = getFavourites();
        for (String fav : favs) {
            if (name.equalsIgnoreCase(fav)) return;
        }
        favs.add(name);
        writeStringList(KEY_FAVOURITES, favs);
    }

    public void removeFavourite(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) return;
        String name = fullName.trim();
        List<String> kept = new ArrayList<>();
        for (String fav : getFavourites()) {
            if (!name.equalsIgnoreCase(fav)) kept.add(fav);
        }
        writeStringList(KEY_FAVOURITES, kept);
    }

    public void toggleFavourite(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) return;
        if (isFavourite(fullName)) {
            removeFavourite(fullName);
        } else {
            addFavourite(fullName);
        }
    }

    // ---- Recently viewed: "owner/repo", most-recent first, cap 50 ----

    public List<String> getRecentlyViewed() {
        return readStringList(KEY_RECENTLY_VIEWED);
    }

    public void addRecentlyViewed(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) return;
        String name = fullName.trim();
        List<String> out = new ArrayList<>();
        out.add(name);
        for (String existing : getRecentlyViewed()) {
            if (!name.equalsIgnoreCase(existing)) out.add(existing);
        }
        while (out.size() > 50) out.remove(out.size() - 1);
        writeStringList(KEY_RECENTLY_VIEWED, out);
    }

    public void clearRecentlyViewed() {
        sensitivePrefs.edit().remove(KEY_RECENTLY_VIEWED).apply();
    }

    // ---- Notifications centre: newest first, cap 100 ----

    public static class AppNotification {
        public String title = "";
        public String body = "";
        public long time = 0L;
        public boolean read = false;

        public AppNotification() {
        }

        public AppNotification(String title, String body, long time, boolean read) {
            this.title = title == null ? "" : title;
            this.body = body == null ? "" : body;
            this.time = time;
            this.read = read;
        }
    }

    public List<AppNotification> getNotifications() {
        List<AppNotification> out = new ArrayList<>();
        String raw = safeGetString(KEY_NOTIFICATIONS, "[]");
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                AppNotification n = new AppNotification();
                n.title = o.isNull("title") ? "" : o.optString("title", "");
                n.body = o.isNull("body") ? "" : o.optString("body", "");
                if (n.title == null) n.title = "";
                if (n.body == null) n.body = "";
                n.time = o.optLong("time", 0L);
                n.read = o.optBoolean("read", false);
                out.add(n);
            }
        } catch (JSONException e) {
            return new ArrayList<>();
        }
        return out;
    }

    private void writeNotifications(List<AppNotification> notifications) {
        JSONArray arr = new JSONArray();
        if (notifications != null) {
            for (AppNotification n : notifications) {
                if (n == null) continue;
                if (arr.length() >= 100) break;
                JSONObject o = new JSONObject();
                try {
                    o.put("title", n.title == null ? "" : n.title);
                    o.put("body", n.body == null ? "" : n.body);
                    o.put("time", n.time);
                    o.put("read", n.read);
                } catch (JSONException ignored) {
                }
                arr.put(o);
            }
        }
        sensitivePrefs.edit().putString(KEY_NOTIFICATIONS, arr.toString()).apply();
    }

    public void addNotification(String title, String body) {
        List<AppNotification> out = new ArrayList<>();
        out.add(new AppNotification(title, body, System.currentTimeMillis(), false));
        out.addAll(getNotifications());
        writeNotifications(out);
    }

    public void markAllNotificationsRead() {
        List<AppNotification> notifications = getNotifications();
        for (AppNotification n : notifications) n.read = true;
        writeNotifications(notifications);
    }

    public int unreadNotificationCount() {
        int count = 0;
        for (AppNotification n : getNotifications()) {
            if (!n.read) count++;
        }
        return count;
    }

    public void clearNotifications() {
        sensitivePrefs.edit().remove(KEY_NOTIFICATIONS).apply();
    }

    // ---- Download settings ----

    /** SAF tree/document URI chosen by the user, or "" for the default. */
    public String getDownloadFolderUri() {
        String v = safeGetString(KEY_DOWNLOAD_FOLDER_URI, "");
        return v == null ? "" : v.trim();
    }

    public void setDownloadFolderUri(String uri) {
        sensitivePrefs.edit().putString(KEY_DOWNLOAD_FOLDER_URI,
                uri == null ? "" : uri.trim()).apply();
    }

    /** Human-readable name of the chosen download folder, or "". */
    public String getDownloadFolderName() {
        String v = safeGetString(KEY_DOWNLOAD_FOLDER_NAME, "");
        return v == null ? "" : v.trim();
    }

    public void setDownloadFolderName(String name) {
        prefs.edit().putString(KEY_DOWNLOAD_FOLDER_NAME,
                name == null ? "" : name.trim()).apply();
    }

    /** Parallel download threads, default 4, clamped to 1..8. */
    public int getDownloadThreads() {
        return Math.max(1, Math.min(8, safeGetInt(KEY_DOWNLOAD_THREADS, 4)));
    }

    public void setDownloadThreads(int threads) {
        prefs.edit().putInt(KEY_DOWNLOAD_THREADS,
                Math.max(1, Math.min(8, threads))).apply();
    }

    // ---- Tweaks ----

    /** "low", "normal" (default) or "high". */
    public String getImageQuality() {
        String v = safeGetString(KEY_IMAGE_QUALITY, "normal");
        if ("low".equals(v) || "high".equals(v)) return v;
        return "normal";
    }

    public void setImageQuality(String quality) {
        String v = ("low".equals(quality) || "high".equals(quality))
                ? quality : "normal";
        prefs.edit().putString(KEY_IMAGE_QUALITY, v).apply();
    }

    /** Auto update-check interval in hours, default 6, clamped to 1..168. */
    public int getAutoCheckIntervalHours() {
        return Math.max(1, Math.min(168, safeGetInt(KEY_AUTO_CHECK_INTERVAL, 6)));
    }

    public void setAutoCheckIntervalHours(int hours) {
        prefs.edit().putInt(KEY_AUTO_CHECK_INTERVAL,
                Math.max(1, Math.min(168, hours))).apply();
    }

    public boolean isNotificationsEnabled() {
        return safeGetBoolean(KEY_NOTIFICATIONS_ENABLED, true);
    }

    public void setNotificationsEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_NOTIFICATIONS_ENABLED, enabled).apply();
    }

    // ---- Downloaded library: newest first, cap 100 ----

    public static class DownloadedApp {
        public String fullName = "";   // owner/repo
        public String tag = "";
        public String fileName = "";
        public String uri = "";
        public long time = 0L;
        public long size = 0L;

        public DownloadedApp() {
        }

        public DownloadedApp(String fullName, String tag, String fileName,
                             String uri, long time, long size) {
            this.fullName = fullName == null ? "" : fullName;
            this.tag = tag == null ? "" : tag;
            this.fileName = fileName == null ? "" : fileName;
            this.uri = uri == null ? "" : uri;
            this.time = time;
            this.size = size;
        }
    }

    public List<DownloadedApp> getDownloaded() {
        List<DownloadedApp> out = new ArrayList<>();
        String raw = safeGetString(KEY_DOWNLOADED, "[]");
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                DownloadedApp app = new DownloadedApp();
                app.fullName = o.isNull("full_name") ? "" : o.optString("full_name", "");
                app.tag = o.isNull("tag") ? "" : o.optString("tag", "");
                app.fileName = o.isNull("file_name") ? "" : o.optString("file_name", "");
                app.uri = o.isNull("uri") ? "" : o.optString("uri", "");
                if (app.fullName == null) app.fullName = "";
                if (app.tag == null) app.tag = "";
                if (app.fileName == null) app.fileName = "";
                if (app.uri == null) app.uri = "";
                if (app.fullName.isEmpty()) continue;
                app.time = o.optLong("time", 0L);
                app.size = o.optLong("size", 0L);
                out.add(app);
            }
        } catch (JSONException e) {
            return new ArrayList<>();
        }
        return out;
    }

    /** Record a download; an existing entry for the same repo+tag is
     *  replaced and moved to the front. */
    public void addDownloaded(String fullName, String tag, String fileName,
                              String uri, long size) {
        if (fullName == null || fullName.trim().isEmpty()) return;
        String name = fullName.trim();
        String cleanTag = tag == null ? "" : tag.trim();
        List<DownloadedApp> out = new ArrayList<>();
        out.add(new DownloadedApp(name, cleanTag,
                fileName == null ? "" : fileName.trim(),
                uri == null ? "" : uri.trim(),
                System.currentTimeMillis(), Math.max(0L, size)));
        for (DownloadedApp existing : getDownloaded()) {
            boolean sameRepo = name.equalsIgnoreCase(existing.fullName);
            boolean sameTag = cleanTag.equals(
                    existing.tag == null ? "" : existing.tag.trim());
            if (!(sameRepo && sameTag)) out.add(existing);
        }
        while (out.size() > 100) out.remove(out.size() - 1);
        JSONArray arr = new JSONArray();
        for (DownloadedApp app : out) {
            JSONObject o = new JSONObject();
            try {
                o.put("full_name", app.fullName == null ? "" : app.fullName);
                o.put("tag", app.tag == null ? "" : app.tag);
                o.put("file_name", app.fileName == null ? "" : app.fileName);
                o.put("uri", app.uri == null ? "" : app.uri);
                o.put("time", app.time);
                o.put("size", app.size);
            } catch (JSONException ignored) {
            }
            arr.put(o);
        }
        sensitivePrefs.edit().putString(KEY_DOWNLOADED, arr.toString()).apply();
    }

    // ---- Personal collections ----
    public static class Collection {
        public String name = "";
        public final List<String> repos = new ArrayList<>();
    }

    public List<Collection> getCollections() {
        List<Collection> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(safeGetString("collections_json", "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                Collection c = new Collection();
                c.name = o.optString("name", "").trim();
                if (c.name.isEmpty()) continue;
                JSONArray repos = o.optJSONArray("repos");
                if (repos != null) {
                    for (int j = 0; j < repos.length(); j++) {
                        String repo = repos.optString(j, "").trim();
                        if (!repo.isEmpty() && !c.repos.contains(repo)) {
                            c.repos.add(repo);
                        }
                    }
                }
                out.add(c);
            }
        } catch (Exception ignored) {}
        return out;
    }

    private void writeCollections(List<Collection> collections) {
        try {
            JSONArray arr = new JSONArray();
            for (Collection c : collections) {
                JSONObject o = new JSONObject();
                o.put("name", c.name);
                o.put("repos", new JSONArray(c.repos));
                arr.put(o);
            }
            prefs.edit().putString("collections_json", arr.toString()).apply();
        } catch (Exception ignored) {}
    }

    public void createCollection(String name) {
        if (name == null || name.trim().isEmpty()) return;
        List<Collection> collections = getCollections();
        for (Collection c : collections) {
            if (c.name.equalsIgnoreCase(name.trim())) return;
        }
        Collection c = new Collection();
        c.name = name.trim();
        collections.add(c);
        writeCollections(collections);
    }

    public void deleteCollection(String name) {
        List<Collection> kept = new ArrayList<>();
        for (Collection c : getCollections()) {
            if (!c.name.equals(name)) kept.add(c);
        }
        writeCollections(kept);
    }

    public void addToCollection(String name, String repo) {
        if (name == null || repo == null || repo.trim().isEmpty()) return;
        List<Collection> collections = getCollections();
        for (Collection c : collections) {
            if (c.name.equals(name)) {
                boolean exists = false;
                for (String r : c.repos) {
                    if (r.equalsIgnoreCase(repo.trim())) exists = true;
                }
                if (!exists) c.repos.add(repo.trim());
            }
        }
        writeCollections(collections);
    }

    public void removeFromCollection(String name, String repo) {
        List<Collection> collections = getCollections();
        for (Collection c : collections) {
            if (c.name.equals(name)) {
                List<String> kept = new ArrayList<>();
                for (String r : c.repos) {
                    if (!r.equalsIgnoreCase(repo)) kept.add(r);
                }
                c.repos.clear();
                c.repos.addAll(kept);
            }
        }
        writeCollections(collections);
    }

    public String exportCollectionJson(String name) {
        try {
            for (Collection c : getCollections()) {
                if (c.name.equals(name)) {
                    JSONObject root = new JSONObject();
                    root.put("app", "Markeb Store");
                    root.put("type", "collection");
                    root.put("name", c.name);
                    root.put("repos", new JSONArray(c.repos));
                    return root.toString(2);
                }
            }
        } catch (Exception ignored) {}
        return "";
    }

    /** Accepts a collection JSON object, or shared text containing one. */
    public boolean importCollectionJson(String text) {
        try {
            int start = text.indexOf('{');
            int end = text.lastIndexOf('}');
            if (start < 0 || end <= start) return false;
            JSONObject root = new JSONObject(text.substring(start, end + 1));
            String name = root.optString("name", "").trim();
            JSONArray repos = root.optJSONArray("repos");
            if (name.isEmpty() || repos == null) return false;
            createCollection(name);
            for (int i = 0; i < repos.length(); i++) {
                String repo = repos.optString(i, "").trim();
                if (repo.contains("/")) addToCollection(name, repo);
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // ---- Weekly report events ----
    public static class WeeklyEvent {
        public String type = "";   // update, download, freed
        public String label = "";
        public long bytes = 0L;
        public long time = 0L;
    }

    public void logWeeklyEvent(String type, String label, long bytes) {
        try {
            JSONArray arr = new JSONArray(
                    safeGetString("weekly_events_json", "[]"));
            JSONArray out = new JSONArray();
            JSONObject o = new JSONObject();
            o.put("type", type == null ? "" : type);
            o.put("label", label == null ? "" : label);
            o.put("bytes", bytes);
            o.put("time", System.currentTimeMillis());
            out.put(o);
            long cutoff = System.currentTimeMillis() - 30L * 24 * 60 * 60 * 1000;
            for (int i = 0; i < arr.length() && out.length() < 200; i++) {
                JSONObject old = arr.optJSONObject(i);
                if (old != null && old.optLong("time", 0L) >= cutoff) out.put(old);
            }
            sensitivePrefs.edit().putString("weekly_events_json", out.toString()).apply();
        } catch (Exception ignored) {}
    }

    public List<WeeklyEvent> getWeeklyEvents(long sinceMs) {
        List<WeeklyEvent> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(
                    safeGetString("weekly_events_json", "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                WeeklyEvent e = new WeeklyEvent();
                e.type = o.optString("type", "");
                e.label = o.optString("label", "");
                e.bytes = o.optLong("bytes", 0L);
                e.time = o.optLong("time", 0L);
                if (e.time >= sinceMs) out.add(e);
            }
        } catch (Exception ignored) {}
        return out;
    }

    // ---- Personal notes per app ----
    public String getNote(String repo) {
        try {
            JSONObject obj = new JSONObject(safeGetString("notes_json", "{}"));
            return obj.optString(repo == null ? "" : repo.toLowerCase(), "");
        } catch (Exception e) { return ""; }
    }
    public void setNote(String repo, String note) {
        try {
            JSONObject obj = new JSONObject(safeGetString("notes_json", "{}"));
            String key = repo == null ? "" : repo.toLowerCase();
            if (note == null || note.trim().isEmpty()) obj.remove(key);
            else obj.put(key, note.trim());
            sensitivePrefs.edit().putString("notes_json", obj.toString()).apply();
        } catch (Exception ignored) {}
    }
    public Map<String, String> getAllNotes() {
        Map<String, String> out = new HashMap<>();
        try {
            JSONObject obj = new JSONObject(safeGetString("notes_json", "{}"));
            Iterator<String> it = obj.keys();
            while (it.hasNext()) {
                String k = it.next();
                out.put(k, obj.optString(k, ""));
            }
        } catch (Exception ignored) {}
        return out;
    }

    // ---- Stars/size history snapshots ----
    public static class Snapshot {
        public long time = 0L;
        public long stars = 0L;
        public long sizeKb = 0L;
    }
    public void recordSnapshot(String repo, long stars, long sizeKb) {
        try {
            String key = "snapshots_" + repo.toLowerCase().replaceAll("[^a-z0-9]", "_");
            JSONArray arr = new JSONArray(safeGetString(key, "[]"));
            long now = System.currentTimeMillis();
            if (arr.length() > 0) {
                JSONObject last = arr.optJSONObject(arr.length() - 1);
                if (last != null && now - last.optLong("time", 0L) < 12L * 3600 * 1000
                        && last.optLong("stars", -1) == stars) return;
            }
            JSONObject o = new JSONObject();
            o.put("time", now); o.put("stars", stars); o.put("size_kb", sizeKb);
            arr.put(o);
            while (arr.length() > 60) arr.remove(0);
            prefsFor(key).edit().putString(key, arr.toString()).apply();
        } catch (Exception ignored) {}
    }
    public List<Snapshot> getSnapshots(String repo) {
        List<Snapshot> out = new ArrayList<>();
        try {
            String key = "snapshots_" + repo.toLowerCase().replaceAll("[^a-z0-9]", "_");
            JSONArray arr = new JSONArray(safeGetString(key, "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                Snapshot s = new Snapshot();
                s.time = o.optLong("time", 0L);
                s.stars = o.optLong("stars", 0L);
                s.sizeKb = o.optLong("size_kb", 0L);
                out.add(s);
            }
        } catch (Exception ignored) {}
        return out;
    }

    // ---- Full activity history ----
    public static class ActivityEntry {
        public String type = "";
        public String label = "";
        public long time = 0L;
    }
    public void logActivity(String type, String label) {
        try {
            JSONArray arr = new JSONArray(safeGetString("activity_json", "[]"));
            JSONArray out = new JSONArray();
            JSONObject o = new JSONObject();
            o.put("type", type == null ? "" : type);
            o.put("label", label == null ? "" : label);
            o.put("time", System.currentTimeMillis());
            out.put(o);
            for (int i = 0; i < arr.length() && out.length() < 500; i++) {
                JSONObject old = arr.optJSONObject(i);
                if (old != null) out.put(old);
            }
            sensitivePrefs.edit().putString("activity_json", out.toString()).apply();
        } catch (Exception ignored) {}
    }
    public List<ActivityEntry> getActivity() {
        List<ActivityEntry> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(safeGetString("activity_json", "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                ActivityEntry e = new ActivityEntry();
                e.type = o.optString("type", "");
                e.label = o.optString("label", "");
                e.time = o.optLong("time", 0L);
                out.add(e);
            }
        } catch (Exception ignored) {}
        return out;
    }
    public void clearActivity() {
        sensitivePrefs.edit().remove("activity_json").apply();
    }

}
