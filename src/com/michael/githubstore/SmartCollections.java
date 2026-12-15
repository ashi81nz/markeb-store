package com.michael.githubstore;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Smart collections (v38): region picks, lightweight apps for weak
 * internet, offline essentials / internet-cut readiness, Persian apps,
 * new-phone quick start, and privacy/security apps with an honest
 * security score.
 *
 * Data comes only from the official GitHub API through GitHubApi
 * (exact-host allowlist, token only to api.github.com) and, in the UI,
 * the official F-Droid search API. Cache-first with a 24h TTL and stale
 * copy served offline, so opening a collection is instant and never
 * hangs on a Galaxy A05s. Rankings are transparent estimates from real
 * GitHub numbers (stars, forks, watchers, latest-release APK downloads
 * and APK size, recent activity); unknown values stay unknown; no count is invented. Installs still pass the signer/hash/policy gate.
 */
public final class SmartCollections {

    private SmartCollections() {}

    public static final String REGION = "region";
    public static final String LIGHT = "light";
    public static final String OFFLINE = "offline";
    public static final String PERSIAN = "persian";
    public static final String QUICKSTART = "quickstart";
    public static final String PRIVACY = "privacy";

    public static final String[] IDS = {
            REGION, LIGHT, OFFLINE, PERSIAN, QUICKSTART, PRIVACY};

    public static final long TTL_MS = 24L * 60 * 60 * 1000;

    public static class Entry {
        public GitHubApi.Repo repo;
        /** Latest-release APK downloads; -1 = not measured. */
        public long downloads = -1;
        /** Smallest APK asset size in bytes; 0 = unknown. */
        public long apkSize = 0;
        public int apkAssets = 0;
        public String releaseTag = "";
        public String tags = "";
        public int featureScore = 0;
        /** Transparent 0-100 estimate; see securityScore(). */
        public int securityScore = 0;
    }

    public static class Result {
        public final List<Entry> entries = new ArrayList<>();
        public long fetchedAt = 0;
        public boolean stale = false;
        public int queriesRun = 0;
        public int queriesFailed = 0;
    }

    private static class Def {
        final String[][] queries;
        final String[] seeds;
        final String[] relevance;
        final String[][] tagWords;
        Def(String[][] q, String[] s, String[] r, String[][] t) {
            queries = q; seeds = s; relevance = r; tagWords = t;
        }
    }

    private static final Object LOCK = new Object();
    private static boolean refreshing = false;

    // ---------- definitions ----------

    private static Def def(String id, String regionCode) {
        if (LIGHT.equals(id)) return new Def(new String[][]{
                {"topic:android lightweight", "stars"},
                {"android lightweight app", "updated"},
                {"topic:android minimal app", "stars"},
                {"android small size app foss", "stars"},
                {"topic:android lite", "updated"}},
            new String[]{"FossifyOrg/Gallery", "FossifyOrg/Calendar",
                    "FossifyOrg/Contacts", "FossifyOrg/File-Manager",
                    "gsantner/markor", "AntennaPod/AntennaPod",
                    "organicmaps/organicmaps", "beemdevelopment/Aegis"},
            new String[]{"lightweight", "light", "minimal", "small",
                    "lite", "fast", "simple", "fossify", "offline"},
            new String[][]{{"Lightweight", "lightweight"},
                    {"Minimal", "minimal"}, {"Lite", "lite"},
                    {"Fast", "fast"}, {"Offline", "offline"}});
        if (OFFLINE.equals(id)) return new Def(new String[][]{
                {"topic:android offline", "stars"},
                {"android offline maps", "stars"},
                {"android offline dictionary OR wikipedia", "updated"},
                {"topic:android offline-first", "stars"},
                {"android offline reader OR notes", "updated"}},
            new String[]{"organicmaps/organicmaps", "osmandapp/OsmAnd",
                    "kiwix/kiwix-android", "gsantner/markor",
                    "TeamNewPipe/NewPipe", "AntennaPod/AntennaPod",
                    "FossifyOrg/File-Manager", "Kunzisoft/KeePassDX",
                    "beemdevelopment/Aegis", "nextcloud/android"},
            new String[]{"offline", "maps", "dictionary", "wikipedia",
                    "reader", "notes", "download", "local"},
            new String[][]{{"Offline", "offline"}, {"Maps", "map"},
                    {"Dictionary", "dictionary"}, {"Reader", "reader"},
                    {"Local", "local"}});
        if (PERSIAN.equals(id)) return new Def(new String[][]{
                {"topic:android persian", "stars"},
                {"android persian farsi app", "updated"},
                {"topic:android farsi", "stars"},
                {"android persian calendar", "stars"},
                {"android farsi keyboard OR dictionary", "updated"}},
            new String[]{},
            new String[]{"persian", "farsi", "iran", "jalali",
                    "shamsi", "فارسی", "ایران"},
            new String[][]{{"Persian", "persian"}, {"Farsi", "farsi"},
                    {"Jalali", "jalali"}, {"Iran", "iran"}});
        if (QUICKSTART.equals(id)) return new Def(new String[][]{
                {"topic:android browser", "stars"},
                {"topic:android messenger", "stars"},
                {"topic:android password manager", "updated"},
                {"topic:android media player", "stars"},
                {"topic:android file manager", "stars"}},
            new String[]{"mozilla-mobile/firefox-android",
                    "signalapp/Signal-Android", "bitwarden/mobile",
                    "TeamNewPipe/NewPipe", "organicmaps/organicmaps",
                    "thunderbird/thunderbird-android",
                    "AntennaPod/AntennaPod", "nextcloud/android",
                    "FossifyOrg/Gallery", "Kunzisoft/KeePassDX"},
            new String[]{"browser", "messenger", "password", "media",
                    "player", "file", "mail", "maps", "gallery",
                    "notes", "android"},
            new String[][]{{"Browser", "browser"},
                    {"Messenger", "messenger"}, {"Password", "password"},
                    {"Media", "media"}, {"Mail", "mail"},
                    {"Maps", "map"}});
        if (PRIVACY.equals(id)) return new Def(new String[][]{
                {"topic:android privacy", "stars"},
                {"topic:android security", "stars"},
                {"android encrypted messenger", "updated"},
                {"topic:android password manager", "stars"},
                {"android privacy browser OR vpn", "updated"}},
            new String[]{"signalapp/Signal-Android", "bitwarden/mobile",
                    "mullvad/mullvadvpn-app", "guardianproject/orbot",
                    "briar/briar", "Kunzisoft/KeePassDX",
                    "beemdevelopment/Aegis", "element-hq/element-android",
                    "mozilla-mobile/firefox-android"},
            new String[]{"privacy", "security", "encrypted",
                    "encryption", "password", "vpn", "tor", "secure",
                    "anonymous", "tracker"},
            new String[][]{{"Encrypted", "encrypt"},
                    {"Privacy", "privacy"}, {"Security", "security"},
                    {"Tor", "tor"}, {"VPN", "vpn"},
                    {"Password", "password"}, {"Anonymous", "anonymous"}});
        // Region picks: language/country-aware discovery. GitHub has no
        // per-country download stats, so this is by description language,
        // topics and country terms — labelled honestly in the UI.
        String lang = regionLanguage(regionCode);
        String country = regionCountryName(regionCode);
        return new Def(new String[][]{
                {"topic:android " + lang, "stars"},
                {"android " + lang + " app", "updated"},
                {"topic:android " + country.toLowerCase(Locale.US), "stars"},
                {"android " + country.toLowerCase(Locale.US), "updated"},
                {"topic:android-app", "stars"}},
            new String[]{},
            new String[]{lang, country.toLowerCase(Locale.US), "android"},
            new String[][]{{"Local language", lang},
                    {"Country", country.toLowerCase(Locale.US)}});
    }

    static String regionLanguage(String code) {
        if (code == null) return "english";
        switch (code.toUpperCase(Locale.US)) {
            case "IR": case "AF": return "persian";
            case "TR": return "turkish";
            case "AE": case "SA": case "IQ": return "arabic";
            case "PK": return "urdu";
            case "IN": return "hindi";
            case "CN": return "chinese";
            case "JP": return "japanese";
            case "KR": return "korean";
            case "RU": return "russian";
            case "BR": case "PT": return "portuguese";
            case "ES": return "spanish";
            case "DE": return "german";
            case "FR": return "french";
            case "IT": return "italian";
            default: return "english";
        }
    }

    static String regionCountryName(String code) {
        if (code == null) return "global";
        switch (code.toUpperCase(Locale.US)) {
            case "IR": return "Iran";
            case "US": return "USA";
            case "GB": return "UK";
            case "DE": return "Germany";
            case "FR": return "France";
            case "TR": return "Turkey";
            case "AE": return "UAE";
            case "SA": return "Saudi";
            case "IQ": return "Iraq";
            case "AF": return "Afghanistan";
            case "PK": return "Pakistan";
            case "IN": return "India";
            case "CN": return "China";
            case "JP": return "Japan";
            case "KR": return "Korea";
            case "RU": return "Russia";
            case "BR": return "Brazil";
            case "ES": return "Spain";
            case "PT": return "Portugal";
            case "IT": return "Italy";
            case "CA": return "Canada";
            case "AU": return "Australia";
            default: return "global";
        }
    }

    /** F-Droid search words per collection (official search API). */
    public static String fdroidQuery(String id, String regionCode) {
        if (LIGHT.equals(id)) return "lightweight";
        if (OFFLINE.equals(id)) return "offline";
        if (PERSIAN.equals(id)) return "persian";
        if (QUICKSTART.equals(id)) return "browser";
        if (PRIVACY.equals(id)) return "privacy";
        return regionLanguage(regionCode);
    }

    // ---------- loading ----------

    private static String cacheKey(String id, String regionCode) {
        return "smartcol_v1_" + id + "_"
                + (REGION.equals(id) ? safeRegion(regionCode) : "all");
    }

    private static String safeRegion(String code) {
        if (code == null || !code.matches("[A-Z]{2}|GLOBAL")) return "GLOBAL";
        return code;
    }

    public static boolean refreshDue(Store store, String id, String region) {
        try {
            long last = store.getLongPref(
                    "smartcol_last_" + cacheKey(id, region), 0);
            return System.currentTimeMillis() - last >= TTL_MS;
        } catch (Throwable t) {
            return true;
        }
    }

    /** One rotating collection per day in the background, so daily
     *  refresh stays inside the GitHub search rate limit. */
    public static void dailyBackgroundRefresh(Store store, String region) {
        try {
            int day = (int) (System.currentTimeMillis() / TTL_MS);
            String id = IDS[Math.abs(day) % IDS.length];
            if (refreshDue(store, id, region)) load(store, id, region, false);
        } catch (Throwable ignored) {}
    }

    public static Result cached(Store store, String id, String region) {
        try {
            String[] disk = store.readDiskCache(cacheKey(id, region));
            if (disk == null) return null;
            long age = Long.parseLong(disk[0]);
            Result r = fromJson(disk[1]);
            if (r.entries.isEmpty()) return null;
            r.stale = age > TTL_MS;
            r.fetchedAt = System.currentTimeMillis() - age;
            return r;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Cache-first daily load. Blocking; call off the UI thread. */
    public static Result load(Store store, String id, String region,
                              boolean force) {
        Result cache = cached(store, id, region);
        if (!force && cache != null && !cache.stale) return cache;
        synchronized (LOCK) {
            if (refreshing) return cache;
            refreshing = true;
        }
        try {
            Def def = def(id, region);
            GitHubApi api = new GitHubApi(store.getToken());
            Map<String, Entry> byName = new LinkedHashMap<>();
            Result result = new Result();
            for (String[] q : def.queries) {
                try {
                    List<GitHubApi.Repo> repos =
                            api.searchRepositories(q[0], q[1], 30);
                    result.queriesRun++;
                    for (GitHubApi.Repo repo : repos) {
                        addIfRelevant(byName, repo, def, false);
                    }
                } catch (Throwable t) {
                    result.queriesFailed++;
                }
            }
            int seedBudget = store.isSignedIn() ? def.seeds.length : 8;
            for (String seed : def.seeds) {
                if (seedBudget <= 0) break;
                if (byName.containsKey(seed.toLowerCase(Locale.US))) continue;
                seedBudget--;
                try {
                    GitHubApi.Repo repo = api.repoDetails(seed);
                    if (repo != null) addIfRelevant(byName, repo, def, true);
                } catch (Throwable ignored) {}
            }
            List<Entry> entries = new ArrayList<>(byName.values());
            for (Entry e : entries) scoreEntry(e, def);
            Collections.sort(entries, (a, b) -> Double.compare(
                    preliminary(b, id), preliminary(a, id)));
            int enrich = Math.min(entries.size(),
                    store.isSignedIn() ? 24 : 16);
            for (int i = 0; i < enrich; i++) {
                Entry e = entries.get(i);
                try {
                    GitHubApi.Release rel = api.latestRelease(e.repo.fullName);
                    if (rel != null) {
                        long sum = 0;
                        long smallest = 0;
                        for (GitHubApi.Asset a : rel.apkAssets) {
                            sum += Math.max(0, a.downloadCount);
                            if (a.size > 0 && (smallest == 0
                                    || a.size < smallest)) {
                                smallest = a.size;
                            }
                        }
                        e.downloads = sum;
                        e.apkSize = smallest;
                        e.apkAssets = rel.apkAssets.size();
                        e.releaseTag = rel.tag == null ? "" : rel.tag;
                    } else {
                        e.downloads = 0;
                    }
                } catch (Throwable ignored) {
                    // downloads/apkSize stay unknown, never invented.
                }
                scoreEntry(e, def);
            }
            if (entries.isEmpty()) return cache;
            result.entries.addAll(entries);
            result.fetchedAt = System.currentTimeMillis();
            try {
                store.writeDiskCache(cacheKey(id, region), toJson(result));
                store.setLongPref("smartcol_last_" + cacheKey(id, region),
                        result.fetchedAt);
            } catch (Throwable ignored) {}
            return result;
        } catch (Throwable t) {
            return cache;
        } finally {
            synchronized (LOCK) { refreshing = false; }
        }
    }

    private static void addIfRelevant(Map<String, Entry> byName,
                                      GitHubApi.Repo repo, Def def,
                                      boolean seed) {
        if (repo == null || repo.fullName == null || repo.fullName.isEmpty()) {
            return;
        }
        if (repo.archived && !seed) return;
        if (!seed && !isRelevant(repo, def)) return;
        String key = repo.fullName.toLowerCase(Locale.US);
        Entry existing = byName.get(key);
        if (existing == null) {
            Entry e = new Entry();
            e.repo = repo;
            byName.put(key, e);
        } else if (repo.stars > existing.repo.stars) {
            existing.repo = repo;
        }
    }

    static boolean isRelevant(GitHubApi.Repo repo, Def def) {
        String hay = haystack(repo);
        for (String k : def.relevance) {
            if (hay.contains(k.toLowerCase(Locale.US))) return true;
        }
        return false;
    }

    private static String haystack(GitHubApi.Repo r) {
        return ((r.fullName == null ? "" : r.fullName) + " "
                + (r.description == null ? "" : r.description) + " "
                + (r.topics == null ? "" : r.topics))
                .toLowerCase(Locale.US);
    }

    static void scoreEntry(Entry e, Def def) {
        GitHubApi.Repo r = e.repo;
        String hay = haystack(r);
        List<String> tags = new ArrayList<>();
        for (String[] p : def.tagWords) {
            if (hay.contains(p[1].toLowerCase(Locale.US))) tags.add(p[0]);
        }
        e.tags = String.join(", ", tags);
        int feature = tags.size() * 14;
        if (r.description != null) {
            feature += Math.min(20, r.description.length() / 12);
        }
        if (r.topics != null && !r.topics.isEmpty()) {
            feature += Math.min(15, r.topics.split(",").length * 3);
        }
        if (r.homepage != null && !r.homepage.isEmpty()) feature += 5;
        if (r.license != null && !r.license.isEmpty()) feature += 5;
        if (e.apkAssets > 0) feature += Math.min(10, e.apkAssets * 2);
        e.featureScore = Math.min(100, feature);
        e.securityScore = securityScore(e);
    }

    /**
     * Transparent security estimate (not a guarantee and not an audit):
     * open licence, privacy/encryption signals in public metadata,
     * popularity, recent activity, official-release APK presence.
     * Tracker/ads words lower it. The install-time signer/hash/policy
     * gate and APK scan remain the real check.
     */
    static int securityScore(Entry e) {
        GitHubApi.Repo r = e.repo;
        String hay = haystack(r);
        int s = 35;
        if (r.license != null && !r.license.isEmpty()) s += 15;
        if (hay.contains("privacy")) s += 10;
        if (hay.contains("encrypt")) s += 12;
        if (hay.contains("security") || hay.contains("secure")) s += 8;
        if (hay.contains("open source") || hay.contains("foss")
                || hay.contains("free and open")) s += 8;
        if (hay.contains("no tracking") || hay.contains("no trackers")
                || hay.contains("tracker-free")) s += 8;
        if (hay.contains("ads") || hay.contains("analytics")
                || hay.contains("tracking")) s -= 10;
        s += (int) Math.min(10, Math.log10(r.stars + 1) * 2);
        double days = IranVpn.ageDays(r.pushedAt, System.currentTimeMillis());
        if (days <= 90) s += 6;
        else if (days > 730) s -= 8;
        if (e.apkAssets > 0) s += 4;
        if (r.archived) s -= 15;
        return Math.max(0, Math.min(100, s));
    }

    private static double preliminary(Entry e, String id) {
        return score(e, id, System.currentTimeMillis());
    }

    /** Ranked copy, max 40. */
    public static List<Entry> rank(List<Entry> entries, String id) {
        List<Entry> out = new ArrayList<>();
        if (entries == null) return out;
        out.addAll(entries);
        long now = System.currentTimeMillis();
        Collections.sort(out, (a, b) -> Double.compare(
                score(b, id, now), score(a, id, now)));
        if (out.size() > 40) out = new ArrayList<>(out.subList(0, 40));
        return out;
    }

    static double score(Entry e, String id, long now) {
        GitHubApi.Repo r = e.repo;
        double stars = Math.log10(r.stars + 1);
        double forks = Math.log10(r.forks + 1);
        double downloads = e.downloads < 0 ? 0 : Math.log10(e.downloads + 1);
        double activity = IranVpn.activityScore(r.pushedAt, now);
        double base = stars * 3 + downloads * 2 + forks + activity * 2
                + e.featureScore / 25.0 + (r.archived ? -5 : 0);
        if (LIGHT.equals(id)) {
            // Measured APK size dominates when known; unknown size is
            // neutral, never treated as tiny.
            double sizeBonus = e.apkSize > 0
                    ? Math.max(0, 6 - Math.log10(e.apkSize / 1024.0)) : 0;
            return base + sizeBonus * 2;
        }
        if (PRIVACY.equals(id)) {
            return base + e.securityScore / 8.0;
        }
        if (OFFLINE.equals(id) || PERSIAN.equals(id)) {
            return base + e.featureScore / 12.0;
        }
        return base;
    }

    // ---------- cache JSON ----------

    static String toJson(Result result) {
        try {
            JSONObject root = new JSONObject();
            root.put("fetchedAt", result.fetchedAt);
            JSONArray arr = new JSONArray();
            for (Entry e : result.entries) {
                GitHubApi.Repo r = e.repo;
                JSONObject o = new JSONObject();
                o.put("fullName", r.fullName);
                o.put("description", r.description);
                o.put("stars", r.stars);
                o.put("forks", r.forks);
                o.put("language", r.language);
                o.put("ownerLogin", r.ownerLogin);
                o.put("avatarUrl", r.avatarUrl);
                o.put("createdAt", r.createdAt);
                o.put("updatedAt", r.updatedAt);
                o.put("pushedAt", r.pushedAt);
                o.put("defaultBranch", r.defaultBranch);
                o.put("license", r.license);
                o.put("topics", r.topics);
                o.put("archived", r.archived);
                o.put("ownerType", r.ownerType);
                o.put("watchers", r.watchers);
                o.put("openIssues", r.openIssues);
                o.put("homepage", r.homepage);
                o.put("sizeKb", r.sizeKb);
                o.put("downloads", e.downloads);
                o.put("apkSize", e.apkSize);
                o.put("apkAssets", e.apkAssets);
                o.put("releaseTag", e.releaseTag);
                o.put("tags", e.tags);
                o.put("featureScore", e.featureScore);
                o.put("securityScore", e.securityScore);
                arr.put(o);
            }
            root.put("entries", arr);
            return root.toString();
        } catch (Throwable t) {
            return "";
        }
    }

    static Result fromJson(String json) {
        Result result = new Result();
        try {
            JSONObject root = new JSONObject(json);
            result.fetchedAt = root.optLong("fetchedAt", 0);
            JSONArray arr = root.optJSONArray("entries");
            if (arr == null) return result;
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                GitHubApi.Repo r = new GitHubApi.Repo();
                r.fullName = o.optString("fullName", "");
                if (r.fullName.isEmpty()) continue;
                r.description = o.optString("description", "");
                r.stars = o.optLong("stars", 0);
                r.forks = o.optLong("forks", 0);
                r.language = o.optString("language", "");
                r.ownerLogin = o.optString("ownerLogin", "");
                r.avatarUrl = o.optString("avatarUrl", "");
                r.createdAt = o.optString("createdAt", "");
                r.updatedAt = o.optString("updatedAt", "");
                r.pushedAt = o.optString("pushedAt", "");
                r.defaultBranch = o.optString("defaultBranch", "");
                r.license = o.optString("license", "");
                r.topics = o.optString("topics", "");
                r.archived = o.optBoolean("archived", false);
                r.ownerType = o.optString("ownerType", "");
                r.watchers = o.optLong("watchers", 0);
                r.openIssues = o.optLong("openIssues", 0);
                r.homepage = o.optString("homepage", "");
                r.sizeKb = o.optLong("sizeKb", 0);
                Entry e = new Entry();
                e.repo = r;
                e.downloads = o.optLong("downloads", -1);
                e.apkSize = o.optLong("apkSize", 0);
                e.apkAssets = o.optInt("apkAssets", 0);
                e.releaseTag = o.optString("releaseTag", "");
                e.tags = o.optString("tags", "");
                e.featureScore = o.optInt("featureScore", 0);
                e.securityScore = o.optInt("securityScore", 0);
                result.entries.add(e);
            }
        } catch (Throwable ignored) {}
        return result;
    }
}
