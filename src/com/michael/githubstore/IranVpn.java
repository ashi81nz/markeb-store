package com.michael.githubstore;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Iran-region VPN / proxy-client discovery (v37).
 *
 * Daily, cache-first analysis of GitHub for Android VPN and proxy
 * clients useful to users in Iran. Data comes only from the official
 * GitHub API through GitHubApi (exact-host allowlist, token only to
 * api.github.com). Rankings are transparent estimates built from real
 * GitHub numbers (stars, forks, watchers, latest-release APK download
 * counts, recent activity); GitHub publishes no per-repo view count,
 * so "most viewed" is an explicitly labelled popularity estimate and no
 * count is ever invented.
 */
public final class IranVpn {

    private IranVpn() {}

    public static final String CACHE_KEY = "iran_vpn_v1";
    public static final long TTL_MS = 24L * 60 * 60 * 1000;
    public static final String PREF_LAST_REFRESH = "iran_vpn_last_refresh";
    public static final String PREF_AI_SUMMARY = "iran_vpn_ai_summary";
    public static final String PREF_AI_SUMMARY_AT = "iran_vpn_ai_summary_at";

    /** One ranked client: the repo plus measured/derived metrics. */
    public static class Entry {
        public GitHubApi.Repo repo;
        /** Latest-release APK download count; -1 = not measured. */
        public long downloads = -1;
        public int apkAssets = 0;
        public String releaseTag = "";
        public String releaseAt = "";
        /** Comma-joined protocol/feature tags found in public metadata. */
        public String protocols = "";
        public int featureScore = 0;
    }

    public static class Result {
        public final List<Entry> entries = new ArrayList<>();
        public long fetchedAt = 0;
        public boolean fromCache = false;
        public boolean stale = false;
        public int queriesRun = 0;
        public int queriesFailed = 0;
    }

    // Bounded query set: unauthenticated GitHub search allows about
    // 10 requests/minute/IP, so a daily refresh stays within it.
    // Sort alternates stars/updated so both established and brand-new
    // clients are discovered.
    static final String[][] QUERIES = {
        {"topic:android vpn", "stars"},
        {"v2ray android client", "updated"},
        {"xray android client", "stars"},
        {"sing-box android", "updated"},
        {"wireguard android client", "stars"},
        {"shadowsocks android", "updated"},
        {"hysteria2 OR tuic android proxy", "stars"},
        {"psiphon OR lantern OR amnezia android", "updated"},
        {"topic:android proxy reality", "stars"},
        {"clash OR nekoray OR hiddify android", "updated"},
    };

    /** Well-known clients seeded by name so the best tools are never
     *  missed just because a search page did not surface them. Only
     *  fetched (repo details) when search did not already find them. */
    static final String[] SEED_REPOS = {
        "2dust/v2rayNG",
        "MatsuriDayo/NekoBoxForAndroid",
        "hiddify/hiddify-app",
        "amnezia-vpn/amnezia-client",
        "shadowsocks/shadowsocks-android",
        "WireGuard/wireguard-android",
        "MetaCubeX/ClashMetaForAndroid",
        "SagerNet/SagerNet",
        "getlantern/lantern",
        "guardianproject/orbot",
        "KaringX/karing",
        "dyhkwong/Exclave",
    };

    private static final String[] RELEVANCE = {
        "vpn", "proxy", "v2ray", "xray", "sing-box", "singbox",
        "wireguard", "shadowsocks", "hysteria", "tuic", "amnezia",
        "psiphon", "lantern", "reality", "trojan", "outline",
        "openvpn", "ikev2", "warp", "clash", "nekoray", "hiddify",
        "orbot", "tor", "dnscrypt", "socks", "vless", "vmess",
        "freedom", "censorship", "anti-censorship", "gfw",
    };

    private static final String[][] PROTOCOL_TAGS = {
        {"VLESS", "vless"}, {"VMess", "vmess"}, {"Reality", "reality"},
        {"Xray", "xray"}, {"sing-box", "sing-box"},
        {"WireGuard", "wireguard"}, {"AmneziaWG", "amnezia"},
        {"Shadowsocks", "shadowsocks"}, {"Hysteria2", "hysteria"},
        {"TUIC", "tuic"}, {"Trojan", "trojan"}, {"OpenVPN", "openvpn"},
        {"IKEv2", "ikev2"}, {"Tor", "orbot"}, {"Clash", "clash"},
        {"Psiphon", "psiphon"}, {"Lantern", "lantern"},
        {"Outline", "outline"}, {"WARP", "warp"}, {"SOCKS", "socks"},
    };

    private static final Object REFRESH_LOCK = new Object();
    private static boolean refreshing = false;

    public static boolean isRefreshing() {
        synchronized (REFRESH_LOCK) { return refreshing; }
    }

    /** True when the user's region is Iran (explicit setting, or the
     *  phone locale country when the setting is automatic). */
    public static boolean isIranRegion(Store store) {
        try {
            String r = store.getStringPref("region", "");
            if (r != null && !r.isEmpty()) return "IR".equals(r);
            String c = Locale.getDefault().getCountry();
            return "IR".equalsIgnoreCase(c == null ? "" : c);
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean refreshDue(Store store) {
        try {
            long last = store.getLongPref(PREF_LAST_REFRESH, 0);
            return System.currentTimeMillis() - last >= TTL_MS;
        } catch (Throwable t) {
            return true;
        }
    }

    /** Cached result (fresh or stale), or null when never fetched. */
    public static Result cached(Store store) {
        try {
            String[] disk = store.readDiskCache(CACHE_KEY);
            if (disk == null) return null;
            long age = Long.parseLong(disk[0]);
            Result r = fromJson(disk[1]);
            if (r.entries.isEmpty()) return null;
            r.fromCache = true;
            r.stale = age > TTL_MS;
            r.fetchedAt = System.currentTimeMillis() - age;
            return r;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Daily refresh. Cache-first: a fresh (<24h) cache is returned
     * without any network call unless force is set. On network
     * failure the stale cache is returned instead of an error, so
     * the section never hangs or empties. Blocking; call off-UI.
     */
    public static Result load(Store store, boolean force) {
        Result cache = cached(store);
        if (!force && cache != null && !cache.stale) return cache;
        synchronized (REFRESH_LOCK) {
            if (refreshing) return cache;
            refreshing = true;
        }
        try {
            GitHubApi api = new GitHubApi(store.getToken());
            Map<String, Entry> byName = new LinkedHashMap<>();
            Result result = new Result();
            for (String[] q : QUERIES) {
                try {
                    List<GitHubApi.Repo> repos =
                            api.searchRepositories(q[0], q[1], 30);
                    result.queriesRun++;
                    for (GitHubApi.Repo repo : repos) {
                        addIfRelevant(byName, repo);
                    }
                } catch (Throwable t) {
                    result.queriesFailed++;
                }
            }
            // Seed the best-known clients search may have missed.
            int seedBudget = store.isSignedIn() ? SEED_REPOS.length : 8;
            for (String seed : SEED_REPOS) {
                if (seedBudget <= 0) break;
                if (byName.containsKey(seed.toLowerCase(Locale.US))) continue;
                seedBudget--;
                try {
                    GitHubApi.Repo repo = api.repoDetails(seed);
                    if (repo != null) addIfRelevant(byName, repo, true);
                } catch (Throwable ignored) {
                    // A renamed/removed seed must not break the refresh.
                }
            }
            List<Entry> entries = new ArrayList<>(byName.values());
            for (Entry e : entries) scoreFeatures(e);
            // Measure real latest-release APK downloads for the
            // strongest candidates only (bounded API use).
            Collections.sort(entries, (a, b) ->
                    Double.compare(preliminaryScore(b), preliminaryScore(a)));
            int enrich = Math.min(entries.size(),
                    store.isSignedIn() ? 30 : 20);
            for (int i = 0; i < enrich; i++) {
                Entry e = entries.get(i);
                try {
                    GitHubApi.Release rel = api.latestRelease(e.repo.fullName);
                    if (rel != null) {
                        long sum = 0;
                        for (GitHubApi.Asset a : rel.apkAssets) {
                            sum += Math.max(0, a.downloadCount);
                        }
                        e.downloads = sum;
                        e.apkAssets = rel.apkAssets.size();
                        e.releaseTag = rel.tag == null ? "" : rel.tag;
                        e.releaseAt = rel.publishedAt == null
                                ? "" : rel.publishedAt;
                    } else {
                        e.downloads = 0;
                    }
                } catch (Throwable ignored) {
                    // Keep downloads = -1 (unknown), never invent a count.
                }
            }
            if (entries.isEmpty()) return cache;
            result.entries.addAll(entries);
            result.fetchedAt = System.currentTimeMillis();
            try {
                store.writeDiskCache(CACHE_KEY, toJson(result));
                store.setLongPref(PREF_LAST_REFRESH, result.fetchedAt);
            } catch (Throwable ignored) {}
            return result;
        } catch (Throwable t) {
            return cache;
        } finally {
            synchronized (REFRESH_LOCK) { refreshing = false; }
        }
    }

    private static void addIfRelevant(Map<String, Entry> byName,
                                      GitHubApi.Repo repo) {
        addIfRelevant(byName, repo, false);
    }

    private static void addIfRelevant(Map<String, Entry> byName,
                                      GitHubApi.Repo repo, boolean seed) {
        if (repo == null || repo.fullName == null || repo.fullName.isEmpty()) {
            return;
        }
        if (repo.archived && !seed) return;
        if (!seed && !isRelevant(repo)) return;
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

    static boolean isRelevant(GitHubApi.Repo repo) {
        String hay = ((repo.fullName == null ? "" : repo.fullName) + " "
                + (repo.description == null ? "" : repo.description) + " "
                + (repo.topics == null ? "" : repo.topics))
                .toLowerCase(Locale.US);
        for (String k : RELEVANCE) {
            if (hay.contains(k)) return true;
        }
        return false;
    }

    static void scoreFeatures(Entry e) {
        GitHubApi.Repo r = e.repo;
        String hay = ((r.fullName == null ? "" : r.fullName) + " "
                + (r.description == null ? "" : r.description) + " "
                + (r.topics == null ? "" : r.topics))
                .toLowerCase(Locale.US);
        List<String> tags = new ArrayList<>();
        for (String[] p : PROTOCOL_TAGS) {
            if (hay.contains(p[1])) tags.add(p[0]);
        }
        e.protocols = String.join(", ", tags);
        int score = tags.size() * 12;
        if (r.description != null) {
            score += Math.min(20, r.description.length() / 12);
        }
        if (r.topics != null && !r.topics.isEmpty()) {
            score += Math.min(15, r.topics.split(",").length * 3);
        }
        if (r.homepage != null && !r.homepage.isEmpty()) score += 5;
        if (r.license != null && !r.license.isEmpty()) score += 5;
        if (e.apkAssets > 0) score += Math.min(10, e.apkAssets * 2);
        e.featureScore = Math.min(100, score);
    }

    // ---------- Ranking (transparent estimates from real numbers) ----------

    public static final String CAT_BEST = "best";
    public static final String CAT_HOT = "hot";
    public static final String CAT_NEW = "new";
    public static final String CAT_DOWNLOADS = "downloads";
    public static final String CAT_VIEWED = "viewed";
    public static final String CAT_TRENDING = "trending";
    public static final String CAT_FEATURES = "features";

    /** periodDays: 1, 7, 30, 365. Returns a ranked copy (max 40). */
    public static List<Entry> rank(List<Entry> entries, String category,
                                   int periodDays) {
        List<Entry> out = new ArrayList<>();
        if (entries == null) return out;
        long now = System.currentTimeMillis();
        for (Entry e : entries) {
            if (CAT_NEW.equals(category)
                    && ageDays(e.repo.createdAt, now) > periodDays) {
                continue;
            }
            if ((CAT_HOT.equals(category) || CAT_TRENDING.equals(category))
                    && ageDays(e.repo.pushedAt, now) > periodDays) {
                continue;
            }
            if (CAT_DOWNLOADS.equals(category) && e.downloads < 0) continue;
            out.add(e);
        }
        // A very narrow window (e.g. "new today") can legitimately be
        // empty; widen to the freshest entries rather than showing a
        // blank section, and the UI labels the window honestly.
        if (out.size() < 5 && !CAT_DOWNLOADS.equals(category)) {
            out = new ArrayList<>(entries);
        }
        final long nowF = now;
        Comparator<Entry> cmp = (a, b) -> Double.compare(
                score(b, category, periodDays, nowF),
                score(a, category, periodDays, nowF));
        Collections.sort(out, cmp);
        if (out.size() > 40) out = new ArrayList<>(out.subList(0, 40));
        return out;
    }

    static double score(Entry e, String category, int periodDays, long now) {
        GitHubApi.Repo r = e.repo;
        double stars = Math.log10(r.stars + 1);
        double forks = Math.log10(r.forks + 1);
        double watchers = Math.log10(r.watchers + 1);
        double downloads = e.downloads < 0 ? 0
                : Math.log10(e.downloads + 1);
        double activity = activityScore(r.pushedAt, now);
        double periodActivity = ageDays(r.pushedAt, now) <= periodDays
                ? 1.0 : 0.25;
        if (CAT_HOT.equals(category)) {
            return activity * 4 + stars * 2 + downloads + forks;
        }
        if (CAT_NEW.equals(category)) {
            double age = Math.max(0, ageDays(r.createdAt, now));
            return (periodDays - Math.min(age, periodDays)) * 2
                    + stars + activity;
        }
        if (CAT_DOWNLOADS.equals(category)) {
            return downloads * 4 + stars;
        }
        if (CAT_VIEWED.equals(category)) {
            // Popularity proxy only: GitHub has no public view count.
            return watchers * 3 + stars * 2 + forks * 1.5 + downloads;
        }
        if (CAT_TRENDING.equals(category)) {
            return activity * 3 + stars * 2 + forks + downloads
                    + periodActivity * 2;
        }
        if (CAT_FEATURES.equals(category)) {
            return e.featureScore / 10.0 + stars + activity;
        }
        // Best overall.
        return stars * 3 + downloads * 2 + forks + watchers
                + activity * 2 + e.featureScore / 25.0
                + (r.archived ? -5 : 0);
    }

    private static double preliminaryScore(Entry e) {
        return Math.log10(e.repo.stars + 1) * 3
                + Math.log10(e.repo.forks + 1)
                + activityScore(e.repo.pushedAt, System.currentTimeMillis());
    }

    /** 0..~3, decaying with days since last push. */
    static double activityScore(String pushedAt, long now) {
        double days = ageDays(pushedAt, now);
        if (days < 0) return 0;
        if (days <= 1) return 3;
        if (days <= 7) return 2.5;
        if (days <= 30) return 2;
        if (days <= 90) return 1.2;
        if (days <= 365) return 0.6;
        return 0.2;
    }

    static double ageDays(String iso, long now) {
        long t = parseIso(iso);
        if (t <= 0) return 1_000_000;
        return Math.max(0, (now - t) / 86400000.0);
    }

    static long parseIso(String iso) {
        if (iso == null || iso.length() < 10) return 0;
        try {
            SimpleDateFormat f = new SimpleDateFormat(
                    "yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
            f.setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
            return f.parse(iso).getTime();
        } catch (Throwable t) {
            try {
                SimpleDateFormat f = new SimpleDateFormat(
                        "yyyy-MM-dd", Locale.US);
                return f.parse(iso.substring(0, 10)).getTime();
            } catch (Throwable ignored) {
                return 0;
            }
        }
    }

    /** Public-data-only summary text for optional AI/web enrichment.
     *  Contains no personal data, account data or token. */
    public static String publicSummary(List<Entry> top, int limit) {
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (Entry e : top) {
            if (n++ >= limit) break;
            GitHubApi.Repo r = e.repo;
            sb.append(n).append(". ").append(r.fullName)
                    .append(" | stars ").append(r.stars)
                    .append(" | forks ").append(r.forks);
            if (e.downloads >= 0) {
                sb.append(" | latest-release APK downloads ")
                        .append(e.downloads);
            }
            if (!e.protocols.isEmpty()) {
                sb.append(" | protocols: ").append(e.protocols);
            }
            if (r.pushedAt != null && r.pushedAt.length() >= 10) {
                sb.append(" | updated ").append(r.pushedAt.substring(0, 10));
            }
            if (r.description != null && !r.description.isEmpty()) {
                String d = r.description.replaceAll("\\s+", " ").trim();
                if (d.length() > 160) d = d.substring(0, 160);
                sb.append(" | ").append(d);
            }
            sb.append("\n");
        }
        return sb.toString().trim();
    }

    // ---------- Cache JSON ----------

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
                o.put("apkAssets", e.apkAssets);
                o.put("releaseTag", e.releaseTag);
                o.put("releaseAt", e.releaseAt);
                o.put("protocols", e.protocols);
                o.put("featureScore", e.featureScore);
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
                e.apkAssets = o.optInt("apkAssets", 0);
                e.releaseTag = o.optString("releaseTag", "");
                e.releaseAt = o.optString("releaseAt", "");
                e.protocols = o.optString("protocols", "");
                e.featureScore = o.optInt("featureScore", 0);
                result.entries.add(e);
            }
        } catch (Throwable ignored) {}
        return result;
    }
}
