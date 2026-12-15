package com.michael.githubstore;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * F-Droid section data layer (v36).
 *
 * Security rules (security first, same as the GitHub section):
 *  - Exact HTTPS hosts only: search.f-droid.org and f-droid.org.
 *    Redirects are never followed automatically.
 *  - No token, account data or personal data is ever sent to F-Droid;
 *    requests carry only the search words / package name.
 *  - Bounded parsing: every response is size-capped before parsing and
 *    all work happens off the UI thread (callers use bg()).
 *  - The full F-Droid index is ~80 MB, so the section uses the official
 *    lightweight search API + per-package API instead of downloading the
 *    whole index on a phone. Results are cached on disk (cache-first,
 *    stale copy served offline) so reopening is instant on a Galaxy A05s.
 *  - APKs are downloaded only from https://f-droid.org/repo/ through the
 *    app download manager and still pass the signer/hash/policy install
 *    gate before PackageInstaller sees them.
 */
public final class FdroidApi {

    private FdroidApi() {}

    public static final class App {
        public String name = "";
        public String summary = "";
        public String iconUrl = "";
        public String packageName = "";
        public String pageUrl = "";
    }

    public static final class Detail {
        public App app = new App();
        public String description = "";
        public String versionName = "";
        public long versionCode = 0;
        public String apkUrl = "";
        public String apkName = "";
        public long apkSize = 0;
        /** Publisher SHA-256 when the lightweight API provides it. */
        public String apkSha256 = "";
        public final List<String> screenshots = new ArrayList<>();
    }

    private static final long SEARCH_TTL_MS = 12L * 60 * 60 * 1000;
    private static final long DETAIL_TTL_MS = 24L * 60 * 60 * 1000;
    private static final int MAX_SEARCH_BYTES = 512 * 1024;
    private static final int MAX_DETAIL_BYTES = 256 * 1024;
    private static final int MAX_PAGE_BYTES = 512 * 1024;
    private static final Pattern PACKAGE_RE =
            Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$");
    private static final Pattern SCREENSHOT_RE = Pattern.compile(
            "https://f-droid\\.org/repo/[A-Za-z0-9._-]+/[A-Za-z-]+/phoneScreenshots/[A-Za-z0-9._-]+");
    private static final Pattern OG_IMAGE_RE = Pattern.compile(
            "property=\"og:image\" content=\"([^\"]+)\"");

    public static boolean validPackage(String pkg) {
        return pkg != null && pkg.length() <= 200 && PACKAGE_RE.matcher(pkg).matches();
    }

    /** Exact-host HTTPS check; anything else is refused (fail closed). */
    static boolean allowedUrl(String url) {
        try {
            URL u = new URL(url);
            if (!"https".equalsIgnoreCase(u.getProtocol())) return false;
            if (u.getUserInfo() != null) return false;
            if (u.getPort() != -1 && u.getPort() != 443) return false;
            String host = u.getHost().toLowerCase(Locale.US);
            return host.equals("f-droid.org") || host.equals("search.f-droid.org");
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Search icons come from an F-Droid mirror host; rewrite them to the
     * official f-droid.org host so images also stay on an exact host.
     */
    static String officialIconUrl(String icon, String pkg) {
        if (icon == null) return "";
        String u = icon.trim();
        int marker = u.indexOf("/fdroid/repo/");
        if (marker >= 0) {
            u = "https://f-droid.org/repo/" + u.substring(marker + "/fdroid/repo/".length());
        }
        if (allowedUrl(u) && u.startsWith("https://f-droid.org/repo/")) return u;
        return "";
    }

    private static String readBounded(HttpURLConnection conn, int maxBytes)
            throws Exception {
        try (InputStream in = conn.getInputStream();
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int total = 0;
            int n;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > maxBytes) throw new Exception("response too large");
                out.write(buf, 0, n);
            }
            return out.toString("UTF-8");
        }
    }

    private static HttpURLConnection open(String url) throws Exception {
        if (!allowedUrl(url)) throw new Exception("host not allowed");
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(10000);
        conn.setReadTimeout(15000);
        conn.setInstanceFollowRedirects(false);
        conn.setRequestProperty("Accept", "application/json, text/html");
        conn.setRequestProperty("User-Agent", "GitHubStore/1.0 (F-Droid section)");
        return conn;
    }

    private static String fetch(String url, int maxBytes) throws Exception {
        HttpURLConnection conn = open(url);
        try {
            int code = conn.getResponseCode();
            if (code != 200) throw new Exception("HTTP " + code);
            return readBounded(conn, maxBytes);
        } finally {
            conn.disconnect();
        }
    }

    // ---- disk cache (cache-first, stale served offline) ----

    private static File cacheFile(File cacheDir, String key) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(key.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format(Locale.US, "%02x", b));
            File dir = new File(cacheDir, "fdroid");
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            return new File(dir, sb + ".json");
        } catch (Exception e) {
            return null;
        }
    }

    private static String cacheRead(File cacheDir, String key, long ttlMs,
                                    boolean allowStale) {
        try {
            File f = cacheFile(cacheDir, key);
            if (f == null || !f.isFile() || f.length() > 1024 * 1024) return null;
            long age = System.currentTimeMillis() - f.lastModified();
            if (!allowStale && age > ttlMs) return null;
            try (FileInputStream in = new FileInputStream(f);
                 ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                return out.toString("UTF-8");
            }
        } catch (Exception e) {
            return null;
        }
    }

    private static void cacheWrite(File cacheDir, String key, String body) {
        try {
            File f = cacheFile(cacheDir, key);
            if (f == null || body == null) return;
            try (FileOutputStream out = new FileOutputStream(f)) {
                out.write(body.getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception ignored) {
        }
    }

    // ---- search ----

    /** Off UI thread. Cache-first; stale cache is served if fetch fails. */
    public static List<App> search(File cacheDir, String query, String lang)
            throws Exception {
        String q = query == null ? "" : query.trim();
        if (q.isEmpty() || q.length() > 120) return new ArrayList<>();
        String safeLang = (lang != null && lang.matches("[a-z]{2}")) ? lang : "en";
        String key = "search:" + safeLang + ":" + q.toLowerCase(Locale.US);
        String cached = cacheRead(cacheDir, key, SEARCH_TTL_MS, false);
        if (cached != null) {
            List<App> apps = parseSearch(cached);
            if (!apps.isEmpty()) return apps;
        }
        String url = "https://search.f-droid.org/api/search_apps?q="
                + URLEncoder.encode(q, "UTF-8") + "&lang=" + safeLang;
        try {
            String body = fetch(url, MAX_SEARCH_BYTES);
            List<App> apps = parseSearch(body);
            if (!apps.isEmpty()) cacheWrite(cacheDir, key, body);
            return apps;
        } catch (Exception e) {
            String stale = cacheRead(cacheDir, key, SEARCH_TTL_MS, true);
            if (stale != null) {
                List<App> apps = parseSearch(stale);
                if (!apps.isEmpty()) return apps;
            }
            throw e;
        }
    }

    static List<App> parseSearch(String body) {
        List<App> out = new ArrayList<>();
        try {
            JSONArray apps = new JSONObject(body).optJSONArray("apps");
            if (apps == null) return out;
            for (int i = 0; i < apps.length() && out.size() < 60; i++) {
                JSONObject o = apps.optJSONObject(i);
                if (o == null) continue;
                App app = new App();
                app.name = o.optString("name", "").trim();
                app.summary = o.optString("summary", "").trim();
                app.pageUrl = o.optString("url", "").trim();
                app.packageName = packageFromUrl(app.pageUrl);
                if (app.name.isEmpty() || !validPackage(app.packageName)) continue;
                app.iconUrl = officialIconUrl(o.optString("icon", ""), app.packageName);
                out.add(app);
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    static String packageFromUrl(String url) {
        if (url == null) return "";
        String marker = "/packages/";
        int i = url.indexOf(marker);
        if (i < 0) return "";
        String rest = url.substring(i + marker.length());
        int slash = rest.indexOf('/');
        if (slash >= 0) rest = rest.substring(0, slash);
        return rest.trim();
    }

    // ---- detail ----

    /** Off UI thread. Cache-first; stale cache is served if fetch fails. */
    public static Detail detail(File cacheDir, App base) throws Exception {
        if (base == null || !validPackage(base.packageName)) {
            throw new Exception("bad package");
        }
        String key = "detail:" + base.packageName;
        String cached = cacheRead(cacheDir, key, DETAIL_TTL_MS, false);
        if (cached != null) {
            Detail d = parseDetailCache(cached, base);
            if (d != null && d.versionCode > 0) return d;
        }
        try {
            Detail d = fetchDetail(base);
            cacheWrite(cacheDir, key, detailToCache(d));
            return d;
        } catch (Exception e) {
            String stale = cacheRead(cacheDir, key, DETAIL_TTL_MS, true);
            if (stale != null) {
                Detail d = parseDetailCache(stale, base);
                if (d != null && d.versionCode > 0) return d;
            }
            throw e;
        }
    }

    private static Detail fetchDetail(App base) throws Exception {
        Detail d = new Detail();
        d.app = base;
        String apiBody = fetch("https://f-droid.org/api/v1/packages/"
                + base.packageName, MAX_DETAIL_BYTES);
        JSONObject api = new JSONObject(apiBody);
        long suggested = api.optLong("suggestedVersionCode", 0);
        JSONArray packages = api.optJSONArray("packages");
        long bestCode = 0;
        String bestName = "";
        String bestHash = "";
        if (packages != null) {
            for (int i = 0; i < packages.length() && i < 200; i++) {
                JSONObject p = packages.optJSONObject(i);
                if (p == null) continue;
                long code = p.optLong("versionCode", 0);
                if (code == suggested || (suggested == 0 && code > bestCode)) {
                    bestCode = code;
                    bestName = p.optString("versionName", "");
                    bestHash = p.optString("hash", p.optString("sha256", ""));
                    if (code == suggested) break;
                }
            }
        }
        if (bestCode <= 0) throw new Exception("no version");
        d.versionCode = bestCode;
        d.versionName = bestName;
        d.apkName = base.packageName + "_" + bestCode + ".apk";
        d.apkUrl = "https://f-droid.org/repo/" + d.apkName;
        d.apkSha256 = bestHash == null ? "" : bestHash.trim().toLowerCase(java.util.Locale.US);
        if (!d.apkSha256.matches("[0-9a-f]{64}")) d.apkSha256 = "";
        d.apkSize = headSize(d.apkUrl);
        // Description + screenshots from the official package page
        // (bounded, exact host). Failure here never blocks install.
        try {
            String html = fetch("https://f-droid.org/en/packages/"
                    + base.packageName + "/", MAX_PAGE_BYTES);
            Matcher og = OG_IMAGE_RE.matcher(html);
            if (og.find() && d.app.iconUrl.isEmpty()) {
                d.app.iconUrl = officialIconUrl(og.group(1), base.packageName);
            }
            Matcher shots = SCREENSHOT_RE.matcher(html);
            while (shots.find() && d.screenshots.size() < 8) {
                String shot = shots.group();
                if (!d.screenshots.contains(shot)) d.screenshots.add(shot);
            }
            d.description = extractDescription(html);
        } catch (Exception ignored) {
        }
        if (d.description.isEmpty()) d.description = base.summary;
        return d;
    }

    private static long headSize(String url) {
        try {
            HttpURLConnection conn = open(url);
            conn.setRequestMethod("HEAD");
            try {
                if (conn.getResponseCode() == 200) {
                    return conn.getContentLengthLong();
                }
            } finally {
                conn.disconnect();
            }
        } catch (Exception ignored) {
        }
        return 0;
    }

    static String extractDescription(String html) {
        if (html == null) return "";
        String marker = "class=\"package-description\"";
        int i = html.indexOf(marker);
        if (i < 0) return "";
        int start = html.indexOf('>', i);
        int end = html.indexOf("</div>", start);
        if (start < 0 || end < 0 || end - start > 20000) return "";
        String text = html.substring(start + 1, end)
                .replaceAll("(?i)<br\\s*/?>", "\n")
                .replaceAll("(?i)</p>", "\n\n")
                .replaceAll("<[^>]+>", "")
                .replace("&amp;", "&").replace("&lt;", "<")
                .replace("&gt;", ">").replace("&quot;", "\"")
                .replace("&#39;", "'").replace("&nbsp;", " ")
                .trim();
        if (text.length() > 4000) text = text.substring(0, 4000);
        return text;
    }

    private static String detailToCache(Detail d) {
        try {
            JSONObject o = new JSONObject();
            o.put("name", d.app.name);
            o.put("summary", d.app.summary);
            o.put("iconUrl", d.app.iconUrl);
            o.put("description", d.description);
            o.put("versionName", d.versionName);
            o.put("versionCode", d.versionCode);
            o.put("apkSize", d.apkSize);
            o.put("apkSha256", d.apkSha256);
            o.put("screenshots", new JSONArray(d.screenshots));
            return o.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private static Detail parseDetailCache(String body, App base) {
        try {
            JSONObject o = new JSONObject(body);
            Detail d = new Detail();
            d.app = base;
            if (d.app.name.isEmpty()) d.app.name = o.optString("name", "");
            if (d.app.summary.isEmpty()) d.app.summary = o.optString("summary", "");
            if (d.app.iconUrl.isEmpty()) {
                d.app.iconUrl = officialIconUrl(o.optString("iconUrl", ""), base.packageName);
            }
            d.description = o.optString("description", "");
            d.versionName = o.optString("versionName", "");
            d.versionCode = o.optLong("versionCode", 0);
            d.apkSize = o.optLong("apkSize", 0);
            d.apkSha256 = o.optString("apkSha256", "");
            if (!d.apkSha256.matches("[0-9a-f]{64}")) d.apkSha256 = "";
            d.apkName = base.packageName + "_" + d.versionCode + ".apk";
            d.apkUrl = "https://f-droid.org/repo/" + d.apkName;
            JSONArray shots = o.optJSONArray("screenshots");
            if (shots != null) {
                for (int i = 0; i < shots.length() && d.screenshots.size() < 8; i++) {
                    String shot = shots.optString(i, "");
                    if (allowedUrl(shot)) d.screenshots.add(shot);
                }
            }
            return d;
        } catch (Exception e) {
            return null;
        }
    }
}
