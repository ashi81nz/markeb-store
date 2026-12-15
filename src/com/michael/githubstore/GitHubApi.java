package com.michael.githubstore;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * GitHub public API client. Optional Personal Access Token raises the
 * rate limit; the token is sent only as an Authorization header and
 * is never logged.
 */
public class GitHubApi {

    public static class ApiException extends Exception {
        public final int httpCode;
        /** Epoch seconds when the rate limit resets; set on 403/429 when
         *  GitHub sent X-RateLimit-Reset, otherwise 0. */
        public long rateResetEpoch = 0;

        public ApiException(String message, int httpCode) {
            super(message);
            this.httpCode = httpCode;
        }
    }

    /** Requests left in the current rate-limit window, from the most
     *  recent response headers; -1 until a response has been seen. */
    public static volatile long lastRateRemaining = -1;
    /** Epoch seconds when the rate-limit window resets; 0 if unknown. */
    public static volatile long lastRateResetEpoch = 0;

    public static class Repo {
        public long id = 0;
        public long ownerId = 0;
        public String fullName = "";
        public String description = "";
        public long stars = 0;
        public long forks = 0;
        public String language = "";
        public String ownerLogin = "";
        public String avatarUrl = "";
        public String createdAt = "";
        public String updatedAt = "";
        public String pushedAt = "";
        public String defaultBranch = "";
        public String license = "";
        /** Comma-joined topic names, or "" when the repo has none. */
        public String topics = "";
        public boolean archived = false;
        /** Owner account type, e.g. "User" or "Organization". */
        public String ownerType = "";
        public long watchers = 0;
        public long openIssues = 0;
        public String homepage = "";
        /** Repo size in KB as reported by GitHub. */
        public long sizeKb = 0;
    }

    public static class Asset {
        public long id = 0;
        public String name = "";
        public String contentType = "";
        /** Upload state, e.g. "uploaded". */
        public String state = "";
        public String downloadUrl = "";
        public long size = 0;
        public long downloadCount = 0;
        /** e.g. "sha256:abc..." when GitHub provides it, else "". */
        public String digest = "";
    }

    public static class Release {
        public long id = 0;
        public String htmlUrl = "";
        /** Template URL for uploading assets; see uploadReleaseAsset. */
        public String uploadUrl = "";
        public boolean draft = false;
        public String tag = "";
        public String name = "";
        public String publishedAt = "";
        public String body = "";
        public boolean prerelease = false;
        public final List<Asset> apkAssets = new ArrayList<>();
    }

    public static class User {
        public String login = "";
        public String name = "";
        public String avatarUrl = "";
        public long publicRepos = 0;
        public long followers = 0;
        public long following = 0;
        public String bio = "";
        public String blog = "";
        public String company = "";
        public String location = "";
        public String htmlUrl = "";
        /** "User" or "Organization". */
        public String type = "";
        public String createdAt = "";
    }

    public interface ProgressListener {
        void onProgress(long downloaded, long total);
    }

    private final String token;

    public GitHubApi(String token) {
        this.token = token == null ? "" : token.trim();
    }

    // ---------- HTTP core ----------

    private static final String USER_AGENT = "GitHubStore/1.0 (Android)";

    // ETag conditional-request cache for GET JSON: key -> {etag, body}.
    // A 304 answer reuses the cached body and does not count against the
    // rate limit. Bounded LRU, thread-safe; oversized bodies are not kept.
    static final int MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024;
    static final int MAX_README_BYTES = 1024 * 1024;
    static final int MAX_OAUTH_RESPONSE_BYTES = 64 * 1024;
    static final int MAX_ERROR_RESPONSE_BYTES = 256 * 1024;
    static final int MAX_RESPONSE_ITEMS = 200;
    private static final int ETAG_CACHE_MAX = 30;
    private static final int ETAG_BODY_MAX_CHARS = 256 * 1024;
    private static final Map<String, String[]> ETAG_CACHE =
            Collections.synchronizedMap(
                    new LinkedHashMap<String, String[]>(64, 0.75f, true) {
                        @Override
                        protected boolean removeEldestEntry(
                                Map.Entry<String, String[]> eldest) {
                            return size() > ETAG_CACHE_MAX;
                        }
                    });

    /** Cache key scoped to the signed-in account (by token hash only, the
     *  token itself is never stored here) so one account's cached answers
     *  are never served to another. */
    private String etagKey(String urlString) {
        String scope = "anon";
        if (!token.isEmpty()) {
            try {
                byte[] d = java.security.MessageDigest.getInstance("SHA-256")
                        .digest(token.getBytes("UTF-8"));
                StringBuilder sb = new StringBuilder("auth");
                for (int i = 0; i < 8; i++) sb.append(String.format("%02x", d[i]));
                scope = sb.toString();
            } catch (Exception e) {
                scope = "auth" + token.length();
            }
        }
        return scope + "\n" + urlString;
    }

    /** Record X-RateLimit-* headers when present; returns the reset epoch
     *  from this response, or 0 when the header was absent/unreadable. */
    private static long updateRateLimit(HttpURLConnection conn) {
        long reset = 0;
        try {
            String remaining = conn.getHeaderField("X-RateLimit-Remaining");
            if (remaining != null) {
                lastRateRemaining = Long.parseLong(remaining.trim());
            }
        } catch (Exception ignored) {
        }
        try {
            String resetHeader = conn.getHeaderField("X-RateLimit-Reset");
            if (resetHeader != null) {
                reset = Long.parseLong(resetHeader.trim());
                if (reset > 0) lastRateResetEpoch = reset;
            }
        } catch (Exception ignored) {
        }
        return reset;
    }

    /** Exact-host allowlist: the token may only ever go to these hosts,
     *  over HTTPS, with no user-info and no non-standard port. */
    static boolean isAllowedApiUrl(String urlString) {
        try {
            URL u = new URL(urlString);
            if (!"https".equalsIgnoreCase(u.getProtocol())) return false;
            if (u.getUserInfo() != null) return false;
            int port = u.getPort();
            if (port != -1 && port != 443) return false;
            String host = u.getHost() == null ? "" : u.getHost().toLowerCase(java.util.Locale.US);
            return "api.github.com".equals(host) || "uploads.github.com".equals(host);
        } catch (Exception e) { return false; }
    }

    private HttpURLConnection open(String urlString) throws IOException {
        if (!isAllowedApiUrl(urlString)) {
            throw new IOException("Blocked non-allowlisted API host");
        }
        WowSecurity.recordDestination(urlString);
        HttpURLConnection conn = (HttpURLConnection) new URL(urlString).openConnection();
        conn.setConnectTimeout(10000);
        conn.setReadTimeout(15000);
        conn.setRequestProperty("Accept", "application/vnd.github+json");
        conn.setRequestProperty("User-Agent", USER_AGENT);
        conn.setRequestProperty("X-GitHub-Api-Version", "2022-11-28");
        if (!token.isEmpty()) {
            conn.setRequestProperty("Authorization", "Bearer " + token);
        }
        conn.setInstanceFollowRedirects(false); // never auto-redirect a token request
        return conn;
    }

    public static void clearEtagCache() { ETAG_CACHE.clear(); }

    private String getJson(String urlString) throws ApiException {
        return getJson(urlString, 0);
    }

    private String getJson(String urlString, int redirectDepth) throws ApiException {
        HttpURLConnection conn = null;
        String key = etagKey(urlString);
        String[] cached = ETAG_CACHE.get(key);
        try {
            conn = open(urlString);
            if (cached != null && cached[0] != null && !cached[0].isEmpty()) {
                conn.setRequestProperty("If-None-Match", cached[0]);
            }
            int code = conn.getResponseCode();
            long rateReset = updateRateLimit(conn);
            if ((code == 301 || code == 302 || code == 307 || code == 308)) {
                String loc = conn.getHeaderField("Location");
                conn.disconnect(); conn = null;
                if (redirectDepth < 3 && loc != null && isAllowedApiUrl(loc))
                    return getJson(loc, redirectDepth + 1);
                throw new ApiException("GitHub redirect blocked for safety.", code);
            }
            if (code == 304 && cached != null) {
                // Not modified: serve the cached body; this request did
                // not count against the rate limit.
                return cached[1];
            }
            InputStream in = code >= 200 && code < 300
                    ? conn.getInputStream() : conn.getErrorStream();
            String body = readAll(in, code >= 200 && code < 300
                    ? MAX_API_RESPONSE_BYTES : MAX_ERROR_RESPONSE_BYTES);
            if (code == 403 || code == 429) {
                String detail = "";
                try { detail = new JSONObject(body).optString("message", ""); }
                catch (Exception ignored) {}
                ApiException e = new ApiException(
                        detail.isEmpty() ? "rate limit" : detail, code);
                e.rateResetEpoch = rateReset;
                throw e;
            }
            if (code == 401) {
                throw new ApiException(
                        "توکن گیت‌هاب معتبر نیست یا منقضی شده. تو بخش «حساب» دوباره وارد شو.", code);
            }
            if (code == 404) {
                throw new ApiException("پیدا نشد (۴۰۴).", code);
            }
            if (code < 200 || code >= 300) {
                throw new ApiException("خطای گیت‌هاب (کد " + code + "). دوباره تلاش کن.", code);
            }
            try {
                String etag = conn.getHeaderField("ETag");
                if (etag != null && !etag.isEmpty()
                        && body.length() <= ETAG_BODY_MAX_CHARS) {
                    ETAG_CACHE.put(key, new String[]{etag, body});
                } else if (etag == null || etag.isEmpty()) {
                    ETAG_CACHE.remove(key);
                }
            } catch (Exception ignored) {
                // Caching is best-effort; never fail the request over it.
            }
            return body;
        } catch (IOException e) {
            throw new ApiException(
                    "اتصال به اینترنت برقرار نشد. اینترنت گوشیت رو چک کن و دوباره تلاش کن.", -1);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /** Bounded response reader: never accumulate an unbounded body. */
    static String readAll(InputStream in, int maxBytes) throws IOException {
        if (in == null) return "";
        if (maxBytes < 1) throw new IOException("Invalid response size limit");
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(
                Math.min(maxBytes, 8192));
        byte[] buf = new byte[8192];
        int total = 0;
        try {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new IOException("Response exceeds " + maxBytes + " byte limit");
                }
                out.write(buf, 0, n);
            }
        } finally {
            try { in.close(); } catch (IOException ignored) {}
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static String readAll(InputStream in) throws IOException {
        return readAll(in, MAX_API_RESPONSE_BYTES);
    }

    private static String optString(JSONObject o, String key) {
        if (o == null || o.isNull(key)) return "";
        String v = o.optString(key, "");
        return v == null ? "" : v;
    }

    private static Repo parseRepo(JSONObject item) {
        Repo repo = new Repo();
        repo.id = item.optLong("id", 0);
        repo.fullName = optString(item, "full_name");
        repo.description = optString(item, "description");
        repo.stars = item.optLong("stargazers_count", 0);
        repo.forks = item.optLong("forks_count", 0);
        repo.language = optString(item, "language");
        repo.createdAt = optString(item, "created_at");
        repo.updatedAt = optString(item, "updated_at");
        repo.pushedAt = optString(item, "pushed_at");
        repo.defaultBranch = optString(item, "default_branch");
        repo.archived = item.optBoolean("archived", false);
        // subscribers_count is the real watcher count;
        // watchers_count mirrors stars in the GitHub API.
        repo.watchers = item.has("subscribers_count")
                ? item.optLong("subscribers_count", 0)
                : item.optLong("watchers_count", 0);
        repo.openIssues = item.optLong("open_issues_count", 0);
        repo.homepage = optString(item, "homepage");
        repo.sizeKb = item.optLong("size", 0);
        JSONObject license = item.optJSONObject("license");
        if (license != null) {
            String spdx = optString(license, "spdx_id");
            repo.license = (!spdx.isEmpty() && !"NOASSERTION".equals(spdx))
                    ? spdx : optString(license, "name");
        }
        JSONArray topics = item.optJSONArray("topics");
        if (topics != null) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < topics.length() && i < MAX_RESPONSE_ITEMS; i++) {
                if (topics.isNull(i)) continue;
                String topic = topics.optString(i, "");
                if (topic == null || topic.trim().isEmpty()) continue;
                if (sb.length() > 0) sb.append(", ");
                sb.append(topic.trim());
            }
            repo.topics = sb.toString();
        }
        JSONObject owner = item.optJSONObject("owner");
        if (owner != null) {
            repo.ownerId = owner.optLong("id", 0);
            repo.ownerLogin = optString(owner, "login");
            repo.avatarUrl = optString(owner, "avatar_url");
            repo.ownerType = optString(owner, "type");
        }
        return repo;
    }

    private static Release parseRelease(JSONObject root) {
        Release release = new Release();
        release.id = root.optLong("id", 0);
        release.htmlUrl = optString(root, "html_url");
        release.uploadUrl = optString(root, "upload_url");
        release.draft = root.optBoolean("draft", false);
        release.tag = optString(root, "tag_name");
        release.name = optString(root, "name");
        release.publishedAt = optString(root, "published_at");
        if (release.publishedAt.isEmpty()) {
            release.publishedAt = optString(root, "created_at");
        }
        release.body = optString(root, "body");
        release.prerelease = root.optBoolean("prerelease", false);
        JSONArray assets = root.optJSONArray("assets");
        if (assets != null) {
            for (int i = 0; i < assets.length() && i < MAX_RESPONSE_ITEMS; i++) {
                JSONObject a = assets.optJSONObject(i);
                if (a == null) continue;
                String name = optString(a, "name");
                String downloadUrl = optString(a, "browser_download_url");
                if (name.toLowerCase().endsWith(".apk") && !downloadUrl.isEmpty()) {
                    Asset asset = new Asset();
                    asset.id = a.optLong("id", 0);
                    asset.contentType = optString(a, "content_type");
                    asset.state = optString(a, "state");
                    asset.name = name;
                    asset.downloadUrl = downloadUrl;
                    asset.size = a.optLong("size", 0);
                    asset.downloadCount = a.optLong("download_count", 0);
                    asset.digest = optString(a, "digest");
                    release.apkAssets.add(asset);
                }
            }
        }
        return release;
    }

    private String repoPath(String fullName) throws ApiException {
        if (fullName == null || !fullName.contains("/")) {
            throw new ApiException("نام مخزن درست نیست.", -3);
        }
        String[] parts = fullName.split("/", 2);
        return "https://api.github.com/repos/"
                + encodeSegment(parts[0]) + "/" + encodeSegment(parts[1]);
    }

    // ---------- API calls ----------

    /** sort: "stars" or "updated". Live search against the GitHub API. */
    public List<Repo> searchRepositories(String query, String sort) throws ApiException {
        return searchRepositories(query, sort, 30);
    }

    public List<Repo> searchRepositories(String query, String sort, int perPage)
            throws ApiException {
        return searchRepositories(query, sort, perPage, 1);
    }

    public List<Repo> searchRepositories(String query, String sort, int perPage, int page)
            throws ApiException {
        String q;
        try {
            q = URLEncoder.encode(query == null ? "" : query.trim(), "UTF-8");
        } catch (UnsupportedEncodingException e) {
            q = "";
        }
        String sortParam = "updated".equals(sort) ? "updated"
                : "forks".equals(sort) ? "forks" : "stars";
        String url = "https://api.github.com/search/repositories?q=" + q
                + "&sort=" + sortParam + "&order=desc&per_page="
                + Math.max(1, Math.min(100, perPage))
                + "&page=" + Math.max(1, page);
        String body = getJson(url);
        List<Repo> out = new ArrayList<>();
        try {
            JSONObject root = new JSONObject(body);
            JSONArray items = root.optJSONArray("items");
            if (items == null) return out;
            for (int i = 0; i < items.length() && i < MAX_RESPONSE_ITEMS; i++) {
                JSONObject item = items.optJSONObject(i);
                if (item == null) continue;
                Repo repo = parseRepo(item);
                if (repo.fullName.isEmpty()) continue;
                out.add(repo);
            }
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
        return out;
    }

    public List<Repo> searchRepositories(String query) throws ApiException {
        return searchRepositories(query, "stars");
    }

    /** Full repo details, or null when not found (404). */
    public Repo repoDetails(String fullName) throws ApiException {
        String body;
        try {
            body = getJson(repoPath(fullName));
        } catch (ApiException e) {
            if (e.httpCode == 404) return null;
            throw e;
        }
        try {
            Repo repo = parseRepo(new JSONObject(body));
            return repo.fullName.isEmpty() ? null : repo;
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
    }

    /** Latest release, or null when the repo has no releases (404). */
    public Release latestRelease(String fullName) throws ApiException {
        String body;
        try {
            body = getJson(repoPath(fullName) + "/releases/latest");
        } catch (ApiException e) {
            if (e.httpCode == 404) return null;
            throw e;
        }
        try {
            return parseRelease(new JSONObject(body));
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
    }

    /** All releases, newest first (first page, up to 30). Empty when none. */
    public List<Release> releases(String fullName) throws ApiException {
        String body;
        try {
            body = getJson(repoPath(fullName) + "/releases?per_page=30");
        } catch (ApiException e) {
            if (e.httpCode == 404) return new ArrayList<>();
            throw e;
        }
        List<Release> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(body);
            for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item == null) continue;
                if (item.optBoolean("draft", false)) continue;
                out.add(parseRelease(item));
            }
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
        return out;
    }

    public User currentUser() throws ApiException {
        String body = getJson("https://api.github.com/user");
        try {
            JSONObject root = new JSONObject(body);
            User user = new User();
            user.login = optString(root, "login");
            user.name = optString(root, "name");
            user.avatarUrl = optString(root, "avatar_url");
            user.publicRepos = root.optLong("public_repos", 0);
            user.followers = root.optLong("followers", 0);
            user.following = root.optLong("following", 0);
            user.bio = optString(root, "bio");
            user.blog = optString(root, "blog");
            user.company = optString(root, "company");
            user.location = optString(root, "location");
            user.htmlUrl = optString(root, "html_url");
            user.type = optString(root, "type");
            user.createdAt = optString(root, "created_at");
            if (user.login.isEmpty()) {
                throw new ApiException("توکن معتبر نیست. دوباره بررسیش کن.", 401);
            }
            return user;
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
    }

    /** Repos starred by the signed-in user, 30 per page. Needs a token. */
    public List<Repo> starredRepos(int page) throws ApiException {
        if (token.isEmpty()) {
            throw new ApiException(
                    "برای دیدن ستاره‌هات اول تو بخش «حساب» وارد شو.", 401);
        }
        String body = getJson("https://api.github.com/user/starred?per_page=30&page="
                + Math.max(1, page));
        List<Repo> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(body);
            for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item == null) continue;
                Repo repo = parseRepo(item);
                if (repo.fullName.isEmpty()) continue;
                out.add(repo);
            }
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
        return out;
    }

    /** Top contributors of a repo (up to 10). Empty when not found (404). */
    public List<User> contributors(String fullName) throws ApiException {
        String body;
        try {
            body = getJson(repoPath(fullName) + "/contributors?per_page=10");
        } catch (ApiException e) {
            if (e.httpCode == 404) return new ArrayList<>();
            throw e;
        }
        List<User> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(body);
            for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item == null) continue;
                User user = new User();
                user.login = optString(item, "login");
                user.avatarUrl = optString(item, "avatar_url");
                if (user.login.isEmpty()) continue;
                out.add(user);
            }
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
        return out;
    }

    private static String encodeSegment(String s) {
        try {
            return URLEncoder.encode(s == null ? "" : s.trim(), "UTF-8")
                    .replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            return s == null ? "" : s;
        }
    }

    // ---------- OAuth Device Flow (browser code sign-in) ----------

    public static class DeviceCode {
        public String deviceCode = "";
        public String userCode = "";
        public String verificationUri = "https://github.com/login/device";
        public int intervalSeconds = 5;
        public int expiresInSeconds = 900;
    }

    private String postForm(String urlString, String formBody) throws ApiException {
        HttpURLConnection conn = null;
        try {
            URL u = new URL(urlString);
            if (!"https".equalsIgnoreCase(u.getProtocol())
                    || !"github.com".equalsIgnoreCase(u.getHost())
                    || u.getUserInfo() != null
                    || (u.getPort() != -1 && u.getPort() != 443)) {
                throw new ApiException("Blocked OAuth host.", -3);
            }
            conn = (HttpURLConnection) u.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(15000);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            conn.setRequestProperty("User-Agent", USER_AGENT);
            byte[] data = formBody.getBytes(StandardCharsets.UTF_8);
            conn.setRequestProperty("Content-Length", String.valueOf(data.length));
            try (java.io.OutputStream out = conn.getOutputStream()) {
                out.write(data);
            }
            int code = conn.getResponseCode();
            long rateReset = updateRateLimit(conn);
            InputStream in = code >= 200 && code < 300
                    ? conn.getInputStream() : conn.getErrorStream();
            String body = readAll(in, MAX_OAUTH_RESPONSE_BYTES);
            if (code < 200 || code >= 300) {
                // GitHub's device-flow endpoints can report
                // authorization_pending / slow_down / expired_token in a
                // JSON error body (sometimes with HTTP 400). Return that
                // body so the caller can act on the real error instead of
                // treating a still-pending sign-in as a failure.
                if (code != 403 && code != 429 && body != null
                        && body.contains("\"error\"")) {
                    return body;
                }
                ApiException e = new ApiException("OAuth error " + code, code);
                if (code == 403 || code == 429) e.rateResetEpoch = rateReset;
                throw e;
            }
            return body;
        } catch (IOException e) {
            throw new ApiException("No internet connection.", -1);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String formEncode(String v) {
        try {
            return URLEncoder.encode(v == null ? "" : v.trim(), "UTF-8");
        } catch (UnsupportedEncodingException e) {
            return "";
        }
    }

    /** Step 1: request a device/user code for the given OAuth client ID. */
    public DeviceCode requestDeviceCode(String clientId) throws ApiException {
        return requestDeviceCode(clientId, false);
    }

    /** Compatibility overload: profileWrite is explicit elevation; the
     *  default is read-only. */
    public DeviceCode requestDeviceCode(String clientId, boolean profileWrite)
            throws ApiException {
        return requestDeviceCode(clientId, false, profileWrite);
    }

    /**
     * Least-privilege OAuth: default read:user only. Write scopes are
     * requested only after explicit opt-in for starring/commenting/
     * publishing/following/notifications/gists. Profile editing needs the
     * broader classic user scope and is a separate explicit opt-in.
     */
    public DeviceCode requestDeviceCode(String clientId, boolean writeAccess,
                                        boolean profileWrite)
            throws ApiException {
        String scopes = profileWrite
                ? "public_repo user notifications gist"
                : writeAccess
                        ? "read:user user:follow public_repo notifications gist"
                        : "read:user";
        String body = postForm("https://github.com/login/device/code",
                "client_id=" + formEncode(clientId) + "&scope=" + formEncode(scopes));
        try {
            JSONObject root = new JSONObject(body);
            DeviceCode dc = new DeviceCode();
            dc.deviceCode = optString(root, "device_code");
            dc.userCode = optString(root, "user_code");
            String uri = optString(root, "verification_uri");
            if (!uri.isEmpty()) dc.verificationUri = uri;
            dc.intervalSeconds = Math.max(5, root.optInt("interval", 5));
            dc.expiresInSeconds = root.optInt("expires_in", 900);
            if (dc.deviceCode.isEmpty() || dc.userCode.isEmpty()) {
                throw new ApiException("OAuth device flow not available.", -7);
            }
            return dc;
        } catch (JSONException e) {
            throw new ApiException("OAuth response unreadable.", -2);
        }
    }

    /**
     * Step 2: poll once for the access token. Returns the token when the
     * user has approved, "" while still pending; throws on denial/expiry.
     */
    public String pollDeviceToken(String clientId, String deviceCode)
            throws ApiException {
        String body = postForm("https://github.com/login/oauth/access_token",
                "client_id=" + formEncode(clientId)
                        + "&device_code=" + formEncode(deviceCode)
                        + "&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code");
        try {
            JSONObject root = new JSONObject(body);
            String token = optString(root, "access_token");
            if (!token.isEmpty()) return token;
            String error = optString(root, "error");
            if ("authorization_pending".equals(error)) return "";
            if ("slow_down".equals(error)) return "\u0000slow_down";
            if ("expired_token".equals(error)) {
                throw new ApiException("OAuth code expired. Start sign-in again.", -10);
            }
            if ("access_denied".equals(error)) {
                throw new ApiException("OAuth sign-in was denied on GitHub.", -11);
            }
            if ("incorrect_device_code".equals(error)
                    || "incorrect_client_credentials".equals(error)) {
                throw new ApiException("OAuth code invalid. Start sign-in again.", -12);
            }
            throw new ApiException("OAuth sign-in failed: " + error, -8);
        } catch (JSONException e) {
            // Defensive: form-encoded body fallback (access_token=...&...).
            if (body != null && body.contains("access_token=")) {
                for (String part : body.split("&")) {
                    if (part.startsWith("access_token=")) {
                        try {
                            String v = java.net.URLDecoder.decode(
                                    part.substring("access_token=".length()), "UTF-8");
                            if (!v.isEmpty()) return v;
                        } catch (Exception ignored) { }
                    }
                }
            }
            if (body != null && body.contains("authorization_pending")) return "";
            if (body != null && body.contains("slow_down")) return "\u0000slow_down";
            throw new ApiException("OAuth response unreadable.", -2);
        }
    }

    // ---------- Download ----------

    /**
     * Downloads an APK asset to destFile, following redirects manually so
     * the Authorization header is not leaked to the storage host.
     */

    /** Raw README markdown, or "" when the repo has none. Best-effort. */
    public String readmeMarkdown(String fullName) {
        HttpURLConnection conn = null;
        try {
            conn = open(repoPath(fullName) + "/readme");
            conn.setRequestProperty("Accept", "application/vnd.github.raw+json");
            int code = conn.getResponseCode();
            updateRateLimit(conn);
            if (code == 301 || code == 302 || code == 307 || code == 308) {
                String loc = conn.getHeaderField("Location");
                conn.disconnect(); conn = null;
                if (loc != null && isAllowedApiUrl(loc)) {
                    conn = open(loc);
                    conn.setRequestProperty("Accept", "application/vnd.github.raw+json");
                    code = conn.getResponseCode();
                    updateRateLimit(conn);
                } else return "";
            }
            if (code < 200 || code >= 300) return "";
            String body = readAll(conn.getInputStream(), MAX_README_BYTES);
            return body == null ? "" : body;
        } catch (Exception e) {
            return "";
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /** Repos of a user/org (for followed-developer news). */
    public List<Repo> userRepos(String login) throws ApiException {
        String url = "https://api.github.com/users/"
                + encodeSegment(login == null ? "" : login.trim())
                + "/repos?sort=pushed&per_page=10";
        String body = getJson(url);
        List<Repo> out = new ArrayList<>();
        try {
            JSONArray items = new JSONArray(body);
            for (int i = 0; i < items.length() && i < MAX_RESPONSE_ITEMS; i++) {
                JSONObject item = items.optJSONObject(i);
                if (item == null) continue;
                Repo repo = parseRepo(item);
                if (!repo.fullName.isEmpty()) out.add(repo);
            }
        } catch (JSONException e) {
            throw new ApiException("parse", -2);
        }
        return out;
    }

    public void downloadApk(String urlString, File destFile, ProgressListener listener)
            throws ApiException {
        downloadApk(urlString, destFile, listener, 2L * 1024L * 1024L * 1024L);
    }

    public void downloadApk(String urlString, File destFile,
                            ProgressListener listener, long maxBytes)
            throws ApiException {
        HttpURLConnection conn = null;
        try {
            String current = urlString;
            for (int hop = 0; hop < 6; hop++) {
                URL hopUrl = new URL(current);
                if (!DownloadSecurity.isAllowedKnownDownload(current)
                        || !DownloadSecurity.isAllowedRedirect(urlString, current)) {
                    throw new ApiException("Unsafe download address blocked.", -3);
                }
                conn = (HttpURLConnection) hopUrl.openConnection();
                conn.setConnectTimeout(20000);
                conn.setReadTimeout(60000);
                conn.setRequestProperty("User-Agent", USER_AGENT);
                conn.setRequestProperty("Accept", "application/octet-stream");
                // Only send the token to api.github.com itself.
                if (!token.isEmpty() && "api.github.com".equalsIgnoreCase(hopUrl.getHost())) {
                    conn.setRequestProperty("Authorization", "Bearer " + token);
                }
                conn.setInstanceFollowRedirects(false);
                int code = conn.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String location = conn.getHeaderField("Location");
                    conn.disconnect();
                    conn = null;
                    if (location == null || location.isEmpty()) {
                        throw new ApiException("دانلود ناموفق بود. دوباره تلاش کن.", code);
                    }
                    current = new URL(hopUrl, location).toString();
                    if (!DownloadSecurity.isAllowedRedirect(urlString, current)) {
                        throw new ApiException("Unsafe download redirect blocked.", -3);
                    }
                    continue;
                }
                if (code < 200 || code >= 300) {
                    throw new ApiException("دانلود ناموفق بود (کد " + code + "). دوباره تلاش کن.", code);
                }
                long total = android.os.Build.VERSION.SDK_INT >= 24
                        ? conn.getContentLengthLong() : conn.getContentLength();
                if (maxBytes > 0 && total > maxBytes) {
                    throw new ApiException("Download exceeds the configured size limit.", -3);
                }
                File parent = destFile.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                File tmp = new File(destFile.getAbsolutePath() + ".part");
                long downloaded = 0;
                try (InputStream in = conn.getInputStream();
                     FileOutputStream out = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[65536];
                    int n;
                    long lastReport = 0;
                    while ((n = in.read(buf)) != -1) {
                        downloaded += n;
                        if (maxBytes > 0 && downloaded > maxBytes) {
                            tmp.delete();
                            throw new ApiException(
                                    "Download exceeds the configured size limit.", -3);
                        }
                        out.write(buf, 0, n);
                        if (listener != null && downloaded - lastReport > 262144) {
                            lastReport = downloaded;
                            listener.onProgress(downloaded, total);
                        }
                    }
                    out.flush();
                }
                if (downloaded == 0) {
                    tmp.delete();
                    throw new ApiException("فایل دانلودشده خالی بود. دوباره تلاش کن.", -4);
                }
                if (destFile.exists()) destFile.delete();
                if (!tmp.renameTo(destFile)) {
                    tmp.delete();
                    throw new ApiException("ذخیره‌ی فایل ناموفق بود.", -5);
                }
                if (listener != null) listener.onProgress(downloaded, total);
                return;
            }
            throw new ApiException("دانلود ناموفق بود. دوباره تلاش کن.", -6);
        } catch (IOException e) {
            throw new ApiException(
                    "دانلود قطع شد. اینترنتت رو چک کن و دوباره تلاش کن.", -1);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    // =====================================================================
    // In-app GitHub (authenticated REST) additions.
    //
    // Everything below is additive: the original public API above is
    // unchanged. All calls are blocking network I/O, so callers must run
    // them off the UI thread. Write operations need a token with suitable
    // scopes (classic: repo / public_repo, user, notifications, gist as
    // applicable; fine-grained: the matching repository/account
    // permissions). The token is only ever sent as an Authorization
    // header to api.github.com / uploads.github.com and is never logged,
    // never put in a URL, and never included in an exception message.
    // =====================================================================

    // ---------- Models for the in-app GitHub features ----------

    public static class Issue {
        public long id = 0;
        public int number = 0;
        public String title = "";
        public String body = "";
        /** "open" or "closed". */
        public String state = "";
        public String htmlUrl = "";
        public String createdAt = "";
        public String updatedAt = "";
        public int comments = 0;
        public String userLogin = "";
        public String avatarUrl = "";
        /** Comma-joined label names, or "" when there are none. */
        public String labels = "";
        /** True when this "issue" is actually a pull request. */
        public boolean isPullRequest = false;
    }

    public static class Comment {
        public long id = 0;
        public String body = "";
        public String htmlUrl = "";
        public String createdAt = "";
        public String updatedAt = "";
        public String userLogin = "";
        public String avatarUrl = "";
    }

    public static class PullRequest {
        public long id = 0;
        public int number = 0;
        public String title = "";
        public String body = "";
        /** "open" or "closed". */
        public String state = "";
        public String htmlUrl = "";
        public String createdAt = "";
        public String updatedAt = "";
        public String mergedAt = "";
        public boolean draft = false;
        public String userLogin = "";
        public String avatarUrl = "";
        public String headRef = "";
        public String baseRef = "";
    }

    public static class Notification {
        public String id = "";
        /** e.g. "mention", "comment", "review_requested", "subscribed". */
        public String reason = "";
        public boolean unread = false;
        public String updatedAt = "";
        public String lastReadAt = "";
        /** Subject title (issue / PR / release title). */
        public String title = "";
        /** Subject type: "Issue", "PullRequest", "Release", "Commit", ... */
        public String type = "";
        /** API URL of the subject, or "" when GitHub sent none. */
        public String subjectUrl = "";
        /** Issue/PR number parsed from subjectUrl; 0 when not applicable. */
        public int subjectNumber = 0;
        public String repoFullName = "";
        public String repoAvatarUrl = "";
    }

    public static class Gist {
        public String id = "";
        public String description = "";
        public String htmlUrl = "";
        public String createdAt = "";
        public String updatedAt = "";
        public boolean isPublic = false;
        public String ownerLogin = "";
        public String avatarUrl = "";
        /** Comma-joined file names in the gist. */
        public String files = "";
        public int comments = 0;
    }

    public static class CodeResult {
        public String name = "";
        public String path = "";
        public String htmlUrl = "";
        public String repoFullName = "";
        public String ownerLogin = "";
        public double score = 0;
    }

    /** A repo file fetched through the contents API, content decoded. */
    public static class RepoFile {
        public String name = "";
        public String path = "";
        /** Blob sha; required to update the file. */
        public String sha = "";
        public long size = 0;
        public String htmlUrl = "";
        /** Decoded UTF-8 text content ("" for binary/oversized files). */
        public String content = "";
    }

    // ---------- Generic authenticated request helper ----------

    /**
     * Generic authenticated GitHub REST request.
     *
     * @param method GET, POST, PUT, PATCH or DELETE (case-insensitive).
     * @param pathOrUrl either a path such as "/user/starred/owner/repo"
     *                  (a leading slash is optional) or a full
     *                  https://api.github.com/... URL. Other hosts are
     *                  rejected so the token can never leak elsewhere;
     *                  use {@link #uploadReleaseAsset(String, File, String)}
     *                  for uploads.github.com.
     * @param jsonBody  JSON body for POST/PUT/PATCH, or null for no body.
     * @return the raw response body; "" for 204 No Content.
     * @throws ApiException with {@code httpCode} set to the HTTP status
     *         (GitHub's own "message"/"errors" text is included), or -1
     *         for a network failure. Rate-limit failures also set
     *         {@code rateResetEpoch}.
     */
    public String request(String method, String pathOrUrl, JSONObject jsonBody)
            throws ApiException {
        return request(method, pathOrUrl, jsonBody, 0);
    }

    private String request(String method, String pathOrUrl, JSONObject jsonBody,
                           int redirectDepth) throws ApiException {
        String m = method == null ? "" : method.trim().toUpperCase(java.util.Locale.US);
        if (!"GET".equals(m) && !"POST".equals(m) && !"PUT".equals(m)
                && !"PATCH".equals(m) && !"DELETE".equals(m)) {
            throw new ApiException("Unsupported HTTP method: " + m, -3);
        }
        String url = resolveApiUrl(pathOrUrl);
        HttpURLConnection conn = null;
        try {
            conn = open(url);
            try {
                conn.setRequestMethod(m);
            } catch (java.net.ProtocolException e) {
                // Some HttpURLConnection implementations refuse PATCH.
                // GitHub honours the method-override header instead.
                if (!"PATCH".equals(m)) throw e;
                conn.setRequestMethod("POST");
                conn.setRequestProperty("X-HTTP-Method-Override", "PATCH");
            }
            if (jsonBody != null && !"GET".equals(m)) {
                byte[] data = jsonBody.toString().getBytes(StandardCharsets.UTF_8);
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                conn.setRequestProperty("Content-Length", String.valueOf(data.length));
                try (OutputStream out = conn.getOutputStream()) {
                    out.write(data);
                }
            }
            int code = conn.getResponseCode();
            long rateReset = updateRateLimit(conn);
            if (code == 301 || code == 302 || code == 307 || code == 308) {
                String loc = conn.getHeaderField("Location");
                conn.disconnect(); conn = null;
                if ("GET".equals(m) && redirectDepth < 3 && loc != null
                        && isAllowedApiUrl(loc)) {
                    return request(m, loc, null, redirectDepth + 1);
                }
                throw new ApiException("GitHub redirect blocked for safety.", code);
            }
            InputStream in = code >= 200 && code < 300
                    ? conn.getInputStream() : conn.getErrorStream();
            String body = readAll(in, code >= 200 && code < 300
                    ? MAX_API_RESPONSE_BYTES : MAX_ERROR_RESPONSE_BYTES);
            if (code < 200 || code >= 300) {
                throw apiError(code, body, rateReset);
            }
            if (!"GET".equals(m)) {
                // A write may have changed anything previously cached.
                ETAG_CACHE.clear();
            }
            return body == null ? "" : body;
        } catch (IOException e) {
            throw new ApiException(
                    "اتصال به اینترنت برقرار نشد. اینترنت گوشیت رو چک کن و دوباره تلاش کن.", -1);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /** Like {@link #request} but parses the body as a JSONObject
     *  (an empty 204 body becomes an empty object). */
    public JSONObject requestObject(String method, String pathOrUrl, JSONObject jsonBody)
            throws ApiException {
        String body = request(method, pathOrUrl, jsonBody);
        if (body.trim().isEmpty()) return new JSONObject();
        try {
            return new JSONObject(body);
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
    }

    /** Like {@link #request} but parses the body as a JSONArray
     *  (an empty 204 body becomes an empty array). */
    public JSONArray requestArray(String method, String pathOrUrl, JSONObject jsonBody)
            throws ApiException {
        String body = request(method, pathOrUrl, jsonBody);
        if (body.trim().isEmpty()) return new JSONArray();
        try {
            return new JSONArray(body);
        } catch (JSONException e) {
            throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
        }
    }

    /** GET a path and parse it as a JSONObject. */
    public JSONObject getObject(String pathOrUrl) throws ApiException {
        return requestObject("GET", pathOrUrl, null);
    }

    /** GET a path and parse it as a JSONArray. */
    public JSONArray getArray(String pathOrUrl) throws ApiException {
        return requestArray("GET", pathOrUrl, null);
    }

    /** True when this client holds a (non-empty) token. Does not
     *  validate it; call {@link #currentUser()} for that. */
    public boolean hasToken() {
        return !token.isEmpty();
    }

    private void requireToken() throws ApiException {
        if (token.isEmpty()) {
            throw new ApiException(
                    "برای این کار اول تو بخش «حساب» با توکن گیت‌هابت وارد شو.", 401);
        }
    }

    /** Resolve a path to an api.github.com URL, rejecting foreign hosts. */
    private static String resolveApiUrl(String pathOrUrl) throws ApiException {
        String p = pathOrUrl == null ? "" : pathOrUrl.trim();
        if (p.isEmpty()) throw new ApiException("Empty API path.", -3);
        if (p.startsWith("https://api.github.com/") || p.equals("https://api.github.com")) {
            return p;
        }
        if (p.startsWith("http://") || p.startsWith("https://")) {
            // Never send the Authorization header anywhere else.
            throw new ApiException("Only api.github.com URLs are allowed here.", -3);
        }
        return "https://api.github.com" + (p.startsWith("/") ? p : "/" + p);
    }

    /** Build an ApiException from an error status + GitHub error body. */
    private static ApiException apiError(int code, String body, long rateReset) {
        String detail = "";
        try {
            if (body != null && body.trim().startsWith("{")) {
                JSONObject err = new JSONObject(body);
                detail = optString(err, "message");
                JSONArray errors = err.optJSONArray("errors");
                if (errors != null && errors.length() > 0) {
                    StringBuilder sb = new StringBuilder(detail);
                    for (int i = 0; i < errors.length() && i < 3; i++) {
                        JSONObject one = errors.optJSONObject(i);
                        String msg = one == null ? errors.optString(i, "")
                                : optString(one, "message");
                        if (msg.isEmpty() && one != null) {
                            msg = optString(one, "field") + " " + optString(one, "code");
                        }
                        if (!msg.trim().isEmpty()) {
                            if (sb.length() > 0) sb.append(" — ");
                            sb.append(msg.trim());
                        }
                    }
                    detail = sb.toString();
                }
            }
        } catch (Exception ignored) {
            // Keep the generic message below.
        }
        boolean rateLimited = code == 429
                || (code == 403 && (lastRateRemaining == 0
                        || detail.toLowerCase(java.util.Locale.US).contains("rate limit")));
        ApiException e;
        if (rateLimited) {
            e = new ApiException(
                    "محدودیت درخواست‌های گیت‌هاب تموم شده. کمی صبر کن و دوباره تلاش کن، "
                            + "یا تو بخش «حساب» با توکن گیت‌هابت وارد شو تا محدودیتت بیشتر بشه.",
                    code);
            e.rateResetEpoch = rateReset;
        } else if (code == 401) {
            e = new ApiException(
                    "توکن گیت‌هاب معتبر نیست یا منقضی شده. تو بخش «حساب» دوباره وارد شو.", code);
        } else if (code == 404) {
            e = new ApiException(detail.isEmpty() ? "پیدا نشد (۴۰۴)." : detail, code);
        } else {
            e = new ApiException(detail.isEmpty()
                    ? "خطای گیت‌هاب (کد " + code + "). دوباره تلاش کن."
                    : "خطای گیت‌هاب (کد " + code + "): " + detail, code);
            if (code == 403) e.rateResetEpoch = rateReset;
        }
        return e;
    }

    private static int clampPage(int page) {
        return Math.max(1, page);
    }

    private static int clampPerPage(int perPage) {
        return Math.max(1, Math.min(100, perPage));
    }

    /** "/repos/{owner}/{repo}" for a validated "owner/repo" name. */
    private static String repoApiPath(String fullName) throws ApiException {
        if (fullName == null || !fullName.contains("/")) {
            throw new ApiException("نام مخزن درست نیست.", -3);
        }
        String[] parts = fullName.trim().split("/", 2);
        if (parts[0].trim().isEmpty() || parts[1].trim().isEmpty()) {
            throw new ApiException("نام مخزن درست نیست.", -3);
        }
        return "/repos/" + encodeSegment(parts[0]) + "/" + encodeSegment(parts[1]);
    }

    private static String userApiPath(String login) throws ApiException {
        String l = login == null ? "" : login.trim();
        if (l.isEmpty()) throw new ApiException("نام کاربری درست نیست.", -3);
        return "/users/" + encodeSegment(l);
    }

    private static User parseUser(JSONObject item) {
        User user = new User();
        if (item == null) return user;
        user.login = optString(item, "login");
        user.name = optString(item, "name");
        user.avatarUrl = optString(item, "avatar_url");
        user.publicRepos = item.optLong("public_repos", 0);
        user.followers = item.optLong("followers", 0);
        user.following = item.optLong("following", 0);
        user.bio = optString(item, "bio");
        user.blog = optString(item, "blog");
        user.company = optString(item, "company");
        user.location = optString(item, "location");
        user.htmlUrl = optString(item, "html_url");
        user.type = optString(item, "type");
        user.createdAt = optString(item, "created_at");
        return user;
    }

    private static List<User> parseUserList(JSONArray arr) {
        List<User> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item == null) continue;
            User user = parseUser(item);
            if (!user.login.isEmpty()) out.add(user);
        }
        return out;
    }

    private static List<Repo> parseRepoList(JSONArray arr) {
        List<Repo> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item == null) continue;
            Repo repo = parseRepo(item);
            if (!repo.fullName.isEmpty()) out.add(repo);
        }
        return out;
    }

    // ---------- Star / follow ----------

    /** Star a repo ("owner/repo"). Needs a token. */
    public boolean starRepo(String fullName) throws ApiException {
        requireToken();
        String[] parts = splitRepo(fullName);
        request("PUT", "/user/starred/" + encodeSegment(parts[0])
                + "/" + encodeSegment(parts[1]), null);
        return true;
    }

    /** Remove your star from a repo. Needs a token. */
    public boolean unstarRepo(String fullName) throws ApiException {
        requireToken();
        String[] parts = splitRepo(fullName);
        request("DELETE", "/user/starred/" + encodeSegment(parts[0])
                + "/" + encodeSegment(parts[1]), null);
        return true;
    }

    /** True when the signed-in user has starred the repo. Needs a token. */
    public boolean isStarred(String fullName) throws ApiException {
        requireToken();
        String[] parts = splitRepo(fullName);
        try {
            request("GET", "/user/starred/" + encodeSegment(parts[0])
                    + "/" + encodeSegment(parts[1]), null);
            return true;
        } catch (ApiException e) {
            if (e.httpCode == 404) return false;
            throw e;
        }
    }

    /** Follow a user. Needs a token. */
    public boolean followUser(String login) throws ApiException {
        requireToken();
        request("PUT", "/user/following/" + encodeSegment(requireLogin(login)), null);
        return true;
    }

    /** Unfollow a user. Needs a token. */
    public boolean unfollowUser(String login) throws ApiException {
        requireToken();
        request("DELETE", "/user/following/" + encodeSegment(requireLogin(login)), null);
        return true;
    }

    /** True when the signed-in user follows {@code login}. Needs a token. */
    public boolean isFollowing(String login) throws ApiException {
        requireToken();
        try {
            request("GET", "/user/following/" + encodeSegment(requireLogin(login)), null);
            return true;
        } catch (ApiException e) {
            if (e.httpCode == 404) return false;
            throw e;
        }
    }

    private static String requireLogin(String login) throws ApiException {
        String l = login == null ? "" : login.trim();
        if (l.isEmpty()) throw new ApiException("نام کاربری درست نیست.", -3);
        return l;
    }

    private static String[] splitRepo(String fullName) throws ApiException {
        if (fullName == null || !fullName.contains("/")) {
            throw new ApiException("نام مخزن درست نیست.", -3);
        }
        String[] parts = fullName.trim().split("/", 2);
        if (parts[0].trim().isEmpty() || parts[1].trim().isEmpty()) {
            throw new ApiException("نام مخزن درست نیست.", -3);
        }
        return new String[]{parts[0].trim(), parts[1].trim()};
    }

    // ---------- Issues & comments ----------

    private static Issue parseIssue(JSONObject item) {
        Issue issue = new Issue();
        if (item == null) return issue;
        issue.id = item.optLong("id", 0);
        issue.number = item.optInt("number", 0);
        issue.title = optString(item, "title");
        issue.body = optString(item, "body");
        issue.state = optString(item, "state");
        issue.htmlUrl = optString(item, "html_url");
        issue.createdAt = optString(item, "created_at");
        issue.updatedAt = optString(item, "updated_at");
        issue.comments = item.optInt("comments", 0);
        issue.isPullRequest = item.has("pull_request") && !item.isNull("pull_request");
        JSONObject user = item.optJSONObject("user");
        if (user != null) {
            issue.userLogin = optString(user, "login");
            issue.avatarUrl = optString(user, "avatar_url");
        }
        JSONArray labels = item.optJSONArray("labels");
        if (labels != null) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < labels.length(); i++) {
                JSONObject label = labels.optJSONObject(i);
                String name = label == null ? labels.optString(i, "")
                        : optString(label, "name");
                if (name == null || name.trim().isEmpty()) continue;
                if (sb.length() > 0) sb.append(", ");
                sb.append(name.trim());
            }
            issue.labels = sb.toString();
        }
        return issue;
    }

    private static Comment parseComment(JSONObject item) {
        Comment comment = new Comment();
        if (item == null) return comment;
        comment.id = item.optLong("id", 0);
        comment.body = optString(item, "body");
        comment.htmlUrl = optString(item, "html_url");
        comment.createdAt = optString(item, "created_at");
        comment.updatedAt = optString(item, "updated_at");
        JSONObject user = item.optJSONObject("user");
        if (user != null) {
            comment.userLogin = optString(user, "login");
            comment.avatarUrl = optString(user, "avatar_url");
        }
        return comment;
    }

    /** Open issues of a repo, newest first, pull requests excluded. */
    public List<Issue> listIssues(String fullName) throws ApiException {
        return listIssues(fullName, "open", 1, 30);
    }

    /**
     * Issues of a repo. {@code state} is "open", "closed" or "all"
     * (anything else means "open"). Pull requests, which GitHub mixes
     * into this endpoint, are filtered out.
     */
    public List<Issue> listIssues(String fullName, String state, int page, int perPage)
            throws ApiException {
        String s = "closed".equals(state) || "all".equals(state) ? state : "open";
        JSONArray arr = getArray(repoApiPath(fullName) + "/issues?state=" + s
                + "&sort=created&direction=desc&per_page=" + clampPerPage(perPage)
                + "&page=" + clampPage(page));
        List<Issue> out = new ArrayList<>();
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item == null) continue;
            Issue issue = parseIssue(item);
            if (issue.number > 0 && !issue.isPullRequest) out.add(issue);
        }
        return out;
    }

    /** One issue by number. */
    public Issue getIssue(String fullName, int issueNumber) throws ApiException {
        return parseIssue(getObject(repoApiPath(fullName) + "/issues/" + issueNumber));
    }

    /** Create an issue. Needs a token. */
    public Issue createIssue(String fullName, String title, String body)
            throws ApiException {
        return createIssue(fullName, title, body, null);
    }

    /** Create an issue with optional labels. Needs a token. */
    public Issue createIssue(String fullName, String title, String body, String[] labels)
            throws ApiException {
        requireToken();
        if (title == null || title.trim().isEmpty()) {
            throw new ApiException("عنوان ایشو خالیه.", -3);
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("title", title.trim());
            if (body != null && !body.isEmpty()) payload.put("body", body);
            if (labels != null && labels.length > 0) {
                JSONArray arr = new JSONArray();
                for (String label : labels) {
                    if (label != null && !label.trim().isEmpty()) arr.put(label.trim());
                }
                if (arr.length() > 0) payload.put("labels", arr);
            }
            return parseIssue(requestObject("POST",
                    repoApiPath(fullName) + "/issues", payload));
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /** Edit/close an issue. Null fields unchanged. Needs a token. */
    public Issue updateIssue(String fullName, int issueNumber, String title,
                             String body, String state) throws ApiException {
        requireToken();
        try {
            JSONObject payload = new JSONObject();
            if (title != null) payload.put("title", title);
            if (body != null) payload.put("body", body);
            if (state != null) payload.put("state", state);
            return parseIssue(requestObject("PATCH",
                    repoApiPath(fullName) + "/issues/" + issueNumber, payload));
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /** Comments on an issue (also works for a PR conversation), oldest first. */
    public List<Comment> listIssueComments(String fullName, int issueNumber, int page)
            throws ApiException {
        JSONArray arr = getArray(repoApiPath(fullName) + "/issues/" + issueNumber
                + "/comments?per_page=30&page=" + clampPage(page));
        List<Comment> out = new ArrayList<>();
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item != null) out.add(parseComment(item));
        }
        return out;
    }

    public List<Comment> listIssueComments(String fullName, int issueNumber)
            throws ApiException {
        return listIssueComments(fullName, issueNumber, 1);
    }

    /** Comment on an issue (or PR conversation). Needs a token. */
    public Comment createIssueComment(String fullName, int issueNumber, String body)
            throws ApiException {
        requireToken();
        if (body == null || body.trim().isEmpty()) {
            throw new ApiException("متن کامنت خالیه.", -3);
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("body", body);
            return parseComment(requestObject("POST",
                    repoApiPath(fullName) + "/issues/" + issueNumber + "/comments",
                    payload));
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    // ---------- Pull requests ----------

    private static PullRequest parsePullRequest(JSONObject item) {
        PullRequest pr = new PullRequest();
        if (item == null) return pr;
        pr.id = item.optLong("id", 0);
        pr.number = item.optInt("number", 0);
        pr.title = optString(item, "title");
        pr.body = optString(item, "body");
        pr.state = optString(item, "state");
        pr.htmlUrl = optString(item, "html_url");
        pr.createdAt = optString(item, "created_at");
        pr.updatedAt = optString(item, "updated_at");
        pr.mergedAt = optString(item, "merged_at");
        pr.draft = item.optBoolean("draft", false);
        JSONObject user = item.optJSONObject("user");
        if (user != null) {
            pr.userLogin = optString(user, "login");
            pr.avatarUrl = optString(user, "avatar_url");
        }
        JSONObject head = item.optJSONObject("head");
        if (head != null) pr.headRef = optString(head, "ref");
        JSONObject base = item.optJSONObject("base");
        if (base != null) pr.baseRef = optString(base, "ref");
        return pr;
    }

    /** Open pull requests of a repo, newest first. */
    public List<PullRequest> listPullRequests(String fullName) throws ApiException {
        return listPullRequests(fullName, "open", 1, 30);
    }

    /** Pull requests of a repo; {@code state} is "open", "closed" or "all". */
    public List<PullRequest> listPullRequests(String fullName, String state,
                                              int page, int perPage) throws ApiException {
        String s = "closed".equals(state) || "all".equals(state) ? state : "open";
        JSONArray arr = getArray(repoApiPath(fullName) + "/pulls?state=" + s
                + "&sort=created&direction=desc&per_page=" + clampPerPage(perPage)
                + "&page=" + clampPage(page));
        List<PullRequest> out = new ArrayList<>();
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item == null) continue;
            PullRequest pr = parsePullRequest(item);
            if (pr.number > 0) out.add(pr);
        }
        return out;
    }

    /** Conversation comments on a pull request (same thread as issues). */
    public List<Comment> listPullRequestComments(String fullName, int prNumber, int page)
            throws ApiException {
        return listIssueComments(fullName, prNumber, page);
    }

    public List<Comment> listPullRequestComments(String fullName, int prNumber)
            throws ApiException {
        return listIssueComments(fullName, prNumber, 1);
    }

    /** Review (diff-line) comments on a pull request. */
    public List<Comment> listPullRequestReviewComments(String fullName, int prNumber,
                                                       int page) throws ApiException {
        JSONArray arr = getArray(repoApiPath(fullName) + "/pulls/" + prNumber
                + "/comments?per_page=30&page=" + clampPage(page));
        List<Comment> out = new ArrayList<>();
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item != null) out.add(parseComment(item));
        }
        return out;
    }

    /** Comment on a pull request conversation. Needs a token. */
    public Comment createPullRequestComment(String fullName, int prNumber, String body)
            throws ApiException {
        return createIssueComment(fullName, prNumber, body);
    }

    // ---------- Notifications ----------

    private static Notification parseNotification(JSONObject item) {
        Notification n = new Notification();
        if (item == null) return n;
        n.id = optString(item, "id");
        n.reason = optString(item, "reason");
        n.unread = item.optBoolean("unread", false);
        n.updatedAt = optString(item, "updated_at");
        n.lastReadAt = optString(item, "last_read_at");
        JSONObject subject = item.optJSONObject("subject");
        if (subject != null) {
            n.title = optString(subject, "title");
            n.type = optString(subject, "type");
            n.subjectUrl = optString(subject, "url");
            n.subjectNumber = trailingNumber(n.subjectUrl);
        }
        JSONObject repo = item.optJSONObject("repository");
        if (repo != null) {
            n.repoFullName = optString(repo, "full_name");
            JSONObject owner = repo.optJSONObject("owner");
            if (owner != null) n.repoAvatarUrl = optString(owner, "avatar_url");
        }
        return n;
    }

    /** Number at the end of an API URL path, e.g. .../issues/42 -> 42. */
    private static int trailingNumber(String url) {
        if (url == null || url.isEmpty()) return 0;
        int slash = url.lastIndexOf('/');
        if (slash < 0 || slash == url.length() - 1) return 0;
        try {
            return Integer.parseInt(url.substring(slash + 1).trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** Unread notifications of the signed-in user, newest first. Needs a token. */
    public List<Notification> listNotifications(int page) throws ApiException {
        return listNotifications(false, false, page, 30);
    }

    /**
     * Notifications of the signed-in user. {@code all} includes already
     * read ones; {@code participating} keeps only threads the user takes
     * part in. Needs a token.
     */
    public List<Notification> listNotifications(boolean all, boolean participating,
                                                int page, int perPage) throws ApiException {
        requireToken();
        JSONArray arr = getArray("/notifications?all=" + all
                + "&participating=" + participating
                + "&per_page=" + clampPerPage(perPage) + "&page=" + clampPage(page));
        List<Notification> out = new ArrayList<>();
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item == null) continue;
            Notification n = parseNotification(item);
            if (!n.id.isEmpty()) out.add(n);
        }
        return out;
    }

    /** Mark one notification thread as read. Needs a token. */
    public boolean markNotificationRead(String threadId) throws ApiException {
        requireToken();
        String id = threadId == null ? "" : threadId.trim();
        if (id.isEmpty()) throw new ApiException("شناسه‌ی اعلان درست نیست.", -3);
        request("PATCH", "/notifications/threads/" + encodeSegment(id), null);
        return true;
    }

    /** Mark every notification as read. Needs a token. */
    public boolean markAllNotificationsRead() throws ApiException {
        requireToken();
        request("PUT", "/notifications", new JSONObject());
        return true;
    }

    /** Mark all notifications of one repo as read. Needs a token. */
    public boolean markRepoNotificationsRead(String fullName) throws ApiException {
        requireToken();
        request("PUT", repoApiPath(fullName) + "/notifications", new JSONObject());
        return true;
    }

    // ---------- Create repo / release, upload asset ----------

    /** Create a repo for the signed-in user. Needs a token. */
    public Repo createRepo(String name, String description, boolean isPrivate)
            throws ApiException {
        return createRepo(name, description, isPrivate, false);
    }

    /**
     * Create a repo for the signed-in user; {@code autoInit} adds an
     * initial README commit. Needs a token.
     */
    public Repo createRepo(String name, String description, boolean isPrivate,
                           boolean autoInit) throws ApiException {
        requireToken();
        if (name == null || name.trim().isEmpty()) {
            throw new ApiException("نام مخزن خالیه.", -3);
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("name", name.trim());
            if (description != null && !description.isEmpty()) {
                payload.put("description", description);
            }
            payload.put("private", isPrivate);
            payload.put("auto_init", autoInit);
            return parseRepo(requestObject("POST", "/user/repos", payload));
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /** Create a (published, non-prerelease) release. Needs a token. */
    public Release createRelease(String fullName, String tagName, String name, String body)
            throws ApiException {
        return createRelease(fullName, tagName, name, body, false, false);
    }

    /**
     * Create a release; the tag is created from the default branch when
     * it does not exist yet. The returned {@link Release} carries the
     * release {@code id} and {@code uploadUrl} for asset uploads.
     * Needs a token.
     */
    public Release createRelease(String fullName, String tagName, String name,
                                 String body, boolean prerelease, boolean draft)
            throws ApiException {
        requireToken();
        if (tagName == null || tagName.trim().isEmpty()) {
            throw new ApiException("تگ ریلیز خالیه.", -3);
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("tag_name", tagName.trim());
            if (name != null && !name.isEmpty()) payload.put("name", name);
            if (body != null && !body.isEmpty()) payload.put("body", body);
            payload.put("prerelease", prerelease);
            payload.put("draft", draft);
            return parseRelease(requestObject("POST",
                    repoApiPath(fullName) + "/releases", payload));
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /**
     * Upload a binary file as a release asset (uploads.github.com).
     * The content type is guessed from the file extension when
     * {@code contentType} is null/empty. Needs a token.
     */
    public Asset uploadReleaseAsset(String fullName, long releaseId, File file,
                                    String contentType) throws ApiException {
        return uploadReleaseAsset(fullName, releaseId, file, contentType, null);
    }

    /** As above, reporting upload progress through {@code listener}. */
    public Asset uploadReleaseAsset(String fullName, long releaseId, File file,
                                    String contentType, ProgressListener listener)
            throws ApiException {
        requireToken();
        if (releaseId <= 0) throw new ApiException("شناسه‌ی ریلیز درست نیست.", -3);
        String[] parts = splitRepo(fullName);
        String url = "https://uploads.github.com/repos/"
                + encodeSegment(parts[0]) + "/" + encodeSegment(parts[1])
                + "/releases/" + releaseId + "/assets";
        return uploadAssetTo(url, file, contentType, listener);
    }

    /**
     * Upload using a release's {@code upload_url} template (the
     * "{?name,label}" suffix is stripped and replaced with the file
     * name). Only uploads.github.com URLs are accepted. Needs a token.
     */
    public Asset uploadReleaseAsset(String uploadUrl, File file, String contentType)
            throws ApiException {
        requireToken();
        String url = uploadUrl == null ? "" : uploadUrl.trim();
        int brace = url.indexOf('{');
        if (brace >= 0) url = url.substring(0, brace);
        if (!url.startsWith("https://uploads.github.com/")) {
            throw new ApiException("آدرس آپلود معتبر نیست.", -3);
        }
        return uploadAssetTo(url, file, contentType, null);
    }

    private Asset uploadAssetTo(String baseUrl, File file, String contentType,
                                ProgressListener listener) throws ApiException {
        if (file == null || !file.isFile() || file.length() <= 0) {
            throw new ApiException("فایل آپلود پیدا نشد یا خالیه.", -3);
        }
        String name = file.getName();
        String url = baseUrl + "?name=" + encodeSegment(name);
        String type = contentType == null || contentType.trim().isEmpty()
                ? guessContentType(name) : contentType.trim();
        long total = file.length();
        HttpURLConnection conn = null;
        try {
            conn = open(url);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setConnectTimeout(30000);
            conn.setReadTimeout(120000);
            conn.setRequestProperty("Content-Type", type);
            conn.setFixedLengthStreamingMode(total);
            try (java.io.FileInputStream in = new java.io.FileInputStream(file);
                 OutputStream out = conn.getOutputStream()) {
                byte[] buf = new byte[65536];
                long sent = 0;
                long lastReport = 0;
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    sent += n;
                    if (listener != null && sent - lastReport > 262144) {
                        lastReport = sent;
                        listener.onProgress(sent, total);
                    }
                }
                out.flush();
                if (listener != null) listener.onProgress(sent, total);
            }
            int code = conn.getResponseCode();
            long rateReset = updateRateLimit(conn);
            InputStream in = code >= 200 && code < 300
                    ? conn.getInputStream() : conn.getErrorStream();
            String body = readAll(in, code >= 200 && code < 300
                    ? MAX_API_RESPONSE_BYTES : MAX_ERROR_RESPONSE_BYTES);
            if (code < 200 || code >= 300) {
                throw apiError(code, body, rateReset);
            }
            ETAG_CACHE.clear();
            try {
                return parseAsset(new JSONObject(body));
            } catch (JSONException e) {
                throw new ApiException("پاسخ گیت‌هاب قابل خوندن نبود. دوباره تلاش کن.", -2);
            }
        } catch (IOException e) {
            throw new ApiException(
                    "آپلود قطع شد. اینترنتت رو چک کن و دوباره تلاش کن.", -1);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static Asset parseAsset(JSONObject item) {
        Asset asset = new Asset();
        if (item == null) return asset;
        asset.id = item.optLong("id", 0);
        asset.name = optString(item, "name");
        asset.downloadUrl = optString(item, "browser_download_url");
        asset.size = item.optLong("size", 0);
        asset.downloadCount = item.optLong("download_count", 0);
        asset.digest = optString(item, "digest");
        asset.contentType = optString(item, "content_type");
        asset.state = optString(item, "state");
        return asset;
    }

    private static String guessContentType(String fileName) {
        String lower = fileName == null ? "" : fileName.toLowerCase(java.util.Locale.US);
        if (lower.endsWith(".apk")) return "application/vnd.android.package-archive";
        if (lower.endsWith(".zip")) return "application/zip";
        if (lower.endsWith(".gz") || lower.endsWith(".tgz")) return "application/gzip";
        if (lower.endsWith(".tar")) return "application/x-tar";
        if (lower.endsWith(".json")) return "application/json";
        if (lower.endsWith(".txt") || lower.endsWith(".md")) return "text/plain";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        return "application/octet-stream";
    }

    // ---------- Update repo metadata / topics ----------

    /**
     * Update a repo's description and homepage. Pass null to leave a
     * field unchanged, "" to clear it. Needs a token (admin on the repo).
     */
    public Repo updateRepo(String fullName, String description, String homepage)
            throws ApiException {
        requireToken();
        try {
            JSONObject payload = new JSONObject();
            if (description != null) payload.put("description", description);
            if (homepage != null) payload.put("homepage", homepage);
            if (payload.length() == 0) {
                throw new ApiException("چیزی برای ویرایش نیست.", -3);
            }
            return parseRepo(requestObject("PATCH", repoApiPath(fullName), payload));
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /** Replace a repo's topics. Needs a token. */
    public List<String> updateRepoTopics(String fullName, List<String> topics)
            throws ApiException {
        requireToken();
        try {
            JSONArray names = new JSONArray();
            if (topics != null) {
                for (String topic : topics) {
                    if (topic == null) continue;
                    String t = topic.trim().toLowerCase(java.util.Locale.US)
                            .replace(' ', '-');
                    if (!t.isEmpty()) names.put(t);
                }
            }
            JSONObject payload = new JSONObject();
            payload.put("names", names);
            JSONObject result = requestObject("PUT",
                    repoApiPath(fullName) + "/topics", payload);
            List<String> out = new ArrayList<>();
            JSONArray arr = result.optJSONArray("names");
            if (arr != null) {
                for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
                    String t = arr.optString(i, "");
                    if (t != null && !t.isEmpty()) out.add(t);
                }
            }
            return out;
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    public List<String> updateRepoTopics(String fullName, String[] topics)
            throws ApiException {
        List<String> list = new ArrayList<>();
        if (topics != null) {
            for (String t : topics) list.add(t);
        }
        return updateRepoTopics(fullName, list);
    }

    /**
     * Update description, homepage and (when {@code topics} is non-null)
     * topics in one call. Null description/homepage leaves them as-is.
     * Needs a token.
     */
    public Repo updateRepoDetails(String fullName, String description, String homepage,
                                  List<String> topics) throws ApiException {
        Repo repo = null;
        if (description != null || homepage != null) {
            repo = updateRepo(fullName, description, homepage);
        }
        if (topics != null) {
            List<String> saved = updateRepoTopics(fullName, topics);
            if (repo == null) repo = repoDetails(fullName);
            if (repo != null) {
                StringBuilder sb = new StringBuilder();
                for (String t : saved) {
                    if (sb.length() > 0) sb.append(", ");
                    sb.append(t);
                }
                repo.topics = sb.toString();
            }
        }
        if (repo == null) repo = repoDetails(fullName);
        return repo;
    }

    // ---------- README / file contents ----------

    /** Encode each path segment, keeping "/" separators. */
    private static String encodeFilePath(String path) {
        String p = path == null ? "" : path.trim();
        while (p.startsWith("/")) p = p.substring(1);
        String[] segments = p.split("/");
        StringBuilder sb = new StringBuilder();
        for (String segment : segments) {
            if (segment.isEmpty()) continue;
            if (sb.length() > 0) sb.append('/');
            sb.append(encodeSegment(segment));
        }
        return sb.toString();
    }

    private static RepoFile parseRepoFile(JSONObject item) {
        RepoFile file = new RepoFile();
        if (item == null) return file;
        file.name = optString(item, "name");
        file.path = optString(item, "path");
        file.sha = optString(item, "sha");
        file.size = item.optLong("size", 0);
        file.htmlUrl = optString(item, "html_url");
        String encoding = optString(item, "encoding");
        String content = optString(item, "content");
        if ("base64".equals(encoding) && !content.isEmpty()) {
            try {
                byte[] decoded = android.util.Base64.decode(content,
                        android.util.Base64.DEFAULT);
                file.content = new String(decoded, StandardCharsets.UTF_8);
            } catch (Exception e) {
                file.content = "";
            }
        } else if ("none".equals(encoding)) {
            // File over 1 MB: contents API returns no body.
            file.content = "";
        } else {
            file.content = content;
        }
        return file;
    }

    /**
     * README of a repo with decoded markdown and its blob sha (needed
     * for {@link #updateReadme}), or null when the repo has no README.
     */
    public RepoFile getReadme(String fullName) throws ApiException {
        try {
            return parseRepoFile(getObject(repoApiPath(fullName) + "/readme"));
        } catch (ApiException e) {
            if (e.httpCode == 404) return null;
            throw e;
        }
    }

    /** Any repo file via the contents API, or null when not found. */
    public RepoFile getFileContent(String fullName, String path) throws ApiException {
        try {
            return parseRepoFile(getObject(repoApiPath(fullName) + "/contents/"
                    + encodeFilePath(path)));
        } catch (ApiException e) {
            if (e.httpCode == 404) return null;
            throw e;
        }
    }

    /**
     * Create or update the README (README.md). When {@code sha} is
     * null/empty the current README is looked up first, so this works
     * both for a brand-new README and for edits; pass the sha from
     * {@link #getReadme} to skip that lookup and to detect conflicts
     * (GitHub answers 409 when the file changed meanwhile).
     * Needs a token.
     */
    public RepoFile updateReadme(String fullName, String markdownContent,
                                 String commitMessage, String sha)
            throws ApiException {
        requireToken();
        String path = "README.md";
        String useSha = sha == null ? "" : sha.trim();
        if (useSha.isEmpty()) {
            RepoFile existing = getReadme(fullName);
            if (existing != null) {
                if (!existing.path.isEmpty()) path = existing.path;
                useSha = existing.sha;
            }
        }
        return putFileContent(fullName, path, markdownContent, commitMessage, useSha);
    }

    /** Create or update any text file in a repo. Needs a token. */
    public RepoFile updateFileContent(String fullName, String path, String textContent,
                                      String commitMessage, String sha)
            throws ApiException {
        requireToken();
        return putFileContent(fullName, path, textContent, commitMessage,
                sha == null ? "" : sha.trim());
    }

    private RepoFile putFileContent(String fullName, String path, String textContent,
                                    String commitMessage, String sha)
            throws ApiException {
        if (path == null || path.trim().isEmpty()) {
            throw new ApiException("مسیر فایل درست نیست.", -3);
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("message", commitMessage == null || commitMessage.trim().isEmpty()
                    ? "Update " + path.trim() : commitMessage);
            String encoded = android.util.Base64.encodeToString(
                    (textContent == null ? "" : textContent)
                            .getBytes(StandardCharsets.UTF_8),
                    android.util.Base64.NO_WRAP);
            payload.put("content", encoded);
            if (sha != null && !sha.trim().isEmpty()) payload.put("sha", sha.trim());
            JSONObject result = requestObject("PUT", repoApiPath(fullName)
                    + "/contents/" + encodeFilePath(path), payload);
            JSONObject contentObj = result.optJSONObject("content");
            RepoFile file = parseRepoFile(contentObj);
            if (file.path.isEmpty()) file.path = path.trim();
            file.content = textContent == null ? "" : textContent;
            return file;
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    // ---------- Search users / code, gists, followers ----------

    /** Search users by login/name; most-followed first. */
    public List<User> searchUsers(String query, int page) throws ApiException {
        return searchUsers(query, page, 30);
    }

    public List<User> searchUsers(String query, int page, int perPage)
            throws ApiException {
        String q = formEncode(query == null ? "" : query.trim());
        JSONObject root = getObject("/search/users?q=" + q
                + "&sort=followers&order=desc&per_page=" + clampPerPage(perPage)
                + "&page=" + clampPage(page));
        return parseUserList(root.optJSONArray("items"));
    }

    /**
     * Search code. GitHub requires authentication for code search, so a
     * token is needed; qualifiers such as repo:owner/name or
     * language:java can be included in {@code query}.
     */
    public List<CodeResult> searchCode(String query, int page) throws ApiException {
        return searchCode(query, page, 30);
    }

    public List<CodeResult> searchCode(String query, int page, int perPage)
            throws ApiException {
        requireToken();
        String q = formEncode(query == null ? "" : query.trim());
        JSONObject root = getObject("/search/code?q=" + q
                + "&per_page=" + clampPerPage(perPage) + "&page=" + clampPage(page));
        List<CodeResult> out = new ArrayList<>();
        JSONArray items = root.optJSONArray("items");
        if (items == null) return out;
        for (int i = 0; i < items.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = items.optJSONObject(i);
            if (item == null) continue;
            CodeResult result = new CodeResult();
            result.name = optString(item, "name");
            result.path = optString(item, "path");
            result.htmlUrl = optString(item, "html_url");
            result.score = item.optDouble("score", 0);
            JSONObject repo = item.optJSONObject("repository");
            if (repo != null) {
                result.repoFullName = optString(repo, "full_name");
                JSONObject owner = repo.optJSONObject("owner");
                if (owner != null) result.ownerLogin = optString(owner, "login");
            }
            out.add(result);
        }
        return out;
    }

    private static List<Gist> parseGistList(JSONArray arr) {
        List<Gist> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length() && i < MAX_RESPONSE_ITEMS; i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item == null) continue;
            Gist gist = new Gist();
            gist.id = optString(item, "id");
            gist.description = optString(item, "description");
            gist.htmlUrl = optString(item, "html_url");
            gist.createdAt = optString(item, "created_at");
            gist.updatedAt = optString(item, "updated_at");
            gist.isPublic = item.optBoolean("public", false);
            gist.comments = item.optInt("comments", 0);
            JSONObject owner = item.optJSONObject("owner");
            if (owner != null) {
                gist.ownerLogin = optString(owner, "login");
                gist.avatarUrl = optString(owner, "avatar_url");
            }
            JSONObject files = item.optJSONObject("files");
            if (files != null) {
                StringBuilder sb = new StringBuilder();
                java.util.Iterator<String> keys = files.keys();
                while (keys.hasNext()) {
                    String key = keys.next();
                    if (sb.length() > 0) sb.append(", ");
                    sb.append(key);
                }
                gist.files = sb.toString();
            }
            if (!gist.id.isEmpty()) out.add(gist);
        }
        return out;
    }

    /** Gists of the signed-in user (public and secret). Needs a token. */
    public List<Gist> listMyGists(int page) throws ApiException {
        requireToken();
        return parseGistList(getArray("/gists?per_page=30&page=" + clampPage(page)));
    }

    /** Public gists of a user. */
    public List<Gist> listUserGists(String login, int page) throws ApiException {
        return parseGistList(getArray(userApiPath(login)
                + "/gists?per_page=30&page=" + clampPage(page)));
    }

    /** Recently updated public gists. */
    public List<Gist> listPublicGists(int page) throws ApiException {
        return parseGistList(getArray("/gists/public?per_page=30&page="
                + clampPage(page)));
    }

    /** Convenience: my gists when signed in, otherwise public gists. */
    public List<Gist> listGists(int page) throws ApiException {
        return token.isEmpty() ? listPublicGists(page) : listMyGists(page);
    }

    /** Followers of a user. */
    public List<User> followers(String login, int page) throws ApiException {
        return parseUserList(getArray(userApiPath(login)
                + "/followers?per_page=30&page=" + clampPage(page)));
    }

    /** Users that {@code login} follows. */
    public List<User> following(String login, int page) throws ApiException {
        return parseUserList(getArray(userApiPath(login)
                + "/following?per_page=30&page=" + clampPage(page)));
    }

    /** Followers of the signed-in user. Needs a token. */
    public List<User> myFollowers(int page) throws ApiException {
        requireToken();
        return parseUserList(getArray("/user/followers?per_page=30&page="
                + clampPage(page)));
    }

    /** Users the signed-in user follows. Needs a token. */
    public List<User> myFollowing(int page) throws ApiException {
        requireToken();
        return parseUserList(getArray("/user/following?per_page=30&page="
                + clampPage(page)));
    }

    /** Public profile of any user, or null when not found. */
    public User getUser(String login) throws ApiException {
        try {
            User user = parseUser(getObject(userApiPath(login)));
            return user.login.isEmpty() ? null : user;
        } catch (ApiException e) {
            if (e.httpCode == 404) return null;
            throw e;
        }
    }

    // ---------- Reactions ----------

    /** Valid reaction contents: +1, -1, laugh, confused, heart,
     *  hooray, rocket, eyes. */
    private static String requireReaction(String content) throws ApiException {
        String c = content == null ? "" : content.trim();
        if ("+1".equals(c) || "-1".equals(c) || "laugh".equals(c)
                || "confused".equals(c) || "heart".equals(c) || "hooray".equals(c)
                || "rocket".equals(c) || "eyes".equals(c)) {
            return c;
        }
        throw new ApiException("واکنش معتبر نیست.", -3);
    }

    /**
     * Add a reaction to an issue/PR comment. Returns the raw reaction
     * object (id, content, user). Needs a token.
     */
    public JSONObject addReactionToIssueComment(String fullName, long commentId,
                                                String content) throws ApiException {
        requireToken();
        try {
            JSONObject payload = new JSONObject();
            payload.put("content", requireReaction(content));
            return requestObject("POST", repoApiPath(fullName)
                    + "/issues/comments/" + commentId + "/reactions", payload);
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /** Reactions on an issue/PR comment. */
    public JSONArray listIssueCommentReactions(String fullName, long commentId)
            throws ApiException {
        return getArray(repoApiPath(fullName) + "/issues/comments/" + commentId
                + "/reactions?per_page=100");
    }

    /** Remove one of your reactions from a comment. Needs a token. */
    public boolean deleteReactionFromIssueComment(String fullName, long commentId,
                                                  long reactionId) throws ApiException {
        requireToken();
        request("DELETE", repoApiPath(fullName) + "/issues/comments/" + commentId
                + "/reactions/" + reactionId, null);
        return true;
    }

    /** Add a reaction to an issue itself. Needs a token. */
    public JSONObject addReactionToIssue(String fullName, int issueNumber,
                                         String content) throws ApiException {
        requireToken();
        try {
            JSONObject payload = new JSONObject();
            payload.put("content", requireReaction(content));
            return requestObject("POST", repoApiPath(fullName) + "/issues/"
                    + issueNumber + "/reactions", payload);
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /** Reactions on an issue itself (real GitHub counts). */
    public JSONArray listIssueReactions(String fullName, int issueNumber)
            throws ApiException {
        return getArray(repoApiPath(fullName) + "/issues/" + issueNumber
                + "/reactions?per_page=100");
    }

    // ---------- Profile / my repos / trending ----------

    /**
     * Update the signed-in user's profile. Null fields are left
     * unchanged, "" clears a field. Needs a token (user scope).
     */
    public User updateProfile(String name, String bio, String blog)
            throws ApiException {
        try {
            JSONObject fields = new JSONObject();
            if (name != null) fields.put("name", name);
            if (bio != null) fields.put("bio", bio);
            if (blog != null) fields.put("blog", blog);
            return updateProfile(fields);
        } catch (JSONException e) {
            throw new ApiException("درخواست قابل ساختن نبود.", -2);
        }
    }

    /**
     * Update the signed-in user's profile from raw fields; GitHub
     * accepts name, email, blog, twitter_username, company, location,
     * hireable and bio. Needs a token.
     */
    public User updateProfile(JSONObject fields) throws ApiException {
        requireToken();
        if (fields == null || fields.length() == 0) {
            throw new ApiException("چیزی برای ویرایش نیست.", -3);
        }
        return parseUser(requestObject("PATCH", "/user", fields));
    }

    /** Repos owned by / accessible to the signed-in user, recently
     *  pushed first. Needs a token. */
    public List<Repo> myRepos(int page) throws ApiException {
        return myRepos(page, 30);
    }

    public List<Repo> myRepos(int page, int perPage) throws ApiException {
        requireToken();
        return parseRepoList(getArray("/user/repos?type=all&sort=pushed"
                + "&per_page=" + clampPerPage(perPage) + "&page=" + clampPage(page)));
    }

    /**
     * Trending approximation: GitHub has no official trending API, so
     * this searches repos created within the last {@code sinceDays}
     * days, most-starred first. {@code language} may be null/"" for all
     * languages (e.g. "Java", "Kotlin").
     */
    public List<Repo> trendingRepos(String language, int sinceDays, int perPage)
            throws ApiException {
        int days = Math.max(1, Math.min(365, sinceDays));
        java.util.Calendar cal = java.util.Calendar.getInstance(
                java.util.TimeZone.getTimeZone("UTC"));
        cal.add(java.util.Calendar.DAY_OF_YEAR, -days);
        String since = new java.text.SimpleDateFormat("yyyy-MM-dd",
                java.util.Locale.US).format(cal.getTime());
        StringBuilder q = new StringBuilder("created:>=").append(since);
        if (language != null && !language.trim().isEmpty()) {
            q.append(" language:").append(language.trim());
        }
        return searchRepositories(q.toString(), "stars", clampPerPage(perPage), 1);
    }

    /** Trending today (created in the last day, most-starred first). */
    public List<Repo> trendingToday(String language) throws ApiException {
        return trendingRepos(language, 1, 30);
    }

    /** Trending this week (created in the last 7 days). */
    public List<Repo> trendingThisWeek(String language) throws ApiException {
        return trendingRepos(language, 7, 30);
    }

    /** Trending this month (created in the last 30 days). */
    public List<Repo> trendingThisMonth(String language) throws ApiException {
        return trendingRepos(language, 30, 30);
    }
}
