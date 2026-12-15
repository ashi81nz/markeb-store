package com.markeb.store;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * "More sources" (v51): GitLab + Codeberg open-source discovery and
 * user-added custom source tracking (Orbit-like), Orion-Store-inspired
 * but safe: no bundled pirated premium/mod catalog. Users may add
 * their own GitHub/GitLab/Codeberg repositories (including patched-app
 * repos they choose themselves); those are always labelled user-added
 * in the UI and go through the same pre-install security scan.
 *
 * Security: official APIs only, exact HTTPS hosts
 * (gitlab.com, codeberg.org, api.github.com, www.virustotal.com,
 * hashlookup.circl.lu), no token/account data ever sent, bounded
 * responses, timeouts. The default online hash check is CIRCL
 * hashlookup (free, NO API key): only the SHA-256 hash is sent.
 * VirusTotal is an optional extra, hash-lookup only with the user's
 * own API key. The APK file itself is never uploaded.
 */
public final class MoreSources {
    private MoreSources() { }

    public static class Project {
        public String source = "";      // GitLab | Codeberg | GitHub
        public String name = "";
        public String fullName = "";    // group/project or owner/repo
        public String description = "";
        public long stars = 0;
        public String url = "";
        public String license = "";
        public boolean userAdded = false;
    }

    public static class Asset {
        public String name = "";
        public String downloadUrl = "";
        public long size = 0;
        public String digest = "";
    }

    public static class Release {
        public String tag = "";
        public String name = "";
        public String htmlUrl = "";
        public String publishedAt = "";
        public final List<Asset> apkAssets = new ArrayList<>();
    }

    private static final int MAX_BYTES = 1000000;

    private static String get(String url, String headerName, String headerValue)
            throws Exception {
        URL u = new URL(url);
        String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.US);
        if (!"https".equalsIgnoreCase(u.getProtocol())
                || u.getUserInfo() != null
                || (u.getPort() != -1 && u.getPort() != 443)
                || !isAllowedHost(host)) {
            throw new IOException("blocked host: " + host);
        }
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        c.setConnectTimeout(8000);
        c.setReadTimeout(12000);
        c.setInstanceFollowRedirects(false);
        c.setRequestProperty("User-Agent", "MarkebStore/1.0 (Android)");
        c.setRequestProperty("Accept", "application/json");
        if (headerName != null && headerValue != null && !headerValue.isEmpty()) {
            c.setRequestProperty(headerName, headerValue);
        }
        int code = c.getResponseCode();
        InputStream in = code >= 200 && code < 300
                ? c.getInputStream() : c.getErrorStream();
        String body = "";
        if (in != null) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
                if (out.size() > MAX_BYTES) {
                    c.disconnect();
                    throw new IOException("response too large");
                }
            }
            body = new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
        c.disconnect();
        if (code == 404 && (host.equals("www.virustotal.com")
                || host.equals("hashlookup.circl.lu"))) return "";
        if (code < 200 || code >= 300) {
            throw new IOException("HTTP " + code + " from " + host);
        }
        return body;
    }

    private static String enc(String s) throws Exception {
        return URLEncoder.encode(s == null ? "" : s, "UTF-8")
                .replace("+", "%20");
    }

    // ---------- Discovery (curated open-source search) ----------

    public static List<Project> searchGitLab(String query) throws Exception {
        List<Project> out = new ArrayList<>();
        String url = "https://gitlab.com/api/v4/projects?search="
                + enc(query) + "&order_by=star_count&sort=desc&per_page=20";
        JSONArray arr = new JSONArray(get(url, null, null));
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            Project p = new Project();
            p.source = "GitLab";
            p.name = o.optString("name", "");
            p.fullName = o.optString("path_with_namespace", p.name);
            p.description = o.optString("description", "");
            p.stars = o.optLong("star_count", 0);
            p.url = o.optString("web_url", "");
            JSONObject lic = o.optJSONObject("license");
            if (lic != null) p.license = lic.optString("name", "");
            if (!p.fullName.isEmpty()) out.add(p);
        }
        return out;
    }

    public static List<Project> searchCodeberg(String query) throws Exception {
        List<Project> out = new ArrayList<>();
        String url = "https://codeberg.org/api/v1/repos/search?q="
                + enc(query) + "&limit=20&sort=stars";
        String body = get(url, null, null).trim();
        JSONArray arr = body.startsWith("[") ? new JSONArray(body)
                : new JSONObject(body).optJSONArray("data");
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            Project p = new Project();
            p.source = "Codeberg";
            p.name = o.optString("name", "");
            p.fullName = o.optString("full_name", p.name);
            p.description = o.optString("description", "");
            p.stars = o.optLong("stars_count", o.optLong("stars", 0));
            p.url = o.optString("html_url", "");
            JSONObject lic = o.optJSONObject("license");
            if (lic != null) p.license = lic.optString("name", "");
            if (!p.fullName.isEmpty()) out.add(p);
        }
        return out;
    }

    // ---------- Latest release with APK assets ----------

    public static Release latestRelease(Project p) throws Exception {
        if ("GitLab".equals(p.source)) return gitlabRelease(p);
        if ("Codeberg".equals(p.source)) return forgejoRelease(p);
        return githubRelease(p);
    }

    private static boolean isApk(String name) {
        return name != null && name.toLowerCase(Locale.US).endsWith(".apk");
    }

    private static Release gitlabRelease(Project p) throws Exception {
        String url = "https://gitlab.com/api/v4/projects/"
                + enc(p.fullName) + "/releases?per_page=5";
        JSONArray arr = new JSONArray(get(url, null, null));
        Release best = null;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            Release r = new Release();
            r.tag = o.optString("tag_name", "");
            r.name = o.optString("name", r.tag);
            r.publishedAt = o.optString("released_at",
                    o.optString("created_at", ""));
            r.htmlUrl = p.url + "/-/releases/" + r.tag;
            JSONObject assets = o.optJSONObject("assets");
            JSONArray links = assets == null ? null
                    : assets.optJSONArray("links");
            if (links != null) {
                for (int j = 0; j < links.length(); j++) {
                    JSONObject l = links.optJSONObject(j);
                    if (l == null) continue;
                    String name = l.optString("name", "");
                    String dl = l.optString("direct_asset_url",
                            l.optString("url", ""));
                    if (isApk(name) && dl.startsWith("https://")) {
                        Asset a = new Asset();
                        a.name = new java.io.File(name).getName();
                        a.downloadUrl = dl;
                        r.apkAssets.add(a);
                    }
                }
            }
            if (best == null) best = r;
            if (!r.apkAssets.isEmpty()) return r;
        }
        if (best == null) throw new IOException("no releases");
        return best;
    }

    private static Release forgejoRelease(Project p) throws Exception {
        String url = "https://codeberg.org/api/v1/repos/" + p.fullName
                + "/releases?limit=5";
        JSONArray arr = new JSONArray(get(url, null, null));
        Release best = null;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null || o.optBoolean("draft", false)) continue;
            Release r = new Release();
            r.tag = o.optString("tag_name", "");
            r.name = o.optString("name", r.tag);
            r.htmlUrl = o.optString("html_url", p.url);
            r.publishedAt = o.optString("published_at", "");
            JSONArray assets = o.optJSONArray("assets");
            if (assets != null) {
                for (int j = 0; j < assets.length(); j++) {
                    JSONObject a = assets.optJSONObject(j);
                    if (a == null) continue;
                    String name = a.optString("name", "");
                    String dl = a.optString("browser_download_url", "");
                    if (isApk(name) && dl.startsWith("https://")) {
                        Asset asset = new Asset();
                        asset.name = new java.io.File(name).getName();
                        asset.downloadUrl = dl;
                        asset.size = a.optLong("size", 0);
                        r.apkAssets.add(asset);
                    }
                }
            }
            if (best == null) best = r;
            if (!r.apkAssets.isEmpty()) return r;
        }
        if (best == null) throw new IOException("no releases");
        return best;
    }

    private static Release githubRelease(Project p) throws Exception {
        String url = "https://api.github.com/repos/" + p.fullName
                + "/releases?per_page=5";
        JSONArray arr = new JSONArray(get(url, null, null));
        Release best = null;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null || o.optBoolean("draft", false)) continue;
            Release r = new Release();
            r.tag = o.optString("tag_name", "");
            r.name = o.optString("name", r.tag);
            r.htmlUrl = o.optString("html_url", p.url);
            r.publishedAt = o.optString("published_at", "");
            JSONArray assets = o.optJSONArray("assets");
            if (assets != null) {
                for (int j = 0; j < assets.length(); j++) {
                    JSONObject a = assets.optJSONObject(j);
                    if (a == null) continue;
                    String name = a.optString("name", "");
                    String dl = a.optString("browser_download_url", "");
                    if (isApk(name) && dl.startsWith("https://")) {
                        Asset asset = new Asset();
                        asset.name = new java.io.File(name).getName();
                        asset.downloadUrl = dl;
                        asset.size = a.optLong("size", 0);
                        asset.digest = a.optString("digest", "");
                        r.apkAssets.add(asset);
                    }
                }
            }
            if (best == null) best = r;
            if (!r.apkAssets.isEmpty()) return r;
        }
        if (best == null) throw new IOException("no releases");
        return best;
    }

    // ---------- User-added custom source link parsing ----------

    /**
     * Parses a user-pasted GitHub/GitLab/Codeberg repo or release link
     * into a tracked Project, or returns null. Only those three exact
     * hosts are accepted; the project is marked userAdded.
     */
    public static Project parseUserLink(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.isEmpty() || s.length() > 500) return null;
        if (!s.startsWith("https://")) s = "https://" + s;
        try {
            URL u = new URL(s);
            String host = u.getHost() == null ? ""
                    : u.getHost().toLowerCase(Locale.US);
            String path = u.getPath() == null ? "" : u.getPath();
            String[] parts = path.split("/");
            List<String> seg = new ArrayList<>();
            for (String part : parts) if (!part.isEmpty()) seg.add(part);
            Project p = new Project();
            p.userAdded = true;
            if (host.equals("github.com") && seg.size() >= 2) {
                p.source = "GitHub";
                p.fullName = seg.get(0) + "/" + stripGit(seg.get(1));
            } else if (host.equals("codeberg.org") && seg.size() >= 2) {
                p.source = "Codeberg";
                p.fullName = seg.get(0) + "/" + stripGit(seg.get(1));
            } else if (host.equals("gitlab.com") && seg.size() >= 2) {
                p.source = "GitLab";
                List<String> proj = new ArrayList<>();
                for (String part : seg) {
                    if (part.equals("-")) break;
                    proj.add(part);
                }
                if (proj.size() < 2) return null;
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < proj.size(); i++) {
                    if (i > 0) sb.append('/');
                    sb.append(i == proj.size() - 1
                            ? stripGit(proj.get(i)) : proj.get(i));
                }
                p.fullName = sb.toString();
            } else {
                return null;
            }
            if (!p.fullName.matches("[A-Za-z0-9._\\-/]+")) return null;
            String[] bits = p.fullName.split("/");
            p.name = bits[bits.length - 1];
            p.url = "https://" + host + "/" + p.fullName;
            return p;
        } catch (Exception e) {
            return null;
        }
    }

    private static String stripGit(String s) {
        return s.endsWith(".git") ? s.substring(0, s.length() - 4) : s;
    }

    // ---------- Architecture-aware APK variant suggestion ----------

    /** Higher is better for this device; negative = wrong arch. */
    public static int archScore(String fileName, String[] deviceAbis) {
        String n = fileName == null ? ""
                : fileName.toLowerCase(Locale.US);
        if (!n.endsWith(".apk")) return -1000;
        int score = 0;
        if (n.contains("universal") || n.contains("noarch")
                || n.contains("-all") || n.contains("_all")) score += 40;
        String[][] aliases = {
                {"arm64-v8a", "arm64_v8a", "arm64", "aarch64"},
                {"armeabi-v7a", "armeabi_v7a", "armv7", "armeabi"},
                {"x86_64", "x86-64", "amd64"},
                {"x86", "i386", "i686"},
        };
        String[] abiNames = {"arm64-v8a", "armeabi-v7a", "x86_64", "x86"};
        boolean mentionsArch = false;
        for (int i = 0; i < aliases.length; i++) {
            boolean hit = false;
            for (String alias : aliases[i]) {
                // plain "x86" must not match inside "x86_64" only
                if (alias.equals("x86") && n.contains("x86_64")
                        && !n.replace("x86_64", "").contains("x86")) {
                    continue;
                }
                if (n.contains(alias)) { hit = true; break; }
            }
            if (!hit) continue;
            mentionsArch = true;
            boolean supported = false;
            int rank = 99;
            if (deviceAbis != null) {
                for (int d = 0; d < deviceAbis.length; d++) {
                    if (abiNames[i].equals(deviceAbis[d])) {
                        supported = true;
                        rank = d;
                        break;
                    }
                }
            }
            if (supported) score += 100 - rank * 10;
            else score -= 200;
        }
        if (!mentionsArch) score += 30; // likely universal build
        if (n.contains("debug")) score -= 25;
        if (n.contains("release") || n.contains("stable")) score += 5;
        return score;
    }

    public static Asset recommended(List<Asset> assets, String[] deviceAbis) {
        Asset best = null;
        int bestScore = Integer.MIN_VALUE;
        for (Asset a : assets) {
            int s = archScore(a.name, deviceAbis);
            if (s > bestScore) { bestScore = s; best = a; }
        }
        return best;
    }

    /** Exact HTTPS host allowlist for every request in this class. */
    public static boolean isAllowedHost(String host) {
        if (host == null) return false;
        String h = host.toLowerCase(Locale.US);
        return h.equals("gitlab.com") || h.equals("codeberg.org")
                || h.equals("api.github.com")
                || h.equals("www.virustotal.com")
                || h.equals("hashlookup.circl.lu")
                || h.equals("dns.google");
    }

    // ---------- CIRCL hashlookup (default, NO API key) ----------
    // Free public known-file hash database (incl. NSRL). Only the
    // SHA-256 hash is sent; no key, no account, never the file.
    // A match means "known file" (with a trust value), NOT proof the
    // file is safe; a miss means "unknown", NOT malicious.

    public static String hashLookupUrl(String sha256) throws IOException {
        String hash = sha256 == null ? ""
                : sha256.trim().toLowerCase(Locale.US);
        if (!hash.matches("[0-9a-f]{64}")) {
            throw new IOException("invalid sha256");
        }
        return "https://hashlookup.circl.lu/lookup/sha256/" + hash;
    }

    /** Parse a hashlookup reply: "known:<trust>" (trust -1 if absent),
     *  "unknown" on 404, "unavailable" otherwise. Pure, for tests. */
    public static String parseHashLookup(int code, String body) {
        if (code == 404) return "unknown";
        if (code < 200 || code >= 300 || body == null) return "unavailable";
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"hashlookup:trust\"\\s*:\\s*(\\d+)")
                .matcher(body);
        int trust = -1;
        if (m.find()) {
            try { trust = Integer.parseInt(m.group(1)); }
            catch (NumberFormatException ignored) { trust = -1; }
        }
        if (trust < 0 && !body.contains("\"SHA-256\"")) return "unavailable";
        return "known:" + trust;
    }

    /** No-key online hash reputation check. Returns parseHashLookup
     *  result; throws on network failure (caller labels unavailable
     *  and the local scan result stands). Response read is bounded. */
    public static String hashLookup(String sha256) throws Exception {
        URL u = new URL(hashLookupUrl(sha256));
        if (!"https".equalsIgnoreCase(u.getProtocol())
                || u.getUserInfo() != null
                || (u.getPort() != -1 && u.getPort() != 443)
                || !isAllowedHost(u.getHost())) {
            throw new IOException("blocked host: " + u.getHost());
        }
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        c.setConnectTimeout(8000);
        c.setReadTimeout(12000);
        c.setInstanceFollowRedirects(false);
        c.setRequestProperty("User-Agent", "MarkebStore/1.0 (Android)");
        c.setRequestProperty("Accept", "application/json");
        int code = c.getResponseCode();
        if (code == 404) { c.disconnect(); return "unknown"; }
        InputStream in = code >= 200 && code < 300
                ? c.getInputStream() : c.getErrorStream();
        StringBuilder body = new StringBuilder();
        if (in != null) {
            byte[] buf = new byte[16384];
            int n, total = 0;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > 4194304) break; // bounded; trust is near end
                body.append(new String(buf, 0, n, StandardCharsets.UTF_8));
            }
        }
        c.disconnect();
        return parseHashLookup(code, body.toString());
    }

    // ---------- Team Cymru Malware Hash Registry (NO API key) ----------
    // Free malware-hash registry: a DNS TXT record at
    // <md5>.malware.hash.cymru.com holds "<last-seen-epoch> <AV-hit-%>"
    // when the hash is known malware; NXDOMAIN when it is not.
    // Queried over HTTPS DNS-over-HTTPS (dns.google JSON), exact host,
    // bounded response. Only the MD5 hash is sent, never the file.
    // A hit is strong malware evidence; a miss is NOT proof of safety.

    public static String cymruUrl(String md5) throws IOException {
        String hash = md5 == null ? "" : md5.trim().toLowerCase(Locale.US);
        if (!hash.matches("[0-9a-f]{32}")) {
            throw new IOException("invalid md5");
        }
        return "https://dns.google/resolve?name=" + hash
                + ".malware.hash.cymru.com&type=TXT";
    }

    /** Parse a DoH JSON reply: "malicious:<av-hit-%>", "unknown"
     *  (NXDOMAIN / no answer), or "unavailable". Pure, for tests. */
    public static String parseCymru(String body) {
        if (body == null || body.isEmpty()) return "unavailable";
        java.util.regex.Matcher st = java.util.regex.Pattern
                .compile("\"Status\"\\s*:\\s*(\\d+)").matcher(body);
        int status = st.find() ? Integer.parseInt(st.group(1)) : -1;
        if (status == 3) return "unknown"; // NXDOMAIN: not in registry
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"data\"\\s*:\\s*\"(\\d+)\\s+(\\d{1,3})\"")
                .matcher(body);
        if (m.find()) {
            int pct = Integer.parseInt(m.group(2));
            if (pct >= 0 && pct <= 100) return "malicious:" + pct;
            return "unavailable";
        }
        return status == 0 ? "unknown" : "unavailable";
    }

    /** No-key malware-hash check. Throws on network failure (caller
     *  labels unavailable and the local scan result stands). */
    public static String cymruMhr(String md5) throws Exception {
        return parseCymru(get(cymruUrl(md5), null, null));
    }

    /** VirusTotal report page for a hash; viewing needs no API key. */
    public static String virusTotalPageUrl(String sha256) throws IOException {
        String hash = sha256 == null ? ""
                : sha256.trim().toLowerCase(Locale.US);
        if (!hash.matches("[0-9a-f]{64}")) {
            throw new IOException("invalid sha256");
        }
        return "https://www.virustotal.com/gui/file/" + hash;
    }

    // ---------- VirusTotal (user's own key, hash lookup only) ----------

    /** Returns a short stats line, or "" when VT has no record. */
    public static String virusTotalHash(String sha256, String apiKey)
            throws Exception {
        String hash = sha256 == null ? ""
                : sha256.trim().toLowerCase(Locale.US);
        if (!hash.matches("[0-9a-f]{64}")) {
            throw new IOException("invalid sha256");
        }
        String body = get("https://www.virustotal.com/api/v3/files/" + hash,
                "x-apikey", apiKey == null ? "" : apiKey.trim());
        if (body.isEmpty()) return "";
        JSONObject data = new JSONObject(body).optJSONObject("data");
        JSONObject attrs = data == null ? null
                : data.optJSONObject("attributes");
        JSONObject stats = attrs == null ? null
                : attrs.optJSONObject("last_analysis_stats");
        if (stats == null) return "";
        return "malicious=" + stats.optInt("malicious", 0)
                + " suspicious=" + stats.optInt("suspicious", 0)
                + " harmless=" + stats.optInt("harmless", 0)
                + " undetected=" + stats.optInt("undetected", 0);
    }
}
