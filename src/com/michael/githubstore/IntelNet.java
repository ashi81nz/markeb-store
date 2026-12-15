package com.michael.githubstore;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * External intelligence / network helpers for Markeb Store v23
 * (ideas 21, 23, 41, 42, 81, 87 + security hardening).
 *
 * Pure Java + org.json, minSdk 21, no AndroidX. All methods BLOCK on
 * network I/O: call them off the UI thread.
 *
 * Security rules enforced here:
 *  - HTTPS only. Plain http, URL userinfo (credentials in the URL),
 *    non-standard ports, and literal localhost / private / loopback /
 *    link-local hosts are rejected before any request is made.
 *    (A public hostname that resolves to a private address via DNS is
 *    NOT detected; that would need resolve-and-pin, which breaks TLS
 *    hostname verification, so it is out of scope here.)
 *  - No token/secret is ever sent by search, OSV, status, mirror or
 *    safeHttpsGet calls. The single exception is provenanceCheck(),
 *    whose optional token is sent only as an Authorization header to
 *    the exact host api.github.com, and redirects are never followed
 *    there, so the token cannot leak to another host.
 *  - No chat text goes into URLs. The only caller text placed in a URL
 *    is the explicit search query of searchGitLab/searchCodeberg
 *    (URL-encoded, length-capped) and validated owner/repo/tag path
 *    segments. OSV package data travels in a JSON POST body.
 *  - Every request has connect/read timeouts and every body read is
 *    byte-bounded; oversized JSON responses fail instead of being
 *    silently truncated.
 *  - Redirects, where followed at all, are followed manually, at most
 *    3 hops, HTTPS-only, re-validated at every hop. No Authorization
 *    header exists on those requests to forward.
 *
 * Error pattern (one pattern, by return type):
 *  - List-returning methods and safeHttpsGet() THROW Exception on
 *    failure (IOException for network/HTTP problems,
 *    IllegalArgumentException for invalid input, JSONException for
 *    malformed responses). They never return null.
 *  - String report methods (serviceStatus, mirrorProbe,
 *    osvForLibraries, provenanceCheck) NEVER throw: failures are
 *    reported as honest lines in the returned text.
 */
public final class IntelNet {

    private IntelNet() { }

    // ------------------------------------------------------------------
    // Types
    // ------------------------------------------------------------------

    /** A project found on an external forge (GitLab / Codeberg). */
    public static class ExtProject {
        /** "GitLab" or "Codeberg". */
        public String source = "";
        public String name = "";
        /** e.g. "group/project" or "owner/repo". */
        public String fullName = "";
        public String description = "";
        public long stars = 0;
        /** May be "" when the forge does not report it in search. */
        public String language = "";
        /** Human web page URL (https). */
        public String url = "";
        /** ISO-8601 timestamp as reported by the forge, or "". */
        public String updatedAt = "";
        /** License name/key as reported, or "" when unknown. */
        public String license = "";
    }

    /** One known vulnerability from OSV. */
    public static class Vuln {
        public String id = "";
        public String summary = "";
        /** e.g. "HIGH", a CVSS vector/score string, or "" if unknown. */
        public String severity = "";
        /** First "fixed" version found in the OSV ranges, or "". */
        public String fixedVersion = "";
        /** Comma-joined alias ids (e.g. CVE ids), or "". */
        public String aliases = "";
    }

    // ------------------------------------------------------------------
    // Constants
    // ------------------------------------------------------------------

    private static final String USER_AGENT = "GitHubStore/1.0 (Android)";
    private static final int CONNECT_TIMEOUT_MS = 8000;
    private static final int READ_TIMEOUT_MS = 12000;
    private static final int PROBE_TIMEOUT_MS = 3500;
    private static final int MAX_JSON_BYTES = 1000000;
    private static final int MAX_OSV_BYTES = 512000;
    private static final int MAX_SAFE_GET_BYTES = 2000000;
    private static final int MAX_REDIRECTS = 3;
    private static final int MAX_QUERY_CHARS = 200;
    private static final int MAX_OSV_LIBRARY_QUERIES = 12;
    private static final int MAX_MIRRORS = 20;

    // ------------------------------------------------------------------
    // External forge search (public, no auth, no token ever)
    // ------------------------------------------------------------------

    /**
     * Searches public GitLab projects, most-starred first.
     * Blank query returns an empty list. Limit is clamped to 1..50.
     * Throws Exception on network/HTTP/parse failure.
     */
    public static List<ExtProject> searchGitLab(String query, int limit) throws Exception {
        List<ExtProject> out = new ArrayList<ExtProject>();
        String q = cleanQuery(query);
        if (q.length() == 0) return out;
        int lim = clamp(limit, 1, 50);
        String url = "https://gitlab.com/api/v4/projects?search=" + enc(q)
                + "&order_by=star_count&sort=desc&per_page=" + lim;
        HttpResult r = getFollowing(url, MAX_JSON_BYTES);
        if (r.code != 200) throw new IOException("GitLab search failed: HTTP " + r.code);
        JSONArray arr = new JSONArray(r.bodyText());
        for (int i = 0; i < arr.length() && out.size() < lim; i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            ExtProject p = new ExtProject();
            p.source = "GitLab";
            p.name = o.optString("name", "");
            p.fullName = o.optString("path_with_namespace", p.name);
            p.description = o.optString("description", "");
            p.stars = o.optLong("star_count", 0);
            p.language = o.optString("language", "");
            p.url = o.optString("web_url", "");
            p.updatedAt = o.optString("last_activity_at", "");
            p.license = licenseOf(o);
            out.add(p);
        }
        return out;
    }

    /**
     * Searches public Codeberg (Forgejo/Gitea) repositories.
     * Blank query returns an empty list. Limit is clamped to 1..50.
     * Throws Exception on network/HTTP/parse failure.
     */
    public static List<ExtProject> searchCodeberg(String query, int limit) throws Exception {
        List<ExtProject> out = new ArrayList<ExtProject>();
        String q = cleanQuery(query);
        if (q.length() == 0) return out;
        int lim = clamp(limit, 1, 50);
        String url = "https://codeberg.org/api/v1/repos/search?q=" + enc(q)
                + "&limit=" + lim + "&sort=stars";
        HttpResult r = getFollowing(url, MAX_JSON_BYTES);
        if (r.code != 200) throw new IOException("Codeberg search failed: HTTP " + r.code);
        String body = r.bodyText().trim();
        JSONArray arr;
        if (body.startsWith("[")) {
            arr = new JSONArray(body);
        } else {
            arr = new JSONObject(body).optJSONArray("data");
            if (arr == null) arr = new JSONArray();
        }
        for (int i = 0; i < arr.length() && out.size() < lim; i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            ExtProject p = new ExtProject();
            p.source = "Codeberg";
            p.name = o.optString("name", "");
            p.fullName = o.optString("full_name", p.name);
            p.description = o.optString("description", "");
            p.stars = o.optLong("stars_count", o.optLong("stars", 0));
            p.language = o.optString("language", "");
            p.url = o.optString("html_url", "");
            p.updatedAt = o.optString("updated_at", "");
            p.license = licenseOf(o);
            out.add(p);
        }
        return out;
    }

    // ------------------------------------------------------------------
    // OSV vulnerability lookup (public, no auth, data in POST body)
    // ------------------------------------------------------------------

    /**
     * Queries OSV for one package. {@code ecosystem} is an OSV ecosystem
     * name such as "Maven", "npm", "PyPI", "Go", "crates.io". An empty
     * {@code version} asks for all known vulns of the package.
     * Throws Exception on invalid input or network/HTTP/parse failure.
     */
    public static List<Vuln> osvQuery(String ecosystem, String pkg, String version)
            throws Exception {
        String eco = requireClean(ecosystem, "ecosystem", 64);
        String name = requireClean(pkg, "package", 256);
        String ver = version == null ? "" : version.trim();
        if (ver.length() > 128 || hasControl(ver)) {
            throw new IllegalArgumentException("invalid version");
        }
        JSONObject pkgObj = new JSONObject();
        pkgObj.put("name", name);
        pkgObj.put("ecosystem", eco);
        JSONObject payload = new JSONObject();
        payload.put("package", pkgObj);
        if (ver.length() > 0) payload.put("version", ver);

        HttpResult r = request("POST", "https://api.osv.dev/v1/query",
                payload.toString().getBytes(StandardCharsets.UTF_8),
                "application/json", null, MAX_OSV_BYTES, true, false, null,
                CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
        if (r.code != 200) throw new IOException("OSV query failed: HTTP " + r.code);

        List<Vuln> out = new ArrayList<Vuln>();
        JSONArray vulns = new JSONObject(r.bodyText()).optJSONArray("vulns");
        if (vulns == null) return out;
        for (int i = 0; i < vulns.length(); i++) {
            JSONObject o = vulns.optJSONObject(i);
            if (o == null) continue;
            Vuln v = new Vuln();
            v.id = o.optString("id", "");
            v.summary = o.optString("summary", o.optString("details", ""));
            v.severity = severityOf(o);
            v.fixedVersion = fixedVersionOf(o);
            JSONArray aliases = o.optJSONArray("aliases");
            if (aliases != null) {
                StringBuilder sb = new StringBuilder();
                for (int j = 0; j < aliases.length(); j++) {
                    String a = aliases.optString(j, "");
                    if (a.length() == 0) continue;
                    if (sb.length() > 0) sb.append(", ");
                    sb.append(a);
                }
                v.aliases = sb.toString();
            }
            out.add(v);
        }
        return out;
    }

    /**
     * Best-effort OSV report for a list of {name, version} pairs.
     * At most 12 actual OSV queries are made. The ecosystem is guessed
     * as Maven ONLY when the name contains ':' (i.e. it looks like
     * "group:artifact"); any other name is skipped with an explicit
     * note in the report rather than guessed. Never throws.
     */
    public static String osvForLibraries(List<String[]> nameVersionPairs) {
        StringBuilder sb = new StringBuilder();
        sb.append("OSV library check (").append(timestamp()).append(")\n");
        if (nameVersionPairs == null || nameVersionPairs.isEmpty()) {
            sb.append("No libraries supplied.\n");
            return sb.toString();
        }
        int checked = 0, skipped = 0, withVulns = 0, failed = 0, notChecked = 0;
        int examined = 0;
        for (String[] pair : nameVersionPairs) {
            if (examined >= 200) { notChecked++; continue; }
            examined++;
            String name = (pair != null && pair.length > 0 && pair[0] != null)
                    ? pair[0].trim() : "";
            String ver = (pair != null && pair.length > 1 && pair[1] != null)
                    ? pair[1].trim() : "";
            if (name.length() == 0) {
                skipped++;
                sb.append("- (empty name) ").append(clean(ver, 64))
                        .append(" — skipped: no package name\n");
                continue;
            }
            if (name.indexOf(':') < 0) {
                skipped++;
                sb.append("- ").append(clean(name, 128)).append(' ')
                        .append(clean(ver, 64))
                        .append(" — skipped: name has no ':', ecosystem unknown (not guessed)\n");
                continue;
            }
            if (checked + failed >= MAX_OSV_LIBRARY_QUERIES) {
                notChecked++;
                continue;
            }
            try {
                List<Vuln> vulns = osvQuery("Maven", name, ver);
                checked++;
                if (vulns.isEmpty()) {
                    sb.append("- ").append(clean(name, 128)).append(' ')
                            .append(clean(ver, 64))
                            .append(" — no known vulnerabilities in OSV\n");
                } else {
                    withVulns++;
                    sb.append("- ").append(clean(name, 128)).append(' ')
                            .append(clean(ver, 64)).append(" — ")
                            .append(vulns.size()).append(" known vulnerabilit")
                            .append(vulns.size() == 1 ? "y" : "ies").append(":\n");
                    for (Vuln v : vulns) {
                        sb.append("    * ").append(clean(v.id, 64));
                        if (v.severity.length() > 0) {
                            sb.append(" [").append(clean(v.severity, 64)).append(']');
                        }
                        if (v.summary.length() > 0) {
                            sb.append(' ').append(clean(v.summary, 200));
                        }
                        if (v.fixedVersion.length() > 0) {
                            sb.append(" (fixed in ").append(clean(v.fixedVersion, 64)).append(')');
                        }
                        if (v.aliases.length() > 0) {
                            sb.append(" aliases: ").append(clean(v.aliases, 128));
                        }
                        sb.append('\n');
                    }
                }
            } catch (Exception e) {
                failed++;
                sb.append("- ").append(clean(name, 128)).append(' ')
                        .append(clean(ver, 64)).append(" — OSV query failed: ")
                        .append(clean(String.valueOf(e.getMessage()), 160)).append('\n');
            }
        }
        sb.append("Checked ").append(checked)
                .append(", with vulnerabilities ").append(withVulns)
                .append(", skipped ").append(skipped)
                .append(", failed ").append(failed);
        if (notChecked > 0) {
            sb.append(", not checked (").append(MAX_OSV_LIBRARY_QUERIES)
                    .append("-query bound) ").append(notChecked);
        }
        sb.append(".\nNote: absence from OSV is not proof a library is safe.\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Service status + mirror probe (headers / tiny range only)
    // ------------------------------------------------------------------

    private static final String[][] SERVICES = {
            {"api.github.com", "https://api.github.com/"},
            {"gitlab.com", "https://gitlab.com/"},
            {"codeberg.org", "https://codeberg.org/"},
            {"api.osv.dev", "https://api.osv.dev/"},
            {"ai-gateway.kilo.ai", "https://ai-gateway.kilo.ai/"},
            {"duckduckgo.com", "https://duckduckgo.com/"},
    };

    /**
     * Probes the well-known services in parallel (HEAD, falling back to
     * a 1 KB ranged GET when HEAD is refused with 405/501). Any HTTP
     * status code means the service answered; only a network failure or
     * timeout means unreachable. Total time is bounded (~8 s). Never
     * throws, sends no token and no user data.
     */
    public static String serviceStatus() {
        String[] timeoutLines = new String[SERVICES.length];
        for (int i = 0; i < SERVICES.length; i++) {
            timeoutLines[i] = SERVICES[i][0] + "  timeout (exceeded total time budget)";
        }
        String[] lines = runParallel(SERVICES.length, 8000, timeoutLines,
                new ProbeTask() {
                    @Override public String run(int i) {
                        return probeLine(SERVICES[i][0], SERVICES[i][1], false);
                    }
                });
        StringBuilder sb = new StringBuilder();
        sb.append("Service status (").append(timestamp()).append(")\n");
        for (String line : lines) sb.append(line).append('\n');
        sb.append("Any HTTP code means the service answered; "
                + "only ERROR/timeout means unreachable.\n");
        return sb.toString();
    }

    /**
     * Probes up to 20 https mirror URLs in parallel: latency, final
     * HTTP status (https redirects followed manually, max 3), and
     * content length when the server reports one. Only headers or a
     * 1-byte ranged GET are fetched; bodies are never downloaded.
     * Non-https or otherwise unsafe URLs are rejected without a
     * request. Total time is bounded (~12 s). Never throws.
     */
    public static String mirrorProbe(List<String> httpsUrls) {
        StringBuilder sb = new StringBuilder();
        sb.append("Mirror probe (").append(timestamp()).append(")\n");
        if (httpsUrls == null || httpsUrls.isEmpty()) {
            sb.append("No mirror URLs supplied.\n");
            return sb.toString();
        }
        final List<String> urls = new ArrayList<String>();
        for (String u : httpsUrls) {
            if (urls.size() >= MAX_MIRRORS) break;
            urls.add(u == null ? "" : u.trim());
        }
        String[] timeoutLines = new String[urls.size()];
        for (int i = 0; i < urls.size(); i++) {
            timeoutLines[i] = clean(urls.get(i), 200)
                    + "  timeout (exceeded total time budget)";
        }
        String[] lines = runParallel(urls.size(), 12000, timeoutLines,
                new ProbeTask() {
                    @Override public String run(int i) {
                        return probeLine(clean(urls.get(i), 200), urls.get(i), true);
                    }
                });
        for (String line : lines) sb.append(line).append('\n');
        if (httpsUrls.size() > urls.size()) {
            sb.append("(").append(httpsUrls.size() - urls.size())
                    .append(" extra URL(s) not probed; limit is ")
                    .append(MAX_MIRRORS).append(")\n");
        }
        return sb.toString();
    }

    /** One HEAD/range probe line: "label  123 ms  HTTP 200  length ..." */
    private static String probeLine(String label, String url, boolean showLength) {
        long start = System.currentTimeMillis();
        try {
            validateHttpsUrl(new URL(url));
            String current = url;
            HttpResult r = null;
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                r = request("HEAD", current, null, null, null, 0, false, false,
                        null, PROBE_TIMEOUT_MS, PROBE_TIMEOUT_MS);
                if (r.code == 405 || r.code == 501) {
                    // HEAD refused: 1-byte ranged GET, body discarded.
                    r = request("GET", current, null, null, null, 1024, true, true,
                            "bytes=0-0", PROBE_TIMEOUT_MS, PROBE_TIMEOUT_MS);
                }
                if (isRedirect(r.code) && r.location.length() > 0) {
                    if (hop == MAX_REDIRECTS) {
                        return label + "  " + elapsed(start)
                                + " ms  ERROR too many redirects";
                    }
                    current = new URL(new URL(current), r.location).toString();
                    validateHttpsUrl(new URL(current)); // https-only, re-checked
                    continue;
                }
                break;
            }
            long ms = elapsed(start);
            StringBuilder sb = new StringBuilder();
            sb.append(label).append("  ").append(ms).append(" ms  HTTP ").append(r.code);
            if (showLength) {
                long len = r.contentLength;
                if (len < 0) len = totalFromContentRange(r.contentRange);
                sb.append("  content-length: ")
                        .append(len >= 0 ? String.valueOf(len) : "unknown");
            }
            String finalHost = new URL(current).getHost();
            String firstHost = new URL(url).getHost();
            if (finalHost != null && firstHost != null
                    && !finalHost.equalsIgnoreCase(firstHost)) {
                sb.append("  (redirected to ").append(finalHost).append(')');
            }
            return sb.toString();
        } catch (Exception e) {
            return label + "  " + elapsed(start) + " ms  ERROR "
                    + clean(String.valueOf(e.getMessage()), 160);
        }
    }

    // ------------------------------------------------------------------
    // Release provenance (GitHub release + attestations)
    // ------------------------------------------------------------------

    /**
     * Reports what GitHub itself says about a release: tag, dates,
     * per-asset size and digest (when GitHub provides one), and
     * whether artifact attestations exist for the repo. A 404 from
     * the attestations endpoint is reported honestly as "no
     * attestation found". This does NOT cryptographically verify any
     * attestation or digest; it only surfaces GitHub's records.
     *
     * {@code tokenOrEmpty} may be null/empty for a public lookup. When
     * given, it is sent only to api.github.com and redirects are never
     * followed, so it cannot leak to another host. Never throws.
     */
    public static String provenanceCheck(String owner, String repo, String tag,
                                         String tokenOrEmpty) {
        StringBuilder sb = new StringBuilder();
        sb.append("Release provenance (").append(timestamp()).append(")\n");
        String o = owner == null ? "" : owner.trim();
        String rName = repo == null ? "" : repo.trim();
        String t = tag == null ? "" : tag.trim();
        String token = tokenOrEmpty == null ? "" : tokenOrEmpty.trim();
        if (!isValidOwnerOrRepo(o) || !isValidOwnerOrRepo(rName)
                || t.length() == 0 || t.length() > 200 || hasControl(t)
                || t.indexOf(' ') >= 0) {
            sb.append("ERROR invalid owner/repo/tag; no request made.\n");
            return sb.toString();
        }
        if (token.length() > 512 || hasControl(token) || token.indexOf(' ') >= 0) {
            sb.append("ERROR invalid token format; no request made.\n");
            return sb.toString();
        }
        String auth = token.length() > 0 ? token : null;
        sb.append("Repository: ").append(o).append('/').append(rName)
                .append("  Tag: ").append(clean(t, 200))
                .append(auth != null ? "  (authenticated)\n" : "  (public lookup)\n");

        // 1) Release by tag. Redirects are NOT followed here: with a
        // token that would risk leaking it, and api.github.com should
        // answer these endpoints directly.
        try {
            String url = "https://api.github.com/repos/" + encSegment(o) + "/"
                    + encSegment(rName) + "/releases/tags/" + encSegment(t);
            HttpResult r = request("GET", url, null, null, auth,
                    MAX_JSON_BYTES, true, false, null,
                    CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
            if (r.code == 200) {
                JSONObject rel = new JSONObject(r.bodyText());
                sb.append("Release: ").append(clean(rel.optString("name", ""), 160))
                        .append(" (tag ").append(clean(rel.optString("tag_name", t), 200))
                        .append(")\n");
                sb.append("Published: ").append(clean(rel.optString("published_at", "?"), 64))
                        .append(rel.optBoolean("draft", false) ? "  [draft]" : "")
                        .append(rel.optBoolean("prerelease", false) ? "  [prerelease]" : "")
                        .append('\n');
                String html = rel.optString("html_url", "");
                if (html.length() > 0) sb.append("Page: ").append(clean(html, 300)).append('\n');
                JSONArray assets = rel.optJSONArray("assets");
                if (assets == null || assets.length() == 0) {
                    sb.append("Assets: none attached to this release.\n");
                } else {
                    sb.append("Assets (").append(assets.length()).append("):\n");
                    for (int i = 0; i < assets.length(); i++) {
                        JSONObject a = assets.optJSONObject(i);
                        if (a == null) continue;
                        String digest = a.isNull("digest") ? "" : a.optString("digest", "");
                        sb.append("  - ").append(clean(a.optString("name", "?"), 160))
                                .append("  ").append(a.optLong("size", 0)).append(" bytes")
                                .append("  digest: ")
                                .append(digest.length() > 0
                                        ? clean(digest, 160)
                                        : "not provided by GitHub")
                                .append('\n');
                    }
                }
            } else if (r.code == 404) {
                sb.append("Release: not found for tag ").append(clean(t, 200))
                        .append(" (HTTP 404).\n");
            } else if (isRedirect(r.code)) {
                sb.append("Release: HTTP ").append(r.code)
                        .append(" redirect not followed (token safety; repo may "
                                + "have been renamed). Location: ")
                        .append(clean(r.location, 300)).append('\n');
            } else {
                sb.append("Release: lookup failed, HTTP ").append(r.code)
                        .append(rateHint(r.code)).append('\n');
            }
        } catch (Exception e) {
            sb.append("Release: lookup failed: ")
                    .append(clean(String.valueOf(e.getMessage()), 200)).append('\n');
        }

        // 2) Attestations for the repo (may legitimately 404).
        try {
            String url = "https://api.github.com/repos/" + encSegment(o) + "/"
                    + encSegment(rName) + "/attestations?per_page=5";
            HttpResult r = request("GET", url, null, null, auth,
                    MAX_JSON_BYTES, true, false, null,
                    CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
            if (r.code == 200) {
                String body = r.bodyText().trim();
                int count = -1;
                if (body.startsWith("[")) {
                    count = new JSONArray(body).length();
                } else if (body.startsWith("{")) {
                    JSONArray a = new JSONObject(body).optJSONArray("attestations");
                    if (a != null) count = a.length();
                }
                if (count > 0) {
                    sb.append("Attestations: ").append(count)
                            .append(" record(s) returned by GitHub for this repo.\n");
                } else if (count == 0) {
                    sb.append("Attestations: none returned by GitHub for this repo.\n");
                } else {
                    sb.append("Attestations: GitHub returned HTTP 200 in an "
                            + "unexpected shape; count unknown.\n");
                }
            } else if (r.code == 404) {
                sb.append("Attestations: no attestation found (HTTP 404). "
                        + "The project may not publish attestations.\n");
            } else if (isRedirect(r.code)) {
                sb.append("Attestations: HTTP ").append(r.code)
                        .append(" redirect not followed (token safety).\n");
            } else {
                sb.append("Attestations: lookup failed, HTTP ").append(r.code)
                        .append(rateHint(r.code)).append('\n');
            }
        } catch (Exception e) {
            sb.append("Attestations: lookup failed: ")
                    .append(clean(String.valueOf(e.getMessage()), 200)).append('\n');
        }

        sb.append("Note: this surfaces GitHub's records only; it does not "
                + "cryptographically verify digests or attestations.\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Safe HTTPS GET
    // ------------------------------------------------------------------

    /**
     * GETs an https URL and returns the body decoded as UTF-8.
     * Validates the URL (https, no userinfo, standard port, public
     * host), follows at most 3 redirects manually (https-only,
     * re-validated per hop), sends no credentials, and throws if the
     * body exceeds {@code maxBytes} (clamped to at most 2,000,000) or
     * the final status is not 2xx. Throws Exception on any failure.
     */
    public static String safeHttpsGet(String url, int maxBytes) throws Exception {
        if (url == null || url.trim().length() == 0) {
            throw new IllegalArgumentException("empty URL");
        }
        if (maxBytes <= 0) throw new IllegalArgumentException("maxBytes must be > 0");
        int cap = Math.min(maxBytes, MAX_SAFE_GET_BYTES);
        HttpResult r = getFollowing(url.trim(), cap);
        if (r.code < 200 || r.code >= 300) {
            throw new IOException("GET failed: HTTP " + r.code);
        }
        return r.bodyText();
    }

    // ------------------------------------------------------------------
    // HTTP core
    // ------------------------------------------------------------------

    private static class HttpResult {
        int code = 0;
        byte[] body = new byte[0];
        String location = "";
        long contentLength = -1;
        String contentRange = "";
        String bodyText() { return new String(body, StandardCharsets.UTF_8); }
    }

    /**
     * Single request, redirects NEVER auto-followed. {@code token} is
     * refused unless the host is exactly api.github.com. Body is read
     * only when {@code readBody} and the status is 2xx; reads are
     * bounded by {@code maxBody} (throwing past it unless
     * {@code truncateOk}, used for ranged probes).
     */
    private static HttpResult request(String method, String url, byte[] postBody,
                                      String contentType, String token, int maxBody,
                                      boolean readBody, boolean truncateOk,
                                      String rangeHeader,
                                      int connectMs, int readMs) throws Exception {
        URL u = new URL(url);
        validateHttpsUrl(u);
        if (token != null && !"api.github.com".equalsIgnoreCase(u.getHost())) {
            throw new IllegalArgumentException(
                    "refusing to send token to non-GitHub host: " + u.getHost());
        }
        WowSecurity.recordDestination(url);
        HttpURLConnection conn = (HttpURLConnection) u.openConnection();
        try {
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(connectMs);
            conn.setReadTimeout(readMs);
            conn.setRequestMethod(method);
            conn.setRequestProperty("User-Agent", USER_AGENT);
            conn.setRequestProperty("Accept", "application/json, text/plain, */*");
            if ("api.github.com".equalsIgnoreCase(u.getHost())) {
                conn.setRequestProperty("Accept", "application/vnd.github+json");
                conn.setRequestProperty("X-GitHub-Api-Version", "2022-11-28");
            }
            if (rangeHeader != null) conn.setRequestProperty("Range", rangeHeader);
            if (token != null) {
                conn.setRequestProperty("Authorization", "Bearer " + token);
            }
            if (postBody != null) {
                conn.setDoOutput(true);
                if (contentType != null) {
                    conn.setRequestProperty("Content-Type", contentType);
                }
                conn.setFixedLengthStreamingMode(postBody.length);
                OutputStream os = conn.getOutputStream();
                try { os.write(postBody); } finally { os.close(); }
            }
            HttpResult r = new HttpResult();
            r.code = conn.getResponseCode();
            String loc = conn.getHeaderField("Location");
            r.location = loc == null ? "" : loc.trim();
            r.contentLength = parseLong(conn.getHeaderField("Content-Length"), -1);
            String cr = conn.getHeaderField("Content-Range");
            r.contentRange = cr == null ? "" : cr.trim();
            if (readBody && r.code >= 200 && r.code < 300) {
                InputStream in = conn.getInputStream();
                try {
                    r.body = readBounded(in, maxBody, truncateOk);
                } finally {
                    in.close();
                }
            }
            return r;
        } finally {
            conn.disconnect();
        }
    }

    /** GET with manual https-only redirect following (no token, ever). */
    private static HttpResult getFollowing(String url, int maxBody) throws Exception {
        String current = url;
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            HttpResult r = request("GET", current, null, null, null, maxBody,
                    true, false, null, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
            if (!isRedirect(r.code)) return r;
            if (r.location.length() == 0) {
                throw new IOException("HTTP " + r.code + " redirect without Location");
            }
            if (hop == MAX_REDIRECTS) {
                throw new IOException("too many redirects (>" + MAX_REDIRECTS + ")");
            }
            current = new URL(new URL(current), r.location).toString();
            validateHttpsUrl(new URL(current)); // next hop re-checked in request()
        }
        throw new IOException("too many redirects"); // unreachable
    }

    private static byte[] readBounded(InputStream in, int maxBytes, boolean truncateOk)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            if (out.size() + n > maxBytes) {
                if (!truncateOk) {
                    throw new IOException("response too large (>" + maxBytes + " bytes)");
                }
                int keep = maxBytes - out.size();
                if (keep > 0) out.write(buf, 0, keep);
                break;
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    /**
     * Rejects anything that is not a plain public https URL: wrong
     * scheme, userinfo, non-standard port, empty/local/private host.
     */
    private static void validateHttpsUrl(URL u) throws IllegalArgumentException {
        if (!"https".equalsIgnoreCase(u.getProtocol())) {
            throw new IllegalArgumentException("only https URLs are allowed");
        }
        if (u.getUserInfo() != null && u.getUserInfo().length() > 0) {
            throw new IllegalArgumentException("URLs with embedded credentials are rejected");
        }
        int port = u.getPort();
        if (port != -1 && port != 443) {
            throw new IllegalArgumentException("non-standard port rejected: " + port);
        }
        String host = u.getHost();
        if (host == null || host.length() == 0) {
            throw new IllegalArgumentException("URL has no host");
        }
        String h = host.toLowerCase(Locale.US);
        if (h.equals("localhost") || h.endsWith(".localhost") || h.endsWith(".local")
                || h.startsWith(".") || h.startsWith("-") || h.indexOf("..") >= 0
                || hasControl(h) || h.indexOf(' ') >= 0) {
            throw new IllegalArgumentException("host rejected: " + host);
        }
        if (isPrivateIpLiteral(h)) {
            throw new IllegalArgumentException("private/loopback host rejected: " + host);
        }
    }

    private static boolean isPrivateIpLiteral(String h) {
        if (h.indexOf(':') >= 0) { // IPv6 literal
            return h.equals("::1") || h.equals("::")
                    || h.startsWith("fe8") || h.startsWith("fe9")
                    || h.startsWith("fea") || h.startsWith("feb") // fe80::/10
                    || h.startsWith("fc") || h.startsWith("fd");  // fc00::/7
        }
        String[] parts = h.split("\\.");
        if (parts.length != 4) return false;
        int[] oct = new int[4];
        for (int i = 0; i < 4; i++) {
            if (parts[i].length() == 0 || parts[i].length() > 3) return false;
            for (int j = 0; j < parts[i].length(); j++) {
                if (!Character.isDigit(parts[i].charAt(j))) return false; // a hostname
            }
            oct[i] = Integer.parseInt(parts[i]);
            if (oct[i] > 255) return true; // malformed literal: reject
        }
        int a = oct[0], b = oct[1];
        return a == 0 || a == 10 || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && b >= 16 && b <= 31)
                || (a == 192 && b == 168)
                || (a == 100 && b >= 64 && b <= 127)
                || a >= 224; // multicast / reserved
    }

    // ------------------------------------------------------------------
    // Parallel probe runner (bounded total time)
    // ------------------------------------------------------------------

    private interface ProbeTask { String run(int index); }

    private static String[] runParallel(int count, long budgetMs,
                                        final String[] timeoutLines,
                                        final ProbeTask task) {
        final String[] results = new String[count];
        Thread[] threads = new Thread[count];
        for (int i = 0; i < count; i++) {
            final int idx = i;
            threads[i] = new Thread(new Runnable() {
                @Override public void run() {
                    try {
                        results[idx] = task.run(idx);
                    } catch (Throwable t) {
                        results[idx] = "ERROR " + clean(String.valueOf(t.getMessage()), 160);
                    }
                }
            }, "intelnet-probe-" + i);
            threads[i].setDaemon(true);
            threads[i].start();
        }
        long deadline = System.currentTimeMillis() + budgetMs;
        for (int i = 0; i < count; i++) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining > 0) {
                try { threads[i].join(remaining); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
            if (results[i] == null) {
                results[i] = timeoutLines[i];
                threads[i].interrupt();
            }
        }
        return results;
    }

    // ------------------------------------------------------------------
    // Small helpers
    // ------------------------------------------------------------------

    private static boolean isRedirect(int code) {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }

    private static String rateHint(int code) {
        return (code == 403 || code == 429)
                ? " (possibly rate-limited; a token raises the limit)" : "";
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static long elapsed(long startMs) {
        return Math.max(0, System.currentTimeMillis() - startMs);
    }

    private static long parseLong(String s, long fallback) {
        if (s == null) return fallback;
        try { return Long.parseLong(s.trim()); }
        catch (NumberFormatException e) { return fallback; }
    }

    /** Total size from a "bytes 0-0/12345" Content-Range, or -1. */
    private static long totalFromContentRange(String cr) {
        if (cr == null) return -1;
        int slash = cr.lastIndexOf('/');
        if (slash < 0 || slash == cr.length() - 1) return -1;
        return parseLong(cr.substring(slash + 1), -1);
    }

    private static String timestamp() {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.format(new Date());
    }

    /** Single-line, length-capped rendering of untrusted server text. */
    private static String clean(String s, int max) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length() && sb.length() < max; i++) {
            char c = s.charAt(i);
            sb.append(c < 0x20 || c == 0x7F ? ' ' : c);
        }
        String out = sb.toString().trim();
        if (s.length() > max && out.length() > 3) {
            out = out.substring(0, out.length() - 3) + "...";
        }
        return out;
    }

    private static boolean hasControl(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7F) return true;
        }
        return false;
    }

    /** Trims and caps a search query; rejects control characters. */
    private static String cleanQuery(String query) {
        if (query == null) return "";
        String q = query.trim();
        if (hasControl(q)) throw new IllegalArgumentException("invalid search query");
        if (q.length() > MAX_QUERY_CHARS) q = q.substring(0, MAX_QUERY_CHARS);
        return q;
    }

    private static String requireClean(String value, String what, int maxLen) {
        String v = value == null ? "" : value.trim();
        if (v.length() == 0 || v.length() > maxLen || hasControl(v)) {
            throw new IllegalArgumentException("invalid " + what);
        }
        return v;
    }

    private static boolean isValidOwnerOrRepo(String s) {
        if (s.length() == 0 || s.length() > 100) return false;
        if (s.equals(".") || s.equals("..")) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
            if (!ok) return false;
        }
        return true;
    }

    private static String enc(String s) throws Exception {
        return URLEncoder.encode(s, "UTF-8");
    }

    /** URL-encodes one path segment (space as %20, '/' as %2F). */
    private static String encSegment(String s) throws Exception {
        return URLEncoder.encode(s, "UTF-8")
                .replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
    }

    /** License from a forge object: string field or {name|key} object. */
    private static String licenseOf(JSONObject o) {
        if (o.isNull("license")) return "";
        JSONObject lic = o.optJSONObject("license");
        if (lic != null) {
            String name = lic.optString("name", "");
            return name.length() > 0 ? name : lic.optString("key", lic.optString("spdx_id", ""));
        }
        return o.optString("license", "");
    }

    private static String severityOf(JSONObject vuln) {
        JSONObject ds = vuln.optJSONObject("database_specific");
        if (ds != null) {
            String sev = ds.optString("severity", "");
            if (sev.length() > 0) return sev;
        }
        JSONArray sev = vuln.optJSONArray("severity");
        if (sev != null && sev.length() > 0) {
            JSONObject first = sev.optJSONObject(0);
            if (first != null) return first.optString("score", "");
        }
        return "";
    }

    private static String fixedVersionOf(JSONObject vuln) {
        JSONArray affected = vuln.optJSONArray("affected");
        if (affected == null) return "";
        for (int i = 0; i < affected.length(); i++) {
            JSONObject a = affected.optJSONObject(i);
            if (a == null) continue;
            JSONArray ranges = a.optJSONArray("ranges");
            if (ranges == null) continue;
            for (int j = 0; j < ranges.length(); j++) {
                JSONObject range = ranges.optJSONObject(j);
                if (range == null) continue;
                JSONArray events = range.optJSONArray("events");
                if (events == null) continue;
                for (int k = 0; k < events.length(); k++) {
                    JSONObject ev = events.optJSONObject(k);
                    if (ev != null && ev.has("fixed")) {
                        return ev.optString("fixed", "");
                    }
                }
            }
        }
        return "";
    }
}
