package com.michael.githubstore;

import java.net.URL;
import java.util.Locale;

/** Pure URL policy for downloads and redirects. */
public final class DownloadSecurity {
    private DownloadSecurity() {}

    private static final String[] KNOWN_HOSTS = {
            "github.com", "api.github.com", "uploads.github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "raw.githubusercontent.com", "codeload.github.com",
            "gitlab.com", "codeberg.org", "f-droid.org",
            "huggingface.co", "cdn-lfs.huggingface.co", "hf-mirror.com"
    };

    public static boolean isHttpsUrl(String value) {
        try {
            URL u = new URL(value == null ? "" : value.trim());
            String h = u.getHost() == null ? ""
                    : u.getHost().toLowerCase(Locale.US);
            return "https".equalsIgnoreCase(u.getProtocol())
                    && u.getUserInfo() == null
                    && (u.getPort() == -1 || u.getPort() == 443)
                    && !h.isEmpty() && !isPrivateHost(h);
        } catch (Exception e) {
            return false;
        }
    }

    /** Private/loopback/link-local literals are never download hosts. */
    public static boolean isPrivateHost(String h) {
        if (h == null) return true;
        String host = h.toLowerCase(Locale.US);
        if (host.equals("localhost") || host.endsWith(".local")
                || host.equals("::1") || host.equals("0.0.0.0")
                || host.startsWith("127.") || host.startsWith("10.")
                || host.startsWith("192.168.") || host.startsWith("169.254.")
                || host.startsWith("::ffff:127.") || host.startsWith("::ffff:10.")
                || host.startsWith("::ffff:192.168.")
                || host.startsWith("fe80:") || host.startsWith("fc")
                || host.startsWith("fd")) return true;
        return host.matches("172\\.(1[6-9]|2[0-9]|3[01])\\..*")
                || host.matches("100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\..*");
    }

    public static String host(String value) {
        try {
            String h = new URL(value == null ? "" : value.trim()).getHost();
            return h == null ? "" : h.toLowerCase(Locale.US);
        } catch (Exception e) {
            return "";
        }
    }

    public static boolean isKnownHost(String host) {
        String h = host == null ? "" : host.toLowerCase(Locale.US);
        for (String known : KNOWN_HOSTS) if (known.equals(h)) return true;
        return false;
    }

    /** Initial URL must be HTTPS. A redirect may stay on the explicitly
     *  chosen initial host or move only to a known release/CDN host. */
    public static boolean isAllowedRedirect(String initialUrl, String targetUrl) {
        if (!isHttpsUrl(initialUrl) || !isHttpsUrl(targetUrl)) return false;
        String initialHost = host(initialUrl);
        String targetHost = host(targetUrl);
        return initialHost.equals(targetHost) || isKnownHost(targetHost);
    }

    public static boolean isAllowedKnownDownload(String url) {
        return isHttpsUrl(url) && isKnownHost(host(url));
    }
}
