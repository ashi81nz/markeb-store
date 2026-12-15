package com.markeb.store;

import android.content.Context;
import android.content.SharedPreferences;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Wow security helpers (v29): destination transparency log (host only,
 * never path/query/content), secret-scrubbed sharing, passport verdicts.
 * Pure logic where possible; no network, no secrets stored.
 */
public final class WowSecurity {
    private WowSecurity() {}

    private static Context appCtx;
    private static final Object LOCK = new Object();
    private static long lastWrite = 0;

    public static void init(Context ctx) {
        if (ctx != null) appCtx = ctx.getApplicationContext();
    }

    /** Host only, lower-case; "" when unparseable. Never returns path/query. */
    public static String hostOf(String url) {
        try {
            if (url == null) return "";
            String h = new URI(url.trim()).getHost();
            return h == null ? "" : h.toLowerCase(java.util.Locale.US);
        } catch (Throwable e) { return ""; }
    }

    /** Record that the app contacted a host. Host + count + time only. */
    public static void recordDestination(String url) {
        String host = hostOf(url);
        if (host.isEmpty() || appCtx == null) return;
        synchronized (LOCK) {
            long now = System.currentTimeMillis();
            try {
                SharedPreferences p = appCtx.getSharedPreferences(
                        "github_store_sensitive", Context.MODE_PRIVATE);
                Map<String, long[]> map = parseLog(p.getString("wow_dest_log", ""));
                long[] e = map.get(host);
                boolean isNew = e == null;
                if (isNew) { e = new long[]{0, now}; map.put(host, e); }
                e[0]++; e[1] = now;
                // Cap at 60 hosts, drop oldest-seen.
                while (map.size() > 60) {
                    String oldest = null; long ot = Long.MAX_VALUE;
                    for (Map.Entry<String, long[]> en : map.entrySet())
                        if (en.getValue()[1] < ot) { ot = en.getValue()[1]; oldest = en.getKey(); }
                    if (oldest == null) break;
                    map.remove(oldest);
                }
                if (isNew || now - lastWrite > 60000) {
                    lastWrite = now;
                    p.edit().putString("wow_dest_log", formatLog(map)).apply();
                }
            } catch (Throwable ignored) {}
        }
    }

    static Map<String, long[]> parseLog(String raw) {
        Map<String, long[]> map = new LinkedHashMap<String, long[]>();
        if (raw == null) return map;
        for (String line : raw.split("\n")) {
            String[] f = line.split("\\|");
            if (f.length != 3 || f[0].isEmpty()) continue;
            try { map.put(f[0], new long[]{Long.parseLong(f[1]), Long.parseLong(f[2])}); }
            catch (Throwable ignored) {}
        }
        return map;
    }

    static String formatLog(Map<String, long[]> map) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, long[]> e : map.entrySet())
            sb.append(e.getKey()).append('|').append(e.getValue()[0])
              .append('|').append(e.getValue()[1]).append('\n');
        return sb.toString();
    }

    public static String destinationReport(Context ctx) {
        if (ctx == null) return "";
        String raw = ctx.getSharedPreferences("github_store_sensitive", Context.MODE_PRIVATE)
                .getString("wow_dest_log", "");
        Map<String, long[]> map = parseLog(raw);
        List<Map.Entry<String, long[]>> list =
                new ArrayList<Map.Entry<String, long[]>>(map.entrySet());
        Collections.sort(list, (a, b) -> Long.compare(b.getValue()[1], a.getValue()[1]));
        StringBuilder sb = new StringBuilder();
        java.text.SimpleDateFormat fmt =
                new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US);
        for (Map.Entry<String, long[]> e : list)
            sb.append("• ").append(e.getKey()).append("  ×").append(e.getValue()[0])
              .append("  ").append(fmt.format(new java.util.Date(e.getValue()[1])))
              .append('\n');
        return sb.toString();
    }

    /** Strip secrets from text about to be shared/copied. */
    public static String scrubShare(String in) {
        if (in == null) return "";
        String out = MainActivity.scrubPersonalData(in);
        out = out.replaceAll("(?i)([?&](?:token|key|api_key|access_token|password|secret|auth)=)[^\\s&#]+",
                "$1[removed]");
        out = out.replaceAll("(?i)\\b(password|passwd|secret|api[_ -]?key)\\s*[:=]\\s*\\S+",
                "$1: [removed]");
        return out;
    }

    /** Explainable passport score 0..100 from static facts only. */
    public static int passportScore(boolean debuggable, boolean testOnly,
            boolean hasSigner, boolean hasHash, int exported, int permCount,
            int dangerousPerms, boolean signerMatchesInstalled) {
        int s = 100;
        if (debuggable) s -= 45;
        if (testOnly) s -= 45;
        if (!hasSigner) s -= 35;
        if (!hasHash) s -= 20;
        if (!signerMatchesInstalled) s -= 25;
        s -= Math.min(20, exported * 2);
        s -= Math.min(20, dangerousPerms * 5);
        if (permCount > 30) s -= 10;
        return Math.max(0, Math.min(100, s));
    }

    public static List<String> added(List<String> before, List<String> after) {
        List<String> out = new ArrayList<String>();
        if (after != null) for (String x : after)
            if (before == null || !before.contains(x)) out.add(x);
        Collections.sort(out);
        return out;
    }
}
