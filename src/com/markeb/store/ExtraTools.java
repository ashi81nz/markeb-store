package com.markeb.store;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.pdf.PdfDocument;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.util.Base64;
import android.util.JsonReader;
import android.util.JsonToken;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * ExtraTools — self-contained "pro" helpers for Markeb Store.
 *
 * Framework-only (no AndroidX), minSdk 21. Every method is defensive:
 * bad input / IO errors never throw. Failure conventions:
 *   String  -> "" (except decryptBytes -> null, so empty plaintext is distinct)
 *   List    -> empty list, never null
 *   boolean -> false,  numbers -> -1 unless documented otherwise.
 *
 * Threading: hash / tracker scan / split scan / PDF / encrypted backup /
 * speedTest / fetchFdroidApps do file or network IO — call them off the UI
 * thread. The rest are cheap.
 */
public final class ExtraTools {

    private ExtraTools() { }

    // =====================================================================
    // Hashing (SHA-256 / MD5)
    // =====================================================================

    /** Lowercase hex SHA-256 of a file, or "" on any failure. Off UI thread. */
    public static String sha256(File file) { return hashFile(file, "SHA-256"); }

    /** Lowercase hex MD5 of a file, or "" on any failure. Off UI thread. */
    public static String md5(File file) { return hashFile(file, "MD5"); }

    /** Lowercase hex digest of a file with any MessageDigest algorithm name. */
    public static String hashFile(File file, String algorithm) {
        if (file == null || algorithm == null || !file.isFile()) return "";
        InputStream in = null;
        try {
            MessageDigest md = MessageDigest.getInstance(algorithm);
            in = new BufferedInputStream(new FileInputStream(file));
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            return toHex(md.digest());
        } catch (Exception e) {
            return "";
        } finally {
            closeQuietly(in);
        }
    }

    /** Lowercase hex SHA-256 of bytes, or "" on failure. */
    public static String sha256(byte[] data) { return hashBytes(data, "SHA-256"); }

    /** Lowercase hex MD5 of bytes, or "" on failure. */
    public static String md5(byte[] data) { return hashBytes(data, "MD5"); }

    /** Lowercase hex digest of bytes with any MessageDigest algorithm name. */
    public static String hashBytes(byte[] data, String algorithm) {
        if (data == null || algorithm == null) return "";
        try {
            return toHex(MessageDigest.getInstance(algorithm).digest(data));
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * True when the file's digest equals {@code expectedHex}. The algorithm is
     * inferred from the expected length (32 hex = MD5, 64 = SHA-256, 40 = SHA-1,
     * 128 = SHA-512). Colons/spaces in the expected value are ignored.
     */
    public static boolean verifyHash(File file, String expectedHex) {
        if (file == null || expectedHex == null) return false;
        String expected = expectedHex.replaceAll("[^0-9a-fA-F]", "").toLowerCase(Locale.US);
        String algo;
        if (expected.length() == 32) algo = "MD5";
        else if (expected.length() == 40) algo = "SHA-1";
        else if (expected.length() == 64) algo = "SHA-256";
        else if (expected.length() == 128) algo = "SHA-512";
        else return false;
        String actual = hashFile(file, algo);
        return actual.length() > 0 && actual.equals(expected);
    }

    /** Lowercase hex for bytes ("" for null). */
    public static String toHex(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    /** Uppercase colon-separated hex, e.g. "AB:01:FF" (certificate style). */
    public static String toColonHex(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder(bytes.length * 3);
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(Character.toUpperCase(Character.forDigit((bytes[i] >> 4) & 0xF, 16)));
            sb.append(Character.toUpperCase(Character.forDigit(bytes[i] & 0xF, 16)));
        }
        return sb.toString();
    }

    // =====================================================================
    // Tracker detection
    // =====================================================================

    // Display name -> signature fragments. Since v66 these are matched
    // ONLY as strong evidence (real class descriptors / qualified class
    // names / entry paths), never as raw substrings of dex strings, so a
    // dictionary/blocklist mentioning them is not flagged as containing
    // the trackers.
    private static final String[][] TRACKER_SIGNATURES = {
        {"Google Analytics", "google/android/gms/analytics", "com.google.android.gms.analytics",
            "google-analytics", "analytics.google.com"},
        {"Google Firebase Analytics", "firebase/analytics", "com.google.firebase.analytics",
            "firebaseanalytics"},
        {"Google Firebase (core)", "com/google/firebase", "com.google.firebase", "firebaseinstallations"},
        {"Google Crashlytics", "crashlytics", "com.google.firebase.crashlytics"},
        {"Google AdMob / Ads", "google/android/gms/ads", "com.google.android.gms.ads", "admob"},
        {"Facebook SDK", "com/facebook", "com.facebook", "facebook.appevents"},
        {"Meta Audience Network", "com/facebook/ads", "com.facebook.ads", "audience_network"},
        {"AppsFlyer", "com/appsflyer", "com.appsflyer", "appsflyer"},
        {"Adjust", "com/adjust/sdk", "com.adjust.sdk", "adjust.com"},
        {"Amplitude", "com/amplitude", "com.amplitude", "amplitude.com"},
        {"Mixpanel", "com/mixpanel", "com.mixpanel", "mixpanel"},
        {"Sentry", "io/sentry", "io.sentry", "sentry.io"},
        {"OneSignal", "com/onesignal", "com.onesignal", "onesignal"},
        {"Branch", "io/branch", "io.branch", "branch.io"},
        {"Segment", "com/segment/analytics", "com.segment.analytics"},
        {"Braze (Appboy)", "com/appboy", "com.braze", "appboy"},
        {"Intercom", "io/intercom", "io.intercom", "intercom"},
        {"Kochava", "com/kochava", "com.kochava", "kochava"},
        {"Singular", "com/singular/sdk", "com.singular.sdk", "singular.net"},
        {"AppMetrica (Yandex)", "com/yandex/metrica", "io/appmetrica", "appmetrica"},
        {"Umeng", "com/umeng", "com.umeng", "umeng"},
        {"Bugsnag", "com/bugsnag", "com.bugsnag", "bugsnag"},
        {"Instabug", "com/instabug", "com.instabug", "instabug"},
        {"Flurry", "com/flurry", "com.flurry", "flurry.com"},
        {"Adobe Experience", "com/adobe/marketing", "com.adobe.marketing", "adobemobile"},
        {"Tealium", "com/tealium", "com.tealium", "tealium"},
        {"Pendo", "sdk/pendo", "io.pendo", "pendo.io"},
        {"Heap", "com/heapanalytics", "com.heapanalytics"},
        {"Microsoft App Center", "com/microsoft/appcenter", "com.microsoft.appcenter", "appcenter.ms"},
        {"New Relic", "com/newrelic", "com.newrelic", "newrelic"},
        {"Datadog", "com/datadog", "com.datadog", "datadoghq"},
        {"Embrace", "io/embrace", "io.embrace"},
        {"Countly", "ly/count/android", "ly.count.android", "countly"},
        {"Matomo / Piwik", "org/matomo", "org.matomo", "matomo", "piwik"},
        {"Huawei HMS Analytics", "com/huawei/hms/analytics", "com.huawei.hms.analytics", "hianalytics"},
        {"TikTok SDK", "com/tiktok", "com.tiktok", "business-api.tiktok"},
        {"Snapchat Kit", "com/snapchat/kit", "com.snapchat.kit"},
        {"Twitter / X SDK", "com/twitter/sdk", "com.twitter.sdk"},
        {"Unity Ads", "com/unity3d/ads", "com.unity3d.ads", "unityads"},
        {"ironSource", "com/ironsource", "com.ironsource", "ironsource"},
        {"AppLovin", "com/applovin", "com.applovin", "applovin"},
        {"Liftoff / Vungle", "com/vungle", "com.vungle", "vungle"},
        {"Chartboost", "com/chartboost", "com.chartboost", "chartboost"},
        {"InMobi", "com/inmobi", "com.inmobi", "inmobi"},
        {"Mintegral", "com/mbridge", "com.mbridge", "mintegral"},
        {"Pangle (ByteDance Ads)", "com/bytedance/sdk/openadsdk", "com.bytedance.sdk.openadsdk", "pangle"},
        {"Yandex Ads", "com/yandex/mobile/ads", "com.yandex.mobile.ads"},
        {"StartApp", "com/startapp", "com.startapp"},
        {"Pollfish", "com/pollfish", "com.pollfish"},
        {"Smartlook", "com/smartlook", "com.smartlook"},
        {"LogRocket", "com/logrocket", "logrocket"},
    };

    /** All tracker display names this build knows about (for UI legends). */
    public static List<String> knownTrackerNames() {
        List<String> out = new ArrayList<String>();
        for (String[] sig : TRACKER_SIGNATURES) out.add(sig[0]);
        return out;
    }

    /**
     * Detect trackers from STRONG evidence only (v66 false-positive fix).
     * A mere mention of a tracker name / package fragment as a string
     * literal — e.g. this app's own scanner dictionary, a blocklist, or
     * documentation text inside another app — is NOT tracker presence.
     * Evidence that counts: a real class descriptor
     * (Lcom/google/firebase/analytics/FirebaseAnalytics;), a fully
     * qualified class name with a class segment
     * (com.google.firebase.analytics.FirebaseAnalytics), a slash class
     * path ending in a class name, or a real zip entry path under
     * assets/lib/res/META-INF. Returns display names, de-duplicated, in
     * signature-table order. Never null.
     */
    public static List<String> detectTrackers(List<String> namesOrStrings) {
        List<String> found = new ArrayList<String>();
        if (namesOrStrings == null || namesOrStrings.isEmpty()) return found;
        StringBuilder joined = new StringBuilder();
        for (String s : namesOrStrings) {
            if (s != null) {
                joined.append(s).append('\n');
                matchTrackerEntryName(s, found);
            }
            if (joined.length() > 4 * 1024 * 1024) break; // stay memory-light
        }
        matchTrackers(joined.toString(), found);
        return orderedTrackers(found);
    }

    /** Single-string overload of {@link #detectTrackers(List)}. */
    public static List<String> detectTrackers(String text) {
        List<String> found = new ArrayList<String>();
        if (text != null && text.length() > 0) {
            matchTrackers(text, found);
            matchTrackerEntryName(text, found);
        }
        return orderedTrackers(found);
    }

    private static List<String> orderedTrackers(List<String> found) {
        List<String> ordered = new ArrayList<String>();
        for (String[] sig : TRACKER_SIGNATURES)
            if (found.contains(sig[0])) ordered.add(sig[0]);
        return ordered;
    }

    private static final Pattern DESCRIPTOR_TOKEN =
            Pattern.compile("L[A-Za-z0-9_$/]+;");

    /** Strong-evidence match against free text / dex string content. */
    private static void matchTrackers(String text, List<String> found) {
        if (text == null || text.isEmpty()) return;
        // Real class descriptors present in the text (dex type references
        // or descriptor literals), lowercased for package matching.
        List<String> descriptors = new ArrayList<String>();
        Matcher m = DESCRIPTOR_TOKEN.matcher(text);
        while (m.find() && descriptors.size() < 200000)
            descriptors.add(m.group().toLowerCase(Locale.US));
        for (String[] sig : TRACKER_SIGNATURES) {
            if (found.contains(sig[0])) continue;
            for (int i = 1; i < sig.length && !found.contains(sig[0]); i++) {
                String pat = sig[i];
                if (pat.contains("/")) {
                    for (String d : descriptors)
                        if (d.contains(pat)) { found.add(sig[0]); break; }
                    // Slash class path ending in a class name, e.g.
                    // com/google/firebase/analytics/FirebaseAnalytics
                    if (!found.contains(sig[0]) && Pattern.compile(
                            Pattern.quote(pat) + "/[A-Z]").matcher(text).find())
                        found.add(sig[0]);
                } else if (pat.contains(".")) {
                    // Fully qualified class name: package + ".ClassName".
                    // The bare package fragment (dictionary entry) and
                    // bare domains do not count.
                    if (Pattern.compile(Pattern.quote(pat) + "\\.[A-Z]")
                            .matcher(text).find())
                        found.add(sig[0]);
                } else {
                    // Bare word (crashlytics, admob, ...): only as a
                    // package segment of a real class descriptor.
                    for (String d : descriptors)
                        if (d.contains("/" + pat + "/")
                                || d.contains("/" + pat + ";")
                                || d.startsWith("l" + pat + "/")) {
                            found.add(sig[0]); break;
                        }
                }
            }
        }
    }

    /** Zip-entry evidence: tracker package path inside a real entry name
     *  under assets/, lib/, res/ or META-INF/. A bare dictionary string
     *  such as "com/google/firebase" is not an entry path and never
     *  matches here. */
    private static void matchTrackerEntryName(String name, List<String> found) {
        if (name == null) return;
        String lower = name.toLowerCase(Locale.US);
        if (!(lower.startsWith("assets/") || lower.startsWith("lib/")
                || lower.startsWith("res/") || lower.startsWith("meta-inf/")
                || lower.contains("/assets/") || lower.contains("/lib/")))
            return;
        String padded = "/" + lower;
        for (String[] sig : TRACKER_SIGNATURES) {
            if (found.contains(sig[0])) continue;
            for (int i = 1; i < sig.length; i++) {
                String pat = sig[i];
                boolean hit;
                if (pat.contains("/"))
                    hit = padded.contains("/" + pat + "/")
                            || padded.contains("/" + pat + ".");
                else if (pat.contains("."))
                    hit = false; // dotted/domain fragments are not paths
                else
                    hit = padded.contains("/" + pat + "/")
                            || padded.contains("/" + pat + ".")
                            || padded.contains("/" + pat + "-");
                if (hit) { found.add(sig[0]); break; }
            }
        }
    }

    /**
     * Scan an APK file for trackers using strong evidence only: zip entry
     * paths plus the dex TYPE table (real class descriptors the code
     * defines or references). String literals that merely mention a
     * tracker (scanner dictionaries, blocklists, docs) never count.
     * Falls back to descriptor-token matching if a dex cannot be parsed.
     * Returns tracker display names. Off UI thread. Never null.
     */
    public static List<String> scanApkTrackers(File apk) {
        List<String> found = new ArrayList<String>();
        if (apk == null || !apk.isFile()) return found;
        ZipFile zip = null;
        try {
            zip = new ZipFile(apk);
            List<ZipEntry> dexEntries = new ArrayList<ZipEntry>();
            Enumeration<? extends ZipEntry> en = zip.entries();
            int count = 0;
            while (en.hasMoreElements() && count < 20000) {
                ZipEntry e = en.nextElement();
                count++;
                String name = e.getName();
                if (name == null) continue;
                matchTrackerEntryName(name, found);
                if (name.toLowerCase(Locale.US).endsWith(".dex"))
                    dexEntries.add(e);
            }
            long budget = 64L * 1024 * 1024;
            for (ZipEntry dex : dexEntries) {
                if (budget <= 0) break;
                if (found.size() >= TRACKER_SIGNATURES.length) break;
                byte[] data = readEntryBounded(zip, dex, budget);
                if (data == null) continue;
                budget -= data.length;
                DexTables tables = parseDexTables(data);
                if (tables != null && !tables.types.isEmpty()) {
                    StringBuilder sb = new StringBuilder();
                    for (String t : tables.types) sb.append(t).append('\n');
                    matchTrackers(sb.toString(), found);
                } else {
                    // Unparseable dex: descriptor tokens only, never raw
                    // substring mentions.
                    matchTrackers(new String(data, "ISO-8859-1"), found);
                }
            }
        } catch (Exception e) {
            // fall through with whatever was found
        } finally {
            if (zip != null) try { zip.close(); } catch (Exception ignored) { }
        }
        return orderedTrackers(found);
    }

    private static byte[] readEntryBounded(ZipFile zip, ZipEntry entry,
                                           long budget) {
        long size = entry.getSize();
        if (size > budget || size > 64L * 1024 * 1024) return null;
        InputStream in = null;
        try {
            in = new BufferedInputStream(zip.getInputStream(entry));
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[256 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
                if (bos.size() > budget) return null;
            }
            return bos.toByteArray();
        } catch (Exception e) {
            return null;
        } finally {
            closeQuietly(in);
        }
    }

    // =====================================================================
    // Dex table parsing + suspicious-behaviour evidence (v66)
    // =====================================================================

    /** Parsed dex string/type/method tables (bounded, never executes). */
    static final class DexTables {
        final List<String> strings = new ArrayList<String>();
        final List<String> types = new ArrayList<String>();
        /** "Lclass/descriptor;->methodName" for every method reference. */
        final Set<String> methods = new LinkedHashSet<String>();
    }

    private static int u32(byte[] d, int off) {
        return (d[off] & 0xFF) | ((d[off + 1] & 0xFF) << 8)
                | ((d[off + 2] & 0xFF) << 16) | ((d[off + 3] & 0xFF) << 24);
    }

    private static int u16(byte[] d, int off) {
        return (d[off] & 0xFF) | ((d[off + 1] & 0xFF) << 8);
    }

    /** Parse dex header + string_ids/type_ids/method_ids. Null if the
     *  bytes are not a plausible dex. All offsets/sizes are bounds- and
     *  cap-checked so a hostile file cannot exhaust memory. */
    static DexTables parseDexTables(byte[] d) {
        try {
            if (d == null || d.length < 0x70) return null;
            if (d[0] != 'd' || d[1] != 'e' || d[2] != 'x' || d[3] != '\n')
                return null;
            int stringCount = u32(d, 0x38), stringOff = u32(d, 0x3C);
            int typeCount = u32(d, 0x40), typeOff = u32(d, 0x44);
            int methodCount = u32(d, 0x58), methodOff = u32(d, 0x5C);
            if (stringCount < 0 || stringCount > 200000
                    || typeCount < 0 || typeCount > 100000
                    || methodCount < 0 || methodCount > 200000) return null;
            if (stringOff < 0 || (long) stringOff + 4L * stringCount > d.length
                    || typeOff < 0 || (long) typeOff + 4L * typeCount > d.length
                    || methodOff < 0
                    || (long) methodOff + 8L * methodCount > d.length)
                return null;
            DexTables t = new DexTables();
            // Bound materialised strings: dedupe by offset and cap
            // total chars so a crafted dex cannot OOM the scanner.
            java.util.Map<Integer, String> byOffset =
                    new java.util.HashMap<>();
            long totalChars = 0;
            for (int i = 0; i < stringCount; i++) {
                int off = u32(d, stringOff + 4 * i);
                String str = byOffset.get(off);
                if (str == null) {
                    str = readDexString(d, off);
                    totalChars += str.length();
                    if (totalChars > 16000000L) return null;
                    byOffset.put(off, str);
                }
                t.strings.add(str);
            }
            for (int i = 0; i < typeCount; i++) {
                int idx = u32(d, typeOff + 4 * i);
                if (idx >= 0 && idx < t.strings.size())
                    t.types.add(t.strings.get(idx));
            }
            for (int i = 0; i < methodCount; i++) {
                int off = methodOff + 8 * i;
                int classIdx = u16(d, off);
                int nameIdx = u32(d, off + 4);
                if (classIdx < t.types.size()
                        && nameIdx >= 0 && nameIdx < t.strings.size())
                    t.methods.add(t.types.get(classIdx) + "->"
                            + t.strings.get(nameIdx));
            }
            return t;
        } catch (Exception e) {
            return null;
        }
    }

    private static String readDexString(byte[] d, int off) {
        try {
            if (off < 0 || off >= d.length) return "";
            int pos = off;
            // uleb128 UTF-16 length (value not needed; bytes are NUL-ended)
            for (int i = 0; i < 5 && pos < d.length; i++) {
                int b = d[pos++] & 0xFF;
                if ((b & 0x80) == 0) break;
            }
            int start = pos;
            while (pos < d.length && d[pos] != 0 && pos - start < 8192) pos++;
            return new String(d, start, pos - start, "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    private static boolean hasMethod(Set<String> methods, String cls,
                                     String... names) {
        for (String n : names)
            if (methods.contains(cls + "->" + n)) return true;
        return false;
    }

    /**
     * Suspicious-behaviour evidence for the pre-install scan, strong
     * evidence only (v66): real dex method/type references and real
     * manifest permissions. String literals that merely mention a marker
     * (this app's own scanner dictionary is the classic case) never
     * count: "Runtime.exec" needs a Runtime.exec/ProcessBuilder method
     * reference, "loadLibrary" a System.loadLibrary reference,
     * DexClassLoader/AccessibilityService a type reference, SEND_SMS /
     * REQUEST_INSTALL_PACKAGES the actual manifest permission, "/system/
     * bin/su" the string PLUS a process-exec reference, and "http://"
     * a real cleartext URL string with a non-allowlisted host.
     * {@code manifestPermissions} may be null. Never null.
     */
    public static List<String> suspiciousEvidence(File apk,
            java.util.Collection<String> manifestPermissions) {
        List<String> out = new ArrayList<String>();
        boolean exec = false, suString = false, cleartext = false;
        if (apk != null && apk.isFile()) {
            ZipFile zip = null;
            try {
                zip = new ZipFile(apk);
                Enumeration<? extends ZipEntry> en = zip.entries();
                long budget = 64L * 1024 * 1024;
                int scanned = 0;
                while (en.hasMoreElements() && scanned < 12 && budget > 0) {
                    ZipEntry e = en.nextElement();
                    if (e.getName() == null
                            || !e.getName().toLowerCase(Locale.US)
                                    .endsWith(".dex")) continue;
                    byte[] data = readEntryBounded(zip, e, budget);
                    if (data == null) continue;
                    budget -= data.length;
                    scanned++;
                    DexTables t = parseDexTables(data);
                    if (t == null) continue;
                    if (hasMethod(t.methods, "Ljava/lang/Runtime;", "exec")
                            || hasMethod(t.methods,
                                    "Ljava/lang/ProcessBuilder;", "start"))
                        exec = true;
                    if (hasMethod(t.methods, "Ljava/lang/System;",
                            "loadLibrary", "load")
                            && !out.contains("loadLibrary"))
                        out.add("loadLibrary");
                    for (String type : t.types) {
                        if ((type.contains("DexClassLoader;")
                                || type.contains("InMemoryDexClassLoader;"))
                                && !out.contains("DexClassLoader"))
                            out.add("DexClassLoader");
                        if ("Landroid/accessibilityservice/AccessibilityService;"
                                .equals(type)
                                && !out.contains("AccessibilityService"))
                            out.add("AccessibilityService");
                    }
                    for (String str : t.strings) {
                        if ("/system/bin/su".equals(str)
                                || "/system/xbin/su".equals(str)
                                || "su".equals(str)) suString = true;
                        if (!cleartext && isCleartextUrl(str))
                            cleartext = true;
                    }
                }
            } catch (Exception ignored) {
                // partial evidence is fine
            } finally {
                if (zip != null) try { zip.close(); } catch (Exception ignored) { }
            }
        }
        List<String> ordered = new ArrayList<String>();
        if (exec) ordered.add("Runtime.exec");
        if (exec && suString) ordered.add("/system/bin/su");
        if (out.contains("DexClassLoader")) ordered.add("DexClassLoader");
        if (out.contains("loadLibrary")) ordered.add("loadLibrary");
        if (manifestPermissions != null) {
            for (String p : manifestPermissions) {
                if (p != null && p.endsWith("SEND_SMS")
                        && !ordered.contains("SEND_SMS"))
                    ordered.add("SEND_SMS");
                if (p != null && p.endsWith("REQUEST_INSTALL_PACKAGES")
                        && !ordered.contains("REQUEST_INSTALL_PACKAGES"))
                    ordered.add("REQUEST_INSTALL_PACKAGES");
            }
        }
        if (out.contains("AccessibilityService"))
            ordered.add("AccessibilityService");
        if (cleartext) ordered.add("http://");
        return ordered;
    }

    /** Real cleartext URL string (http://host...), excluding XML/schema/
     *  licence/example hosts and github.com normalisation strings. The
     *  bare marker "http://" (dictionary literal) has no host. */
    private static boolean isCleartextUrl(String s) {
        if (s == null || !s.startsWith("http://")) return false;
        String rest = s.substring(7);
        int end = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == ':' || c == '?' || c == '#'
                    || c == ' ' || c == '"' || c == '\'') { end = i; break; }
        }
        String host = rest.substring(0, end).toLowerCase(Locale.US);
        if (host.length() < 4 || !host.contains(".")) return false;
        return !(host.equals("schemas.android.com")
                || host.equals("www.w3.org") || host.equals("w3.org")
                || host.equals("apache.org") || host.equals("www.apache.org")
                || host.equals("github.com") || host.equals("example.com")
                || host.equals("example.org") || host.equals("localhost"));
    }

    /** 0..100 privacy score from a tracker list (100 = none found). */
    public static int privacyScore(List<String> trackers) {
        if (trackers == null || trackers.isEmpty()) return 100;
        int score = 100 - trackers.size() * 9;
        // Ad networks and cross-app identifiers hurt a bit more.
        for (String t : trackers) {
            String l = t == null ? "" : t.toLowerCase(Locale.US);
            if (l.contains("ads") || l.contains("admob") || l.contains("facebook")
                    || l.contains("appsflyer") || l.contains("adjust")) score -= 4;
        }
        return clamp(score, 0, 100);
    }

    // =====================================================================
    // Split APK (.apks / .xapk / .apkm) detection
    // =====================================================================

    /**
     * True if the file looks like a split-APK bundle: .apks/.xapk/.apkm
     * extension, or a zip containing 2+ .apk parts, or 1 .apk + manifest.json
     * (the XAPK layout). Off UI thread (opens the zip).
     */
    public static boolean isSplitApk(File file) {
        if (file == null || !file.isFile()) return false;
        String name = file.getName().toLowerCase(Locale.US);
        if (name.endsWith(".apks") || name.endsWith(".xapk") || name.endsWith(".apkm")) return true;
        List<String> parts = listSplitParts(file);
        if (parts.size() >= 2) return true;
        return parts.size() == 1 && zipHasEntry(file, "manifest.json");
    }

    /**
     * Names of the .apk parts inside a bundle zip, base.apk first then A-Z.
     * Empty for a plain APK / unreadable file. Never null. Off UI thread.
     */
    public static List<String> listSplitParts(File file) {
        List<String> parts = new ArrayList<String>();
        if (file == null || !file.isFile()) return parts;
        ZipFile zip = null;
        try {
            zip = new ZipFile(file);
            Enumeration<? extends ZipEntry> en = zip.entries();
            int count = 0;
            while (en.hasMoreElements() && count < 20000) {
                ZipEntry e = en.nextElement();
                count++;
                String name = e.getName();
                if (name != null && !e.isDirectory()
                        && name.toLowerCase(Locale.US).endsWith(".apk")) {
                    parts.add(name);
                }
            }
        } catch (Exception e) {
            return new ArrayList<String>();
        } finally {
            if (zip != null) try { zip.close(); } catch (Exception ignored) { }
        }
        Collections.sort(parts, new Comparator<String>() {
            @Override public int compare(String a, String b) {
                boolean aBase = a.toLowerCase(Locale.US).endsWith("base.apk");
                boolean bBase = b.toLowerCase(Locale.US).endsWith("base.apk");
                if (aBase != bBase) return aBase ? -1 : 1;
                return a.compareToIgnoreCase(b);
            }
        });
        return parts;
    }

    private static boolean zipHasEntry(File file, String wanted) {
        ZipFile zip = null;
        try {
            zip = new ZipFile(file);
            Enumeration<? extends ZipEntry> en = zip.entries();
            int count = 0;
            while (en.hasMoreElements() && count < 20000) {
                ZipEntry e = en.nextElement();
                count++;
                if (e.getName() != null && e.getName().equalsIgnoreCase(wanted)) return true;
            }
        } catch (Exception e) {
            return false;
        } finally {
            if (zip != null) try { zip.close(); } catch (Exception ignored) { }
        }
        return false;
    }

    /** Human summary of a bundle, e.g. "Split APK (XAPK): 4 parts\n• base.apk ...". */
    public static String describeSplitApk(File file, boolean persian) {
        if (file == null) return "";
        List<String> parts = listSplitParts(file);
        String name = file.getName().toLowerCase(Locale.US);
        String kind = name.endsWith(".xapk") ? "XAPK"
                : name.endsWith(".apkm") ? "APKM"
                : name.endsWith(".apks") ? "APKS" : "Split APK";
        StringBuilder sb = new StringBuilder();
        if (persian) {
            sb.append("بسته‌ی چندبخشی (").append(kind).append("): ")
              .append(parts.size()).append(" بخش");
            if (parts.isEmpty()) sb.append("\nبخش APKای داخل فایل پیدا نشد؛ شاید فایل خراب باشد.");
        } else {
            sb.append("Split bundle (").append(kind).append("): ")
              .append(parts.size()).append(" part(s)");
            if (parts.isEmpty()) sb.append("\nNo .apk parts found inside; the file may be corrupt.");
        }
        for (String p : parts) sb.append("\n• ").append(p);
        return sb.toString();
    }

    // =====================================================================
    // APK info + signature fingerprint
    // =====================================================================

    /** Parsed facts about an APK file. Strings are "" and lists empty, never null. */
    public static class ApkInfo {
        public String packageName = "";
        public String appLabel = "";
        public String versionName = "";
        public long versionCode = -1;
        public int minSdk = -1;     // -1 when unknown (pre-API-24 field)
        public int targetSdk = -1;
        public long fileSizeBytes = -1;
        public List<String> permissions = new ArrayList<String>();

        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            if (appLabel.length() > 0) sb.append(appLabel).append('\n');
            sb.append(packageName);
            if (versionName.length() > 0) sb.append("  v").append(versionName);
            if (versionCode >= 0) sb.append(" (").append(versionCode).append(')');
            if (minSdk > 0) sb.append("\nminSdk ").append(minSdk);
            if (targetSdk > 0) sb.append("  targetSdk ").append(targetSdk);
            if (fileSizeBytes >= 0) sb.append('\n').append(formatBytes(fileSizeBytes));
            sb.append('\n').append(permissions.size()).append(" permission(s)");
            return sb.toString();
        }
    }

    /**
     * Read package / version / label / permissions from an APK file via the
     * supplied PackageManager. Returns null when the file is not a readable
     * APK. Off UI thread for large files.
     */
    public static ApkInfo apkInfo(PackageManager pm, File apk) {
        if (pm == null || apk == null || !apk.isFile()) return null;
        try {
            int flags = PackageManager.GET_PERMISSIONS;
            PackageInfo pi = pm.getPackageArchiveInfo(apk.getAbsolutePath(), flags);
            if (pi == null) return null;
            ApkInfo info = new ApkInfo();
            info.packageName = pi.packageName == null ? "" : pi.packageName;
            info.versionName = pi.versionName == null ? "" : pi.versionName;
            info.versionCode = longVersionCode(pi);
            info.fileSizeBytes = apk.length();
            if (pi.requestedPermissions != null) {
                for (String p : pi.requestedPermissions) if (p != null) info.permissions.add(p);
            }
            ApplicationInfo ai = pi.applicationInfo;
            if (ai != null) {
                info.targetSdk = ai.targetSdkVersion;
                if (Build.VERSION.SDK_INT >= 24) info.minSdk = ai.minSdkVersion;
                try {
                    // Archive infos need sourceDir set before the label resolves.
                    ai.sourceDir = apk.getAbsolutePath();
                    ai.publicSourceDir = apk.getAbsolutePath();
                    CharSequence label = pm.getApplicationLabel(ai);
                    if (label != null) info.appLabel = label.toString();
                } catch (Exception ignored) { }
            }
            return info;
        } catch (Exception e) {
            return null;
        }
    }

    /** Context convenience overload of {@link #apkInfo(PackageManager, File)}. */
    public static ApkInfo apkInfo(Context context, File apk) {
        if (context == null) return null;
        try {
            return apkInfo(context.getPackageManager(), apk);
        } catch (Exception e) {
            return null;
        }
    }

    /** Requested permissions of an APK file; empty list on failure. Never null. */
    public static List<String> apkPermissions(PackageManager pm, File apk) {
        ApkInfo info = apkInfo(pm, apk);
        return info == null ? new ArrayList<String>() : info.permissions;
    }

    private static long longVersionCode(PackageInfo pi) {
        try {
            if (Build.VERSION.SDK_INT >= 28) return pi.getLongVersionCode();
        } catch (Exception ignored) { }
        return pi.versionCode;
    }

    /**
     * SHA-256 certificate fingerprint (colon hex) of an APK file's first
     * signer, or "" on failure. Compare two builds to see if they share a
     * signing key. Off UI thread.
     */
    public static String signatureFingerprint(PackageManager pm, File apk) {
        return signatureFingerprint(pm, apk, "SHA-256");
    }

    /** As above with a chosen digest ("SHA-256", "SHA-1", "MD5"). */
    public static String signatureFingerprint(PackageManager pm, File apk, String algorithm) {
        if (pm == null || apk == null || !apk.isFile()) return "";
        try {
            PackageInfo pi = pm.getPackageArchiveInfo(apk.getAbsolutePath(), signingFlags());
            return fingerprintOf(pi, algorithm);
        } catch (Exception e) {
            return "";
        }
    }

    /** SHA-256 certificate fingerprint (colon hex) of an installed package. */
    public static String signatureFingerprintForPackage(PackageManager pm, String packageName) {
        if (pm == null || packageName == null || packageName.length() == 0) return "";
        try {
            PackageInfo pi = pm.getPackageInfo(packageName, signingFlags());
            return fingerprintOf(pi, "SHA-256");
        } catch (Exception e) {
            return "";
        }
    }

    /** SHA-256 over the sorted signer-certificate fingerprints. This
     *  identifies the full signer set, not only the first signer. */
    public static String signerSetFingerprint(PackageManager pm, File apk) {
        if (pm == null || apk == null || !apk.isFile()) return "";
        try {
            PackageInfo pi = pm.getPackageArchiveInfo(
                    apk.getAbsolutePath(), signingFlags());
            if (pi == null) return "";
            Signature[] sigs = null;
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                sigs = pi.signingInfo.getApkContentsSigners();
            }
            if ((sigs == null || sigs.length == 0) && pi.signatures != null) {
                sigs = pi.signatures;
            }
            if (sigs == null || sigs.length == 0) return "";
            java.util.List<String> hashes = new java.util.ArrayList<>();
            for (Signature sig : sigs) {
                if (sig == null) return "";
                hashes.add(toHex(MessageDigest.getInstance("SHA-256")
                        .digest(sig.toByteArray())));
            }
            java.util.Collections.sort(hashes);
            if (hashes.size() == 1) return hashes.get(0);
            return toHex(MessageDigest.getInstance("SHA-256").digest(
                    Compat.join(":", hashes).getBytes("UTF-8")));
        } catch (Exception e) {
            return "";
        }
    }

    /** True only when APK and installed package have the same current signer. */
    public static boolean sameSigner(PackageManager pm, File apk, String installedPackage) {
        String a = signatureFingerprint(pm, apk);
        String b = signatureFingerprintForPackage(pm, installedPackage);
        return a.length() > 0 && a.equalsIgnoreCase(b);
    }

    /**
     * Accept an APK signed by the installed app's current certificate OR a
     * valid Android v3/v3.1 proof-of-rotation whose signing history contains
     * that installed certificate. On pre-28 Android only exact signer
     * equality is accepted. Multi-signer packages require exact signer-set
     * equality; lineage is not used for multi-signer identities.
     *
     * This is a compatibility pre-check only. PackageInstaller remains the
     * final authority and must independently validate the APK signature and
     * signing lineage before committing an update.
     */
    public static boolean sameSignerOrValidRotation(PackageManager pm, File apk,
                                                     String installedPackage) {
        if (pm == null || apk == null || !apk.isFile()
                || installedPackage == null || installedPackage.length() == 0) return false;
        if (Build.VERSION.SDK_INT < 28) return sameSigner(pm, apk, installedPackage);
        try {
            PackageInfo candidate = pm.getPackageArchiveInfo(
                    apk.getAbsolutePath(), PackageManager.GET_SIGNING_CERTIFICATES);
            PackageInfo installed = pm.getPackageInfo(installedPackage,
                    PackageManager.GET_SIGNING_CERTIFICATES);
            if (candidate == null || installed == null
                    || candidate.signingInfo == null || installed.signingInfo == null) return false;
            android.content.pm.SigningInfo next = candidate.signingInfo;
            android.content.pm.SigningInfo current = installed.signingInfo;
            Signature[] nextCurrent = next.getApkContentsSigners();
            Signature[] installedCurrent = current.getApkContentsSigners();
            if (nextCurrent == null || installedCurrent == null
                    || nextCurrent.length == 0 || installedCurrent.length == 0) return false;
            if (next.hasMultipleSigners() || current.hasMultipleSigners()) {
                return sameSignatureSet(nextCurrent, installedCurrent);
            }
            if (sameSignatureSet(nextCurrent, installedCurrent)) return true;
            Signature[] lineage = next.getSigningCertificateHistory();
            if (lineage == null) return false;
            // The new APK's verified signing lineage must contain the
            // currently installed signer. Do not trust arbitrary cert lists.
            for (Signature oldCert : lineage) {
                if (oldCert != null && oldCert.equals(installedCurrent[0])) return true;
            }
            return false;
        } catch (Exception e) {
            return false; // fail closed when lineage cannot be established
        }
    }

    private static boolean sameSignatureSet(Signature[] a, Signature[] b) {
        if (a == null || b == null || a.length != b.length) return false;
        for (Signature left : a) {
            boolean found = false;
            if (left != null) for (Signature right : b) {
                if (left.equals(right)) { found = true; break; }
            }
            if (!found) return false;
        }
        return true;
    }

    private static int signingFlags() {
        // GET_SIGNING_CERTIFICATES is API 28+; older devices use GET_SIGNATURES.
        return Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;
    }

    private static String fingerprintOf(PackageInfo pi, String algorithm) {
        if (pi == null) return "";
        try {
            Signature[] sigs = null;
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                sigs = pi.signingInfo.getApkContentsSigners();
            }
            if ((sigs == null || sigs.length == 0) && pi.signatures != null) {
                sigs = pi.signatures;
            }
            if (sigs == null || sigs.length == 0 || sigs[0] == null) return "";
            byte[] cert = sigs[0].toByteArray();
            MessageDigest md = MessageDigest.getInstance(
                    algorithm == null ? "SHA-256" : algorithm);
            return toColonHex(md.digest(cert));
        } catch (Exception e) {
            return "";
        }
    }

    // =====================================================================
    // Encrypted backup (AES-GCM + PBKDF2)
    // =====================================================================
    // Blob layout: "GSB1" | algoId(1) | iterations(4, BE) | saltLen(1) | salt
    //              | ivLen(1) | iv | ciphertext+tag
    // algoId 1 = PBKDF2WithHmacSHA256 (API 26+), 2 = PBKDF2WithHmacSHA1
    // (fallback so minSdk-21 devices can still encrypt; decrypt reads the id).

    private static final byte[] BACKUP_MAGIC = {'G', 'S', 'B', '1'};
    private static final int BACKUP_ITERATIONS = 310000;
    private static final int BACKUP_ITERATIONS_SHA1 = 600000;
    private static final int BACKUP_KEY_BITS = 256;

    /**
     * Encrypt bytes with a password. Returns the self-describing blob above,
     * or null on failure / empty password. The caller keeps ownership of
     * {@code password} (wipe it when done). Off UI thread (PBKDF2 is slow
     * on purpose).
     */
    public static byte[] encryptBytes(byte[] plain, char[] password) {
        if (plain == null || password == null || password.length == 0) return null;
        try {
            SecureRandom random = new SecureRandom();
            byte[] salt = new byte[16];
            byte[] iv = new byte[12];
            random.nextBytes(salt);
            random.nextBytes(iv);
            int algoId = Build.VERSION.SDK_INT >= 26 ? 1 : 2;
            int iterations = algoId == 1 ? BACKUP_ITERATIONS : BACKUP_ITERATIONS_SHA1;
            SecretKeySpec key = deriveKey(password, salt, iterations, algoId);
            if (key == null) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            byte[] cipherText = cipher.doFinal(plain);

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(BACKUP_MAGIC);
            out.write(algoId);
            out.write((iterations >>> 24) & 0xFF);
            out.write((iterations >>> 16) & 0xFF);
            out.write((iterations >>> 8) & 0xFF);
            out.write(iterations & 0xFF);
            out.write(salt.length);
            out.write(salt);
            out.write(iv.length);
            out.write(iv);
            out.write(cipherText);
            return out.toByteArray();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Decrypt a blob from {@link #encryptBytes}. Returns null on wrong
     * password, tampering (GCM tag check) or malformed input. Off UI thread.
     */
    public static byte[] decryptBytes(byte[] blob, char[] password) {
        if (blob == null || password == null || password.length == 0) return null;
        try {
            if (blob.length < BACKUP_MAGIC.length + 1 + 4 + 1 + 1 + 16) return null;
            for (int i = 0; i < BACKUP_MAGIC.length; i++) {
                if (blob[i] != BACKUP_MAGIC[i]) return null;
            }
            int pos = BACKUP_MAGIC.length;
            int algoId = blob[pos++] & 0xFF;
            int iterations = ((blob[pos] & 0xFF) << 24) | ((blob[pos + 1] & 0xFF) << 16)
                    | ((blob[pos + 2] & 0xFF) << 8) | (blob[pos + 3] & 0xFF);
            pos += 4;
            if (iterations <= 0 || iterations > 2000000) return null; // sanity cap
            int saltLen = blob[pos++] & 0xFF;
            if (saltLen <= 0 || pos + saltLen >= blob.length) return null;
            byte[] salt = new byte[saltLen];
            System.arraycopy(blob, pos, salt, 0, saltLen);
            pos += saltLen;
            int ivLen = blob[pos++] & 0xFF;
            if (ivLen <= 0 || pos + ivLen >= blob.length) return null;
            byte[] iv = new byte[ivLen];
            System.arraycopy(blob, pos, iv, 0, ivLen);
            pos += ivLen;

            SecretKeySpec key = deriveKey(password, salt, iterations, algoId);
            if (key == null) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            return cipher.doFinal(blob, pos, blob.length - pos);
        } catch (Exception e) {
            return null;
        }
    }

    private static SecretKeySpec deriveKey(char[] password, byte[] salt, int iterations, int algoId) {
        PBEKeySpec spec = null;
        try {
            String factory = algoId == 1 ? "PBKDF2WithHmacSHA256" : "PBKDF2WithHmacSHA1";
            spec = new PBEKeySpec(password, salt, iterations, BACKUP_KEY_BITS);
            byte[] keyBytes = SecretKeyFactory.getInstance(factory)
                    .generateSecret(spec).getEncoded();
            if (keyBytes == null) return null;
            return new SecretKeySpec(keyBytes, "AES");
        } catch (Exception e) {
            // e.g. a SHA-256 blob on a pre-API-26 device: fail cleanly rather
            // than deriving a different key than the header describes.
            return null;
        } finally {
            if (spec != null) spec.clearPassword();
        }
    }

    /** Encrypt a UTF-8 string; returns Base64 (no wrapping) or "" on failure. */
    public static String encryptString(String plain, char[] password) {
        if (plain == null) return "";
        try {
            byte[] blob = encryptBytes(plain.getBytes("UTF-8"), password);
            return blob == null ? "" : Base64.encodeToString(blob, Base64.NO_WRAP);
        } catch (Exception e) {
            return "";
        }
    }

    /** Decrypt a Base64 string from {@link #encryptString}; "" on any failure. */
    public static String decryptString(String base64, char[] password) {
        if (base64 == null || base64.trim().length() == 0) return "";
        try {
            byte[] blob = Base64.decode(base64.trim(), Base64.DEFAULT);
            byte[] plain = decryptBytes(blob, password);
            return plain == null ? "" : new String(plain, "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    /** True if the Base64 text looks like one of our encrypted backups. */
    public static boolean isEncryptedBackup(String base64) {
        if (base64 == null) return false;
        try {
            byte[] blob = Base64.decode(base64.trim(), Base64.DEFAULT);
            if (blob.length < BACKUP_MAGIC.length) return false;
            for (int i = 0; i < BACKUP_MAGIC.length; i++) {
                if (blob[i] != BACKUP_MAGIC[i]) return false;
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // =====================================================================
    // PDF report (android.graphics.pdf.PdfDocument)
    // =====================================================================

    /**
     * Write a simple multi-page A4 text report (title + lines, long lines
     * wrapped) to {@code outFile}, creating parent folders. Returns true on
     * success. Off UI thread. Note: PdfDocument/Canvas shapes Latin text
     * best; Persian lines render but may not be perfectly joined/RTL.
     */
    public static boolean writePdfReport(File outFile, String title, List<String> lines) {
        if (outFile == null) return false;
        PdfDocument doc = new PdfDocument();
        OutputStream out = null;
        try {
            final int pageW = 595, pageH = 842, margin = 48; // A4 @72dpi
            Paint titlePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            titlePaint.setColor(Color.BLACK);
            titlePaint.setTextSize(20f);
            titlePaint.setTypeface(Typeface.create(Typeface.DEFAULT, Typeface.BOLD));
            Paint bodyPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            bodyPaint.setColor(Color.DKGRAY);
            bodyPaint.setTextSize(12f);
            Paint footerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            footerPaint.setColor(Color.GRAY);
            footerPaint.setTextSize(9f);

            List<String> wrapped = new ArrayList<String>();
            if (lines != null) {
                for (String line : lines) wrapLine(line == null ? "" : line, 92, wrapped);
            }
            if (wrapped.isEmpty()) wrapped.add("");

            final int lineHeight = 17;
            final int firstPageTop = margin + 44;
            final int otherPageTop = margin + 12;
            final int bottom = pageH - margin - 14;

            int index = 0;
            int pageNumber = 1;
            while (index < wrapped.size()) {
                PdfDocument.PageInfo pageInfo =
                        new PdfDocument.PageInfo.Builder(pageW, pageH, pageNumber).create();
                PdfDocument.Page page = doc.startPage(pageInfo);
                Canvas canvas = page.getCanvas();
                int y = margin + 20;
                if (pageNumber == 1 && title != null && title.length() > 0) {
                    canvas.drawText(trimTo(title, 60), margin, y, titlePaint);
                    y = firstPageTop;
                } else {
                    y = otherPageTop;
                }
                while (index < wrapped.size() && y <= bottom) {
                    canvas.drawText(wrapped.get(index), margin, y, bodyPaint);
                    index++;
                    y += lineHeight;
                }
                canvas.drawText("Markeb Store  •  " + pageNumber,
                        margin, pageH - margin + 6, footerPaint);
                doc.finishPage(page);
                pageNumber++;
                if (pageNumber > 500) break; // runaway guard
            }

            File parent = outFile.getAbsoluteFile().getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            out = new FileOutputStream(outFile);
            doc.writeTo(out);
            out.flush();
            return outFile.isFile() && outFile.length() > 0;
        } catch (Exception e) {
            return false;
        } finally {
            closeQuietly(out);
            try { doc.close(); } catch (Exception ignored) { }
        }
    }

    /** Varargs convenience overload of {@link #writePdfReport(File, String, List)}. */
    public static boolean writePdfReport(File outFile, String title, String... lines) {
        List<String> list = new ArrayList<String>();
        if (lines != null) Collections.addAll(list, lines);
        return writePdfReport(outFile, title, list);
    }

    private static void wrapLine(String line, int maxChars, List<String> out) {
        String rest = line.replace("\t", "    ");
        if (rest.length() == 0) { out.add(""); return; }
        while (rest.length() > maxChars) {
            int cut = rest.lastIndexOf(' ', maxChars);
            if (cut < maxChars / 3) cut = maxChars;
            out.add(rest.substring(0, cut).trim());
            rest = rest.substring(cut).trim();
        }
        out.add(rest);
    }

    private static String trimTo(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 1) + "…";
    }

    // =====================================================================
    // Storage / battery / memory
    // =====================================================================

    /** Human size: "0 B", "512 KB", "1.4 MB", "2.3 GB". */
    public static String formatBytes(long bytes) {
        if (bytes < 0) return "?";
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
        return String.format(Locale.US, value >= 100 ? "%.0f %s" : "%.1f %s", value, units[unit]);
    }

    /** Free bytes on the volume holding {@code path}, or -1. */
    public static long freeStorageBytes(File path) {
        try {
            File target = path == null ? Environment.getDataDirectory() : path;
            return new StatFs(target.getAbsolutePath()).getAvailableBytes();
        } catch (Exception e) {
            return -1;
        }
    }

    /** Total bytes on the volume holding {@code path}, or -1. */
    public static long totalStorageBytes(File path) {
        try {
            File target = path == null ? Environment.getDataDirectory() : path;
            return new StatFs(target.getAbsolutePath()).getTotalBytes();
        } catch (Exception e) {
            return -1;
        }
    }

    /** Used bytes on the volume holding {@code path}, or -1. */
    public static long usedStorageBytes(File path) {
        long total = totalStorageBytes(path);
        long free = freeStorageBytes(path);
        return (total < 0 || free < 0) ? -1 : Math.max(0, total - free);
    }

    /** Free bytes in the app's internal files volume, or -1. */
    public static long freeStorageBytes(Context context) {
        try {
            return freeStorageBytes(context == null ? null : context.getFilesDir());
        } catch (Exception e) {
            return -1;
        }
    }

    /** True when free space is below {@code neededBytes} (false if unknown). */
    public static boolean isStorageLow(File path, long neededBytes) {
        long free = freeStorageBytes(path);
        return free >= 0 && free < neededBytes;
    }

    private static Intent batteryIntent(Context context) {
        if (context == null) return null;
        try {
            return context.registerReceiver(null,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        } catch (Exception e) {
            return null;
        }
    }

    /** Battery charge 0..100, or -1 when unknown. */
    public static int batteryPercent(Context context) {
        Intent intent = batteryIntent(context);
        if (intent == null) return -1;
        int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
        if (level < 0 || scale <= 0) return -1;
        return clamp(Math.round(level * 100f / scale), 0, 100);
    }

    /** True while charging or full. */
    public static boolean isCharging(Context context) {
        Intent intent = batteryIntent(context);
        if (intent == null) return false;
        int status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
        return status == BatteryManager.BATTERY_STATUS_CHARGING
                || status == BatteryManager.BATTERY_STATUS_FULL;
    }

    /** Battery temperature in °C, or -1. */
    public static float batteryTemperatureC(Context context) {
        Intent intent = batteryIntent(context);
        if (intent == null) return -1f;
        int tenths = intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1);
        return tenths < 0 ? -1f : tenths / 10f;
    }

    /** Battery voltage in millivolts, or -1. */
    public static int batteryVoltageMv(Context context) {
        Intent intent = batteryIntent(context);
        return intent == null ? -1 : intent.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1);
    }

    /** Battery health text ("Good", "Overheat", ...), "" when unknown. */
    public static String batteryHealth(Context context, boolean persian) {
        Intent intent = batteryIntent(context);
        if (intent == null) return "";
        int health = intent.getIntExtra(BatteryManager.EXTRA_HEALTH, -1);
        if (health == BatteryManager.BATTERY_HEALTH_GOOD) return persian ? "سالم" : "Good";
        if (health == BatteryManager.BATTERY_HEALTH_OVERHEAT) return persian ? "داغ کرده" : "Overheat";
        if (health == BatteryManager.BATTERY_HEALTH_DEAD) return persian ? "خراب" : "Dead";
        if (health == BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE) return persian ? "ولتاژ بالا" : "Over voltage";
        if (health == BatteryManager.BATTERY_HEALTH_COLD) return persian ? "سرد" : "Cold";
        return persian ? "نامشخص" : "Unknown";
    }

    private static ActivityManager.MemoryInfo memoryInfo(Context context) {
        if (context == null) return null;
        try {
            ActivityManager am = (ActivityManager)
                    context.getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) return null;
            ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(info);
            return info;
        } catch (Exception e) {
            return null;
        }
    }

    /** Total device RAM in bytes, or -1. */
    public static long totalRamBytes(Context context) {
        ActivityManager.MemoryInfo info = memoryInfo(context);
        return info == null ? -1 : info.totalMem;
    }

    /** Currently available RAM in bytes, or -1. */
    public static long availableRamBytes(Context context) {
        ActivityManager.MemoryInfo info = memoryInfo(context);
        return info == null ? -1 : info.availMem;
    }

    /** True when the system reports a low-memory state. */
    public static boolean isLowMemory(Context context) {
        ActivityManager.MemoryInfo info = memoryInfo(context);
        return info != null && info.lowMemory;
    }

    /** One-screen device summary (storage, RAM, battery, Android version). */
    public static String deviceSummary(Context context, boolean persian) {
        StringBuilder sb = new StringBuilder();
        try {
            sb.append(Build.MANUFACTURER).append(' ').append(Build.MODEL);
            sb.append(persian ? "\nاندروید " : "\nAndroid ")
              .append(Build.VERSION.RELEASE)
              .append(" (API ").append(Build.VERSION.SDK_INT).append(')');
            long free = freeStorageBytes(context);
            long total = totalStorageBytes(context == null ? null : context.getFilesDir());
            if (free >= 0) {
                sb.append(persian ? "\nفضای خالی: " : "\nFree storage: ").append(formatBytes(free));
                if (total > 0) sb.append(" / ").append(formatBytes(total));
            }
            long ramFree = availableRamBytes(context);
            long ramTotal = totalRamBytes(context);
            if (ramTotal > 0) {
                sb.append(persian ? "\nرم آزاد: " : "\nFree RAM: ")
                  .append(formatBytes(Math.max(0, ramFree)))
                  .append(" / ").append(formatBytes(ramTotal));
            }
            int pct = batteryPercent(context);
            if (pct >= 0) {
                sb.append(persian ? "\nباتری: " : "\nBattery: ").append(pct).append('%');
                if (isCharging(context)) sb.append(persian ? " (در حال شارژ)" : " (charging)");
                float temp = batteryTemperatureC(context);
                if (temp > 0) {
                    sb.append("  •  ").append(String.format(Locale.US, "%.1f°C", temp));
                }
            }
        } catch (Exception e) {
            // return whatever was built
        }
        return sb.toString();
    }

    // =====================================================================
    // Internet speed test (caller runs off the UI thread)
    // =====================================================================

    /** Default small payload for {@link #speedTest()}. */
    public static final String SPEED_TEST_URL =
            "https://speed.cloudflare.com/__down?bytes=1000000";

    /** Result of a speed test; {@code ok} false means see {@code error}. */
    public static class SpeedResult {
        public boolean ok = false;
        public long bytes = 0;
        public long millis = 0;
        public double mbps = 0;       // megabits per second
        public double kilobytesPerSec = 0;
        public String error = "";

        @Override public String toString() {
            if (!ok) return "Speed test failed: " + error;
            return String.format(Locale.US, "%.2f Mbps (%s in %.1f s)",
                    mbps, formatBytes(bytes), millis / 1000.0);
        }
    }

    /** Download ~1 MB from {@link #SPEED_TEST_URL} and time it. Off UI thread. */
    public static SpeedResult speedTest() {
        return speedTest(SPEED_TEST_URL, 1024 * 1024);
    }

    /**
     * Download up to {@code maxBytes} (clamped 64 KB..10 MB) from {@code url}
     * discarding the body, and report throughput. Never throws. Off UI thread.
     */
    public static SpeedResult speedTest(String url, int maxBytes) {
        SpeedResult result = new SpeedResult();
        int cap = clamp(maxBytes, 64 * 1024, 10 * 1024 * 1024);
        HttpURLConnection conn = null;
        InputStream in = null;
        try {
            conn = (HttpURLConnection) new URL(
                    url == null || url.length() == 0 ? SPEED_TEST_URL : url).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(20000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("User-Agent", "MarkebStore");
            conn.setRequestProperty("Cache-Control", "no-cache");
            long start = System.nanoTime();
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                result.error = "HTTP " + code;
                return result;
            }
            in = new BufferedInputStream(conn.getInputStream());
            byte[] buf = new byte[32 * 1024];
            long total = 0;
            int n;
            while (total < cap && (n = in.read(buf, 0,
                    (int) Math.min(buf.length, cap - total))) > 0) {
                total += n;
            }
            long elapsedMs = Math.max(1, (System.nanoTime() - start) / 1000000L);
            result.bytes = total;
            result.millis = elapsedMs;
            result.mbps = total * 8.0 / (elapsedMs / 1000.0) / 1000000.0;
            result.kilobytesPerSec = total / 1024.0 / (elapsedMs / 1000.0);
            result.ok = total > 0;
            if (!result.ok) result.error = "No data received";
        } catch (Exception e) {
            result.error = e.getClass().getSimpleName()
                    + (e.getMessage() == null ? "" : ": " + e.getMessage());
        } finally {
            closeQuietly(in);
            if (conn != null) try { conn.disconnect(); } catch (Exception ignored) { }
        }
        return result;
    }

    /** Just the Mbps figure of {@link #speedTest()}, or -1 on failure. */
    public static double speedTestMbps() {
        SpeedResult r = speedTest();
        return r.ok ? r.mbps : -1;
    }

    // =====================================================================
    // F-Droid index (stream-parsed, memory careful, capped)
    // =====================================================================

    /** Official F-Droid repo index (v1). */
    public static final String FDROID_INDEX_URL = "https://f-droid.org/repo/index-v1.json";

    /** First 200 F-Droid apps as "name | package | version". Off UI thread. */
    public static List<String> fetchFdroidApps() {
        return fetchFdroidApps(200, null);
    }

    /** First {@code limit} (clamped 1..1000) F-Droid apps. Off UI thread. */
    public static List<String> fetchFdroidApps(int limit) {
        return fetchFdroidApps(limit, null);
    }

    /**
     * Stream-parse the F-Droid index-v1.json without loading it into memory:
     * only matching apps are kept (name/package/suggested version), everything
     * else is skipped token by token. {@code query} (nullable) filters by
     * case-insensitive substring of name or package; results are capped at
     * {@code limit} (1..1000). Returns "name | package | version" strings,
     * empty on any network/parse failure. Off UI thread — the index is large.
     */
    public static List<String> fetchFdroidApps(int limit, String query) {
        int cap = clamp(limit, 1, 1000);
        String needle = query == null ? "" : query.trim().toLowerCase(Locale.US);
        // package -> [name, version]
        Map<String, String[]> kept = new LinkedHashMap<String, String[]>();
        HttpURLConnection conn = null;
        JsonReader reader = null;
        try {
            conn = (HttpURLConnection) new URL(FDROID_INDEX_URL).openConnection();
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(60000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("User-Agent", "MarkebStore");
            conn.setRequestProperty("Accept-Encoding", "gzip");
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) return new ArrayList<String>();
            InputStream raw = new BufferedInputStream(conn.getInputStream());
            String encoding = conn.getContentEncoding();
            InputStream body = (encoding != null
                    && encoding.toLowerCase(Locale.US).contains("gzip"))
                    ? new GZIPInputStream(raw) : raw;
            reader = new JsonReader(new InputStreamReader(body, "UTF-8"));
            reader.setLenient(true);
            parseFdroidIndex(reader, kept, cap, needle);
        } catch (Exception e) {
            // return whatever was collected before the failure
        } finally {
            if (reader != null) try { reader.close(); } catch (Exception ignored) { }
            if (conn != null) try { conn.disconnect(); } catch (Exception ignored) { }
        }
        List<String> out = new ArrayList<String>();
        for (Map.Entry<String, String[]> e : kept.entrySet()) {
            String name = e.getValue()[0].length() > 0 ? e.getValue()[0] : e.getKey();
            String version = e.getValue()[1];
            String apkName = e.getValue().length > 2 ? e.getValue()[2] : "";
            out.add(name + " | " + e.getKey() + (version.length() > 0 ? " | " + version : "")
                    + (apkName.length() > 0 ? " | " + apkName : ""));
            if (out.size() >= cap) break;
        }
        return out;
    }

    private static void parseFdroidIndex(JsonReader reader, Map<String, String[]> kept,
                                         int cap, String needle) throws Exception {
        if (reader.peek() != JsonToken.BEGIN_OBJECT) { reader.skipValue(); return; }
        reader.beginObject();
        while (reader.hasNext()) {
            String field = reader.nextName();
            if ("apps".equals(field) && reader.peek() == JsonToken.BEGIN_ARRAY) {
                parseFdroidApps(reader, kept, cap, needle);
            } else if ("packages".equals(field) && reader.peek() == JsonToken.BEGIN_OBJECT) {
                parseFdroidPackages(reader, kept);
            } else {
                reader.skipValue();
            }
        }
        reader.endObject();
    }

    private static void parseFdroidApps(JsonReader reader, Map<String, String[]> kept,
                                        int cap, String needle) throws Exception {
        reader.beginArray();
        while (reader.hasNext()) {
            if (reader.peek() != JsonToken.BEGIN_OBJECT) { reader.skipValue(); continue; }
            // Once full (and not searching) just skip the rest quickly.
            if (kept.size() >= cap && needle.length() == 0) { reader.skipValue(); continue; }
            String pkg = "", name = "", version = "";
            reader.beginObject();
            while (reader.hasNext()) {
                String field = reader.nextName();
                if ("packageName".equals(field)) pkg = nextStringOrSkip(reader);
                else if ("name".equals(field)) name = nextStringOrSkip(reader);
                else if ("suggestedVersionName".equals(field)) version = nextStringOrSkip(reader);
                else if ("localized".equals(field) && name.length() == 0
                        && reader.peek() == JsonToken.BEGIN_OBJECT) {
                    name = parseLocalizedName(reader);
                } else {
                    reader.skipValue();
                }
            }
            reader.endObject();
            if (pkg.length() == 0 || kept.size() >= cap) continue;
            if (needle.length() > 0
                    && !pkg.toLowerCase(Locale.US).contains(needle)
                    && !name.toLowerCase(Locale.US).contains(needle)) {
                continue;
            }
            if (!kept.containsKey(pkg)) kept.put(pkg, new String[]{name, version, ""});
        }
        reader.endArray();
    }

    /** Fill in missing versions from the "packages" map for kept apps only. */
    private static void parseFdroidPackages(JsonReader reader,
                                            Map<String, String[]> kept) throws Exception {
        reader.beginObject();
        while (reader.hasNext()) {
            String pkg = reader.nextName();
            String[] entry = kept.get(pkg);
            if (entry == null
                    || reader.peek() != JsonToken.BEGIN_ARRAY) {
                reader.skipValue();
                continue;
            }
            reader.beginArray();
            boolean first = true;
            while (reader.hasNext()) {
                if (first && reader.peek() == JsonToken.BEGIN_OBJECT) {
                    reader.beginObject();
                    while (reader.hasNext()) {
                        String field = reader.nextName();
                        if ("versionName".equals(field) && entry[1].length() == 0) entry[1] = nextStringOrSkip(reader);
                        else if ("apkName".equals(field) && entry.length > 2) entry[2] = nextStringOrSkip(reader);
                        else reader.skipValue();
                    }
                    reader.endObject();
                } else {
                    reader.skipValue();
                }
                first = false;
            }
            reader.endArray();
        }
        reader.endObject();
    }

    /** Pull a display name out of a "localized" object (en-US / en preferred). */
    private static String parseLocalizedName(JsonReader reader) throws Exception {
        String fallback = "";
        reader.beginObject();
        while (reader.hasNext()) {
            String locale = reader.nextName();
            if (reader.peek() != JsonToken.BEGIN_OBJECT) { reader.skipValue(); continue; }
            String found = "";
            reader.beginObject();
            while (reader.hasNext()) {
                String field = reader.nextName();
                if ("name".equals(field)) found = nextStringOrSkip(reader);
                else reader.skipValue();
            }
            reader.endObject();
            if (found.length() > 0) {
                if (locale.startsWith("en")) {
                    // Drain the rest of the localized object before returning.
                    while (reader.hasNext()) { reader.nextName(); reader.skipValue(); }
                    reader.endObject();
                    return found;
                }
                if (fallback.length() == 0) fallback = found;
            }
        }
        reader.endObject();
        return fallback;
    }

    private static String nextStringOrSkip(JsonReader reader) throws Exception {
        JsonToken token = reader.peek();
        if (token == JsonToken.STRING || token == JsonToken.NUMBER) {
            String value = reader.nextString();
            return value == null ? "" : value;
        }
        reader.skipValue();
        return "";
    }

    // =====================================================================
    // GitHub repo extraction (clipboard text, Obtainium import, any text)
    // =====================================================================

    // github.com/<owner>/<repo> in https, ssh, git@, www. and bare forms,
    // also raw.githubusercontent.com/<owner>/<repo>/... links.
    private static final Pattern GITHUB_REPO_PATTERN = Pattern.compile(
            "(?i)(?:github\\.com[/:]|raw\\.githubusercontent\\.com/)"
                    + "([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
                    + "([A-Za-z0-9._-]{1,100}?)(?:\\.git)?"
                    + "(?=[/?#\\s\"'<>\\])},;:]|$)");

    // First path segments on github.com that are site pages, not owners.
    private static final String[] GITHUB_RESERVED = {
        "about", "account", "apps", "collections", "contact", "customer-stories",
        "enterprise", "events", "explore", "features", "gist", "issues", "join",
        "login", "marketplace", "new", "notifications", "orgs", "pricing",
        "pulls", "readme", "search", "security", "settings", "site", "sponsors",
        "topics", "trending", "users"
    };

    /**
     * Extract unique "owner/repo" names from any text (clipboard content,
     * shared messages, README...). Order of first appearance is kept.
     * Never null.
     */
    public static List<String> extractGitHubRepos(String text) {
        List<String> out = new ArrayList<String>();
        if (text == null || text.length() == 0) return out;
        Set<String> seen = new LinkedHashSet<String>();
        try {
            Matcher m = GITHUB_REPO_PATTERN.matcher(text);
            while (m.find() && out.size() < 500) {
                String owner = m.group(1);
                String repo = m.group(2);
                if (owner == null || repo == null) continue;
                repo = repo.replaceAll("\\.+$", "");
                if (repo.length() == 0 || ".".equals(repo) || "..".equals(repo)) continue;
                if (isReservedGitHubOwner(owner)) continue;
                String full = owner + "/" + repo;
                if (seen.add(full.toLowerCase(Locale.US))) out.add(full);
            }
        } catch (Exception e) {
            // return what was found
        }
        return out;
    }

    /** Same extraction, as normalized "https://github.com/owner/repo" links. */
    public static List<String> extractGitHubLinks(String text) {
        List<String> out = new ArrayList<String>();
        for (String repo : extractGitHubRepos(text)) {
            out.add("https://github.com/" + repo);
        }
        return out;
    }

    /** First "owner/repo" in the text (e.g. from the clipboard), or "". */
    public static String firstGitHubRepo(String text) {
        List<String> repos = extractGitHubRepos(text);
        return repos.isEmpty() ? "" : repos.get(0);
    }

    /** True when the whole trimmed text is a single GitHub repo link/name. */
    public static boolean isGitHubRepoLink(String text) {
        if (text == null) return false;
        String t = text.trim();
        if (extractGitHubRepos(t).size() == 1 && t.toLowerCase(Locale.US).contains("github")) {
            return true;
        }
        return t.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}");
    }

    private static boolean isReservedGitHubOwner(String owner) {
        for (String reserved : GITHUB_RESERVED) {
            if (reserved.equalsIgnoreCase(owner)) return true;
        }
        return false;
    }

    /**
     * Parse an Obtainium export (JSON) or any pasted list into unique
     * "owner/repo" names. Handles Obtainium's {"apps":[{"url":...,
     * "author":..., "name":...}]} shape: GitHub URLs are extracted first;
     * entries whose URL is missing fall back to author/name pairs that look
     * like a GitHub owner/repo. Plain text with links also works.
     * Never null.
     */
    public static List<String> parseObtainiumRepos(String text) {
        List<String> out = extractGitHubRepos(text);
        if (text == null || text.length() == 0) return out;
        try {
            // Fallback: "author": "owner" ... "name": "repo" pairs (either order
            // within one JSON object is approximated by scanning object chunks).
            Set<String> seen = new LinkedHashSet<String>();
            for (String r : out) seen.add(r.toLowerCase(Locale.US));
            Pattern authorPattern = Pattern.compile(
                    "\"author\"\\s*:\\s*\"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\"");
            Pattern namePattern = Pattern.compile(
                    "\"name\"\\s*:\\s*\"([A-Za-z0-9._-]{1,100})\"");
            String[] chunks = text.split("\\{");
            for (String chunk : chunks) {
                if (out.size() >= 500) break;
                if (chunk.toLowerCase(Locale.US).contains("github.com")) continue;
                Matcher am = authorPattern.matcher(chunk);
                Matcher nm = namePattern.matcher(chunk);
                if (am.find() && nm.find()) {
                    String full = am.group(1) + "/" + nm.group(1);
                    if (!isReservedGitHubOwner(am.group(1))
                            && seen.add(full.toLowerCase(Locale.US))) {
                        out.add(full);
                    }
                }
            }
        } catch (Exception e) {
            // URL-extracted results are already in hand
        }
        return out;
    }

    /** Read a text file (capped at 2 MB) and parse it as Obtainium import. */
    public static List<String> parseObtainiumFile(File file) {
        if (file == null || !file.isFile()) return new ArrayList<String>();
        StringBuilder sb = new StringBuilder();
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new InputStreamReader(
                    new FileInputStream(file), "UTF-8"));
            char[] buf = new char[8192];
            int n;
            while (sb.length() < 2 * 1024 * 1024 && (n = reader.read(buf)) > 0) {
                sb.append(buf, 0, n);
            }
        } catch (Exception e) {
            return new ArrayList<String>();
        } finally {
            if (reader != null) try { reader.close(); } catch (Exception ignored) { }
        }
        return parseObtainiumRepos(sb.toString());
    }

    // =====================================================================
    // Install error diagnosis (fa / en)
    // =====================================================================

    /**
     * Explain a PackageInstaller status code (0 success, 1..8 failures,
     * -1 pending user action) or a legacy INSTALL_FAILED_* code (negative).
     * Returns "title — what to do" in Persian or English.
     */
    public static String diagnoseInstallError(int code, boolean persian) {
        switch (code) {
            case 0:
                return persian ? "نصب موفق بود." : "Installed successfully.";
            case -1:
                return persian
                        ? "منتظر تأیید شما — پنجره‌ی نصب سیستم را تأیید کنید."
                        : "Waiting for your confirmation — accept the system install prompt.";
            case 1: // STATUS_FAILURE
                return persian
                        ? "نصب ناموفق بود — فایل را دوباره دانلود کنید و دوباره تلاش کنید."
                        : "Install failed — re-download the file and try again.";
            case 2: // STATUS_FAILURE_BLOCKED
                return persian
                        ? "نصب توسط سیستم مسدود شد — اجازه‌ی «نصب برنامه‌های ناشناس» و Play Protect را بررسی کنید."
                        : "Install blocked by the system — check 'install unknown apps' permission and Play Protect.";
            case 3: // STATUS_FAILURE_ABORTED
                return persian
                        ? "نصب لغو شد — دوباره تلاش کنید و پنجره‌ی نصب را تأیید کنید."
                        : "Install was cancelled — try again and confirm the install prompt.";
            case 4: // STATUS_FAILURE_INVALID
                return persian
                        ? "فایل APK نامعتبر یا خراب است — نسخه‌ی دیگری دانلود کنید."
                        : "The APK file is invalid or corrupt — download another copy.";
            case 5: // STATUS_FAILURE_CONFLICT
                return persian
                        ? "تداخل با برنامه‌ی نصب‌شده (امضا یا نسخه متفاوت) — اول نسخه‌ی قبلی را حذف کنید، بعد نصب کنید."
                        : "Conflict with the installed app (different signature/version) — uninstall the old one first, then install.";
            case 6: // STATUS_FAILURE_STORAGE
                return persian
                        ? "فضای ذخیره‌سازی کافی نیست — مقداری فضا خالی کنید و دوباره تلاش کنید."
                        : "Not enough storage — free up space and try again.";
            case 7: // STATUS_FAILURE_INCOMPATIBLE
                return persian
                        ? "این نسخه با گوشی شما سازگار نیست (معماری پردازنده یا نسخه‌ی اندروید) — نسخه‌ی مناسب گوشی را دانلود کنید."
                        : "This build is incompatible with your phone (CPU architecture or Android version) — download the right variant.";
            case 8: // STATUS_FAILURE_TIMEOUT
                return persian
                        ? "نصب بیش از حد طول کشید — گوشی را ری‌استارت کنید و دوباره تلاش کنید."
                        : "Install timed out — restart the phone and try again.";
            // Legacy INSTALL_FAILED_* codes:
            case -2: case -22: // INVALID_APK / VERIFICATION_FAILURE
                return persian
                        ? "فایل APK خراب یا ناقص دانلود شده — دوباره دانلود کنید."
                        : "The APK is corrupt or incompletely downloaded — download it again.";
            case -4: // INSUFFICIENT_STORAGE
                return diagnoseInstallError(6, persian);
            case -7: case -23: case -24: // UPDATE_INCOMPATIBLE / PACKAGE_CHANGED / UID_CHANGED
                return diagnoseInstallError(5, persian);
            case -12: // OLDER_SDK
                return persian
                        ? "این برنامه به نسخه‌ی جدیدتری از اندروید نیاز دارد — نسخه‌ی قدیمی‌تر برنامه را پیدا کنید."
                        : "This app needs a newer Android version — look for an older release of the app.";
            case -14: // NEWER_SDK
                return persian
                        ? "این برنامه برای نسخه‌ی قدیمی‌تری از اندروید ساخته شده و روی گوشی شما نصب نمی‌شود."
                        : "This app targets an older Android version and cannot install on your phone.";
            case -15: // TEST_ONLY
                return persian
                        ? "این فایل نسخه‌ی تستی (test-only) است و به‌صورت عادی نصب نمی‌شود — نسخه‌ی رسمی را دانلود کنید."
                        : "This is a test-only build and cannot be installed normally — get the release build.";
            case -16: // CPU_ABI_INCOMPATIBLE
                return persian
                        ? "معماری پردازنده‌ی این فایل با گوشی شما نمی‌خواند — نسخه‌ی arm64-v8a یا universal را دانلود کنید."
                        : "CPU architecture mismatch — download the arm64-v8a or universal variant.";
            case -17: // MISSING_FEATURE
                return persian
                        ? "گوشی شما قابلیت سخت‌افزاری موردنیاز این برنامه را ندارد."
                        : "Your phone lacks a hardware feature this app requires.";
            case -9: // MISSING_SHARED_LIBRARY
                return persian
                        ? "کتابخانه‌ی سیستمی موردنیاز برنامه روی گوشی نیست — نسخه‌ی دیگری را امتحان کنید."
                        : "A required system library is missing — try a different build.";
            case -25: // VERSION_DOWNGRADE
                return persian
                        ? "نسخه‌ی نصب‌شده جدیدتر است و دانگرید ممکن نیست — اول برنامه را حذف کنید، بعد نسخه‌ی قدیمی را نصب کنید."
                        : "A newer version is installed and downgrade is blocked — uninstall first, then install the older one.";
            default:
                return persian
                        ? "خطای نصب (کد " + code + ") — فایل را دوباره دانلود کنید؛ اگر باز هم نشد نسخه‌ی دیگری را امتحان کنید."
                        : "Install error (code " + code + ") — re-download the file; if it persists, try another version.";
        }
    }

    /** English overload of {@link #diagnoseInstallError(int, boolean)}. */
    public static String diagnoseInstallError(int code) {
        return diagnoseInstallError(code, false);
    }

    /**
     * Explain an install failure from its message / exception text
     * (INSTALL_FAILED_* names, "signatures do not match", parse errors...).
     * Falls back to a generic explanation quoting the message.
     */
    public static String diagnoseInstallError(String message, boolean persian) {
        if (message == null || message.trim().length() == 0) {
            return diagnoseInstallError(1, persian);
        }
        String m = message.toLowerCase(Locale.US);
        if (containsAny(m, "update_incompatible", "signatures do not match",
                "signature mismatch", "inconsistent certificates",
                "already exists with a different signature")) {
            return persian
                    ? "امضای این فایل با نسخه‌ی نصب‌شده یکی نیست — اول برنامه‌ی قبلی را حذف کنید، بعد این را نصب کنید. (داده‌های برنامه پاک می‌شود)"
                    : "Signature mismatch with the installed app — uninstall the old app first, then install this one. (App data will be lost)";
        }
        if (containsAny(m, "version_downgrade", "downgrade")) {
            return diagnoseInstallError(-25, persian);
        }
        if (containsAny(m, "insufficient_storage", "not enough space",
                "no space left", "storage")) {
            return diagnoseInstallError(6, persian);
        }
        if (containsAny(m, "no_matching_abis", "cpu_abi", "abi_incompatible",
                "native libraries")) {
            return diagnoseInstallError(-16, persian);
        }
        if (containsAny(m, "older_sdk", "requires newer sdk", "min sdk")) {
            return diagnoseInstallError(-12, persian);
        }
        if (containsAny(m, "newer_sdk")) return diagnoseInstallError(-14, persian);
        if (containsAny(m, "test_only", "test-only")) return diagnoseInstallError(-15, persian);
        if (containsAny(m, "missing_shared_library")) return diagnoseInstallError(-9, persian);
        if (containsAny(m, "missing_feature")) return diagnoseInstallError(-17, persian);
        if (containsAny(m, "conflicting_provider", "duplicate_package",
                "already_exists", "conflict")) {
            return diagnoseInstallError(5, persian);
        }
        if (containsAny(m, "parse_failed", "parse error", "invalid_apk",
                "invalid apk", "not a valid", "zip file", "malformed")) {
            return persian
                    ? "فایل APK خوانده نمی‌شود (خراب یا ناقص) — دوباره و کامل دانلود کنید."
                    : "The APK cannot be parsed (corrupt or incomplete) — download it again, fully.";
        }
        if (containsAny(m, "verification_failure", "verification_failed",
                "verify")) {
            return diagnoseInstallError(-22, persian);
        }
        if (containsAny(m, "user_restricted", "blocked", "not allowed",
                "install_unknown_apps", "unknown sources")) {
            return diagnoseInstallError(2, persian);
        }
        if (containsAny(m, "aborted", "cancelled", "canceled", "user denied")) {
            return diagnoseInstallError(3, persian);
        }
        if (containsAny(m, "app not installed", "not installed")) {
            return persian
                    ? "برنامه نصب نشد — معمولاً به‌خاطر ناسازگاری نسخه یا امضاست؛ نسخه‌ی دیگری را امتحان کنید یا قبلی را حذف کنید."
                    : "App not installed — usually a version/signature incompatibility; try another build or uninstall the old one.";
        }
        if (containsAny(m, "split", "missing split", "base apk")) {
            return persian
                    ? "این برنامه چندبخشی (split) است و همه‌ی بخش‌ها نصب نشده‌اند — بسته‌ی کامل (.apks/.xapk) را نصب کنید."
                    : "This is a split app and not all parts were installed — install the full bundle (.apks/.xapk).";
        }
        String shortMsg = trimTo(message.trim(), 140);
        return persian
                ? "نصب ناموفق بود: " + shortMsg + " — فایل را دوباره دانلود کنید و نسخه‌ی دیگری را هم امتحان کنید."
                : "Install failed: " + shortMsg + " — re-download the file and try another version.";
    }

    /** English overload of {@link #diagnoseInstallError(String, boolean)}. */
    public static String diagnoseInstallError(String message) {
        return diagnoseInstallError(message, false);
    }

    // =====================================================================
    // Stability / translation scores from repo signals
    // =====================================================================

    /**
     * 0..100 stability score from repo signals. Archived repos score near 0.
     * Popularity (log-scaled stars/forks), recent activity, release history,
     * license/readme presence add points; a high open-issue ratio removes some.
     * Unknown values: pass 0 / -1 / false.
     *
     * @param daysSinceLastPush -1 when unknown
     */
    public static int stabilityScore(long stars, long forks, long openIssues,
                                     int daysSinceLastPush, boolean hasReleases,
                                     int releaseCount, boolean archived,
                                     boolean hasLicense, boolean hasReadme) {
        if (archived) return 5;
        double score = 0;
        // Popularity: ~35 pts, log-scaled so 100 stars already counts.
        score += Math.min(25, Math.log10(Math.max(0, stars) + 1) * 6.5);
        score += Math.min(10, Math.log10(Math.max(0, forks) + 1) * 4.0);
        // Activity: 25 pts decaying over ~2 years.
        if (daysSinceLastPush >= 0) {
            if (daysSinceLastPush <= 30) score += 25;
            else if (daysSinceLastPush <= 90) score += 21;
            else if (daysSinceLastPush <= 180) score += 16;
            else if (daysSinceLastPush <= 365) score += 11;
            else if (daysSinceLastPush <= 730) score += 5;
        } else {
            score += 8; // unknown: neutral-low
        }
        // Releases: up to 20 pts.
        if (hasReleases) score += 8;
        score += Math.min(12, Math.max(0, releaseCount) * 1.2);
        // Project hygiene.
        if (hasLicense) score += 6;
        if (hasReadme) score += 6;
        // Issue load relative to popularity: up to -12.
        if (openIssues > 0) {
            double ratio = openIssues / (double) (Math.max(0, stars) + 50);
            score -= Math.min(12, ratio * 20);
        }
        return clamp((int) Math.round(score), 0, 100);
    }

    /** Shorter overload when only the basic signals are known. */
    public static int stabilityScore(long stars, long openIssues,
                                     int daysSinceLastPush, boolean hasReleases,
                                     boolean archived) {
        return stabilityScore(stars, 0, openIssues, daysSinceLastPush,
                hasReleases, hasReleases ? 3 : 0, archived, false, false);
    }

    /**
     * 0..100 translation score. Persian support is weighted most (this app's
     * audience), then total language count, i18n resources and a localized
     * readme/description.
     */
    public static int translationScore(boolean hasPersian, int languageCount,
                                       boolean hasI18nResources,
                                       boolean hasLocalizedReadme) {
        double score = 0;
        if (hasPersian) score += 45;
        score += Math.min(30, Math.max(0, languageCount) * 3.0);
        if (hasI18nResources) score += 15;
        if (hasLocalizedReadme) score += 10;
        return clamp((int) Math.round(score), 0, 100);
    }

    /**
     * Translation score from a list of language codes/names, e.g.
     * ["en", "fa", "de"] or ["English", "Persian"]. Persian ("fa", "fa-IR",
     * "persian", "farsi", "فارسی") is detected automatically.
     */
    public static int translationScore(List<String> languages) {
        if (languages == null || languages.isEmpty()) return 0;
        Set<String> unique = new LinkedHashSet<String>();
        boolean persian = false;
        for (String lang : languages) {
            if (lang == null) continue;
            String l = lang.trim().toLowerCase(Locale.US);
            if (l.length() == 0) continue;
            unique.add(l);
            if (l.equals("fa") || l.startsWith("fa-") || l.startsWith("fa_")
                    || l.contains("persian") || l.contains("farsi")
                    || l.contains("فارسی")) {
                persian = true;
            }
        }
        return translationScore(persian, unique.size(), unique.size() > 1, false);
    }

    /** Label for a 0..100 score: Excellent / Good / Fair / Weak (fa/en). */
    public static String scoreLabel(int score, boolean persian) {
        if (score >= 80) return persian ? "عالی" : "Excellent";
        if (score >= 60) return persian ? "خوب" : "Good";
        if (score >= 40) return persian ? "متوسط" : "Fair";
        if (score >= 20) return persian ? "ضعیف" : "Weak";
        return persian ? "خیلی ضعیف" : "Very weak";
    }

    // =====================================================================
    // Small shared helpers
    // =====================================================================

    static int clamp(int value, int min, int max) {
        return value < min ? min : (value > max ? max : value);
    }

    private static boolean containsAny(String haystack, String... needles) {
        for (String needle : needles) if (haystack.contains(needle)) return true;
        return false;
    }

    private static String joinLower(List<String> parts) {
        StringBuilder sb = new StringBuilder();
        for (String p : parts) {
            if (p != null) sb.append(p.toLowerCase(Locale.US)).append('\n');
            if (sb.length() > 2 * 1024 * 1024) break;
        }
        return sb.toString();
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) try { in.close(); } catch (Exception ignored) { }
    }

    private static void closeQuietly(OutputStream out) {
        if (out != null) try { out.close(); } catch (Exception ignored) { }
    }
}
