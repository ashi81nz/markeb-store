import com.michael.githubstore.ExtraTools;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

/** v66 regression: scanner must not flag mere string-literal mentions
 *  (its own dictionary) as trackers/behaviour, and must flag real
 *  class-descriptor / method-reference / manifest-permission evidence.
 *  Run by tests/test_security_regressions.py on the JVM. */
public class ScannerEvidenceTest {
    static void check(boolean cond, String name) {
        System.out.println((cond ? "PASS" : "FAIL") + " - " + name);
        if (!cond) System.exit(1);
    }

    /** Build a minimal dex: header + string_ids + type_ids + method_ids. */
    static byte[] dex(List<String> strings, List<String> types,
                      List<String[]> methods) throws Exception {
        // strings: all; types: descriptor strings (must be in strings);
        // methods: {classDescriptor, methodName} (both in strings/types)
        int header = 0x70;
        int stringIdsOff = header;
        int typeIdsOff = stringIdsOff + 4 * strings.size();
        int methodIdsOff = typeIdsOff + 4 * types.size();
        int dataOff = methodIdsOff + 8 * methods.size();
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        int[] stringOffs = new int[strings.size()];
        for (int i = 0; i < strings.size(); i++) {
            stringOffs[i] = dataOff + data.size();
            byte[] b = strings.get(i).getBytes(StandardCharsets.UTF_8);
            int len = strings.get(i).length();
            while (true) { // uleb128
                int cur = len & 0x7F; len >>>= 7;
                if (len == 0) { data.write(cur); break; }
                data.write(cur | 0x80);
            }
            data.write(b); data.write(0);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] hdr = new byte[header];
        hdr[0] = 'd'; hdr[1] = 'e'; hdr[2] = 'x'; hdr[3] = '\n';
        hdr[4] = '0'; hdr[5] = '3'; hdr[6] = '5'; hdr[7] = 0;
        put32(hdr, 0x38, strings.size()); put32(hdr, 0x3C, stringIdsOff);
        put32(hdr, 0x40, types.size());   put32(hdr, 0x44, typeIdsOff);
        put32(hdr, 0x58, methods.size()); put32(hdr, 0x5C, methodIdsOff);
        out.write(hdr);
        for (int o : stringOffs) write32(out, o);
        for (String t : types) write32(out, strings.indexOf(t));
        for (String[] m : methods) {
            write16(out, types.indexOf(m[0])); write16(out, 0);
            write32(out, strings.indexOf(m[1]));
        }
        out.write(data.toByteArray());
        return out.toByteArray();
    }
    static void put32(byte[] d, int off, int v) {
        d[off] = (byte) v; d[off+1] = (byte) (v >> 8);
        d[off+2] = (byte) (v >> 16); d[off+3] = (byte) (v >> 24);
    }
    static void write32(ByteArrayOutputStream o, int v) {
        o.write(v); o.write(v >> 8); o.write(v >> 16); o.write(v >> 24);
    }
    static void write16(ByteArrayOutputStream o, int v) {
        o.write(v); o.write(v >> 8);
    }

    static File apk(byte[] dex) throws Exception {
        File f = File.createTempFile("scan-test", ".apk");
        try (ZipOutputStream z = new ZipOutputStream(new FileOutputStream(f))) {
            z.putNextEntry(new ZipEntry("classes.dex"));
            z.write(dex); z.closeEntry();
            z.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            z.write(new byte[]{1, 2, 3}); z.closeEntry();
        }
        f.deleteOnExit();
        return f;
    }

    public static void main(String[] args) throws Exception {
        // 1) Dictionary-only app (like Markeb Store itself): every tracker
        // fragment + suspicious marker as string literals, no real refs.
        List<String> dict = new ArrayList<>(Arrays.asList(
            "Lcom/example/App;", "Google Analytics", "google/android/gms/analytics",
            "com.google.android.gms.analytics", "firebase/analytics",
            "com.google.firebase.analytics", "com/google/firebase", "com.google.firebase",
            "crashlytics", "com.google.firebase.crashlytics", "admob",
            "com/facebook", "com.facebook", "com/appsflyer", "appsflyer",
            "com/adjust/sdk", "adjust.com", "com/amplitude", "mixpanel", "io/sentry",
            "sentry.io", "com/onesignal", "onesignal", "io/branch", "branch.io",
            "com/segment/analytics", "com/appboy", "appboy", "intercom", "kochava",
            "com/singular/sdk", "appmetrica", "umeng", "bugsnag", "instabug",
            "com/flurry", "tealium", "pendo.io", "com/heapanalytics",
            "com/microsoft/appcenter", "newrelic", "com/datadog", "io/embrace",
            "countly", "matomo", "piwik", "hianalytics", "com/tiktok",
            "com/snapchat/kit", "com/twitter/sdk", "unityads", "ironsource",
            "applovin", "vungle", "chartboost", "inmobi", "mintegral", "pangle",
            "com/yandex/mobile/ads", "com/startapp", "pollfish", "smartlook",
            "com/logrocket", "logrocket",
            "Runtime.exec", "/system/bin/su", "DexClassLoader", "loadLibrary",
            "SEND_SMS", "AccessibilityService", "REQUEST_INSTALL_PACKAGES",
            "http://", "http://schemas.android.com/apk/res/android",
            "http://github.com/", "exec", "start"));
        File dictApk = apk(dex(dict, Arrays.asList("Lcom/example/App;"),
                Collections.emptyList()));
        check(ExtraTools.scanApkTrackers(dictApk).isEmpty(),
                "dictionary strings are not trackers");
        check(ExtraTools.detectTrackers(dict).isEmpty(),
                "detectTrackers ignores dictionary mentions");
        List<String> dictSusp = ExtraTools.suspiciousEvidence(dictApk,
                Arrays.asList("android.permission.REQUEST_INSTALL_PACKAGES",
                              "android.permission.INTERNET"));
        check(dictSusp.equals(Arrays.asList("REQUEST_INSTALL_PACKAGES")),
                "dictionary markers are not behaviour; real permission kept: "
                        + dictSusp);

        // 2) Real tracker class descriptors in the dex type table.
        List<String> real = new ArrayList<>(Arrays.asList(
            "Lcom/example/App;",
            "Lcom/google/firebase/analytics/FirebaseAnalytics;",
            "Lcom/appsflyer/AppsFlyerLib;",
            "Lcom/google/android/gms/ads/MobileAds;"));
        File realApk = apk(dex(real, real, Collections.emptyList()));
        List<String> found = ExtraTools.scanApkTrackers(realApk);
        check(found.contains("Google Firebase Analytics")
                        && found.contains("AppsFlyer")
                        && found.contains("Google AdMob / Ads"),
                "real tracker descriptors flagged: " + found);
        check(ExtraTools.detectTrackers(
                        "Lcom/google/firebase/analytics/FirebaseAnalytics;")
                        .contains("Google Firebase Analytics"),
                "detectTrackers flags descriptor");
        check(ExtraTools.detectTrackers(
                        "com.google.firebase.analytics.FirebaseAnalytics")
                        .contains("Google Firebase Analytics"),
                "detectTrackers flags qualified class name");

        // 3) Real suspicious behaviour: method refs, type refs, permission,
        // cleartext URL, root shell string + exec.
        List<String> evil = new ArrayList<>(Arrays.asList(
            "Ljava/lang/Runtime;", "Ljava/lang/System;",
            "Ldalvik/system/DexClassLoader;",
            "Landroid/accessibilityservice/AccessibilityService;",
            "exec", "loadLibrary", "/system/bin/su",
            "http://evil.example.net/payload"));
        List<String[]> methods = Arrays.asList(
            new String[]{"Ljava/lang/Runtime;", "exec"},
            new String[]{"Ljava/lang/System;", "loadLibrary"});
        File evilApk = apk(dex(evil,
                Arrays.asList("Ljava/lang/Runtime;", "Ljava/lang/System;",
                        "Ldalvik/system/DexClassLoader;",
                        "Landroid/accessibilityservice/AccessibilityService;"),
                methods));
        List<String> susp = ExtraTools.suspiciousEvidence(evilApk,
                Arrays.asList("android.permission.SEND_SMS"));
        for (String want : new String[]{"Runtime.exec", "/system/bin/su",
                "DexClassLoader", "loadLibrary", "SEND_SMS",
                "AccessibilityService", "http://"})
            check(susp.contains(want), "real evidence flagged: " + want
                    + " in " + susp);
        System.out.println("ALL SCANNER EVIDENCE TESTS PASS");
    }
}
