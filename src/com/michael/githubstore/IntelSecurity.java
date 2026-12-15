package com.michael.githubstore;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.ComponentInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * IntelSecurity — APK trust / security intelligence helpers (ideas 21-30,
 * 33, 37-39, 47, 85, 93, 97, 98, 99).
 *
 * Framework-only (no AndroidX), minSdk 21. Defensive throughout: null /
 * unreadable input never throws; Strings return a short explanatory text
 * (or "" where documented), lists are never null, scores are clamped.
 *
 * Safety: this class NEVER executes, loads or installs APK code. It only
 * reads PackageManager archive metadata and zip entry names/CRCs/sizes,
 * bounded to {@link #MAX_ENTRIES} entries per scan. Nothing is logged.
 *
 * Reuse: hashing, signer fingerprint, tracker scanning, byte formatting and
 * free-space checks are delegated to {@link ExtraTools} — not duplicated.
 *
 * Threading: inspectApk / sbom* / apkContentDiff do file IO (and the SBOM
 * tracker scan reads dex strings) — call them off the UI thread.
 */
public final class IntelSecurity {

    private IntelSecurity() { }

    /** Hard cap on zip entries scanned per file (zip-bomb / huge APK guard). */
    public static final int MAX_ENTRIES = 20000;
    /** Cap on individual change lines printed by diff reports. */
    private static final int MAX_REPORT_LINES = 30;

    // =====================================================================
    // ApkInfo
    // =====================================================================

    /**
     * Parsed facts about an APK file. Strings are "" and lists empty, never
     * null. Numbers are -1 when unknown. {@code signerSha256} is the colon-hex
     * SHA-256 certificate fingerprint (same format as
     * {@link ExtraTools#signatureFingerprint}); {@code fileSha256} is plain
     * lowercase hex of the whole file.
     */
    public static class ApkInfo {
        public String packageName = "";
        public String appLabel = "";
        public String versionName = "";
        public long versionCode = -1;
        public int minSdk = -1;
        public int targetSdk = -1;
        public List<String> permissions = new ArrayList<String>();
        public String signerSha256 = "";
        public String fileSha256 = "";
        public long size = -1;
        /** ABIs with native libs inside, e.g. ["arm64-v8a"]; empty = pure Java/Kotlin. */
        public List<String> nativeAbis = new ArrayList<String>();
        /** Native library file names (lib/<abi>/<name>.so -> <name>.so), de-duplicated. */
        public List<String> nativeLibs = new ArrayList<String>();
        public int dexCount = 0;
        /** Best-effort count of exported activities/services/receivers/providers. */
        public int exportedCount = 0;
        public boolean debuggable = false;
        public boolean testOnly = false;
        /** True when the file is a split bundle (.apks/.xapk/.apkm style). */
        public boolean splitBundle = false;
        /** .apk part names inside a split bundle; empty for a plain APK. */
        public List<String> splitParts = new ArrayList<String>();
        /** Zip entries seen (capped at MAX_ENTRIES). */
        public int entryCount = 0;

        @Override public String toString() {
            StringBuilder sb = new StringBuilder();
            if (appLabel.length() > 0) sb.append(appLabel).append('\n');
            sb.append(packageName);
            if (versionName.length() > 0) sb.append("  v").append(versionName);
            if (versionCode >= 0) sb.append(" (").append(versionCode).append(')');
            if (minSdk > 0) sb.append("\nminSdk ").append(minSdk);
            if (targetSdk > 0) sb.append("  targetSdk ").append(targetSdk);
            if (size >= 0) sb.append('\n').append(ExtraTools.formatBytes(size));
            sb.append('\n').append(permissions.size()).append(" permission(s)");
            if (!nativeAbis.isEmpty()) sb.append("\nABI: ").append(join(nativeAbis, ", "));
            return sb.toString();
        }
    }

    // =====================================================================
    // Inspection
    // =====================================================================

    /**
     * Inspect an APK file without installing or executing it. Returns null
     * only when the file is missing / not a readable APK archive at all;
     * partial facts are returned whenever they can be read. Off UI thread.
     */
    public static ApkInfo inspectApk(Context context, File file) {
        if (context == null || file == null || !file.isFile()) return null;
        PackageManager pm;
        try {
            pm = context.getPackageManager();
        } catch (Exception e) {
            return null;
        }
        if (pm == null) return null;

        int flags = PackageManager.GET_PERMISSIONS
                | PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS;
        // GET_SIGNING_CERTIFICATES is API 28+; older devices use GET_SIGNATURES.
        flags |= Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;

        PackageInfo pi = null;
        try {
            pi = pm.getPackageArchiveInfo(file.getAbsolutePath(), flags);
        } catch (Exception ignored) { }
        if (pi == null) {
            // Some archives choke on the full flag set; retry minimal.
            try {
                pi = pm.getPackageArchiveInfo(file.getAbsolutePath(),
                        PackageManager.GET_PERMISSIONS);
            } catch (Exception ignored) { }
        }
        if (pi == null) return null;

        ApkInfo info = new ApkInfo();
        info.packageName = pi.packageName == null ? "" : pi.packageName;
        info.versionName = pi.versionName == null ? "" : pi.versionName;
        try {
            info.versionCode = Build.VERSION.SDK_INT >= 28
                    ? pi.getLongVersionCode() : pi.versionCode;
        } catch (Exception e) {
            info.versionCode = pi.versionCode;
        }
        info.size = file.length();
        if (pi.requestedPermissions != null) {
            for (String p : pi.requestedPermissions) {
                if (p != null && !info.permissions.contains(p)) info.permissions.add(p);
            }
        }
        ApplicationInfo ai = pi.applicationInfo;
        if (ai != null) {
            info.targetSdk = ai.targetSdkVersion;
            if (Build.VERSION.SDK_INT >= 24) {
                try { info.minSdk = ai.minSdkVersion; } catch (Exception ignored) { }
            }
            info.debuggable = (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            info.testOnly = (ai.flags & ApplicationInfo.FLAG_TEST_ONLY) != 0;
            try {
                ai.sourceDir = file.getAbsolutePath();
                ai.publicSourceDir = file.getAbsolutePath();
                CharSequence label = pm.getApplicationLabel(ai);
                if (label != null) info.appLabel = label.toString();
            } catch (Exception ignored) { }
        }
        info.exportedCount = countExported(pi.activities)
                + countExported(pi.services)
                + countExported(pi.receivers)
                + countExported(pi.providers);

        // Signer + file hash via ExtraTools (no duplicated crypto here).
        info.signerSha256 = ExtraTools.signatureFingerprint(pm, file);
        info.fileSha256 = ExtraTools.sha256(file);

        scanZipStructure(file, info);
        return info;
    }

    private static int countExported(ComponentInfo[] components) {
        if (components == null) return 0;
        int n = 0;
        for (ComponentInfo c : components) {
            try {
                if (c != null && c.exported) n++;
            } catch (Exception ignored) { }
        }
        return n;
    }

    /** Bounded zip walk: native ABIs/libs, dex count, split parts. Names only. */
    private static void scanZipStructure(File file, ApkInfo info) {
        ZipFile zip = null;
        try {
            zip = new ZipFile(file);
            Set<String> abis = new LinkedHashSet<String>();
            Set<String> libs = new LinkedHashSet<String>();
            Enumeration<? extends ZipEntry> en = zip.entries();
            int count = 0;
            while (en.hasMoreElements() && count < MAX_ENTRIES) {
                ZipEntry e = en.nextElement();
                count++;
                String name = e.getName();
                if (name == null || e.isDirectory()) continue;
                String lower = name.toLowerCase(Locale.US);
                if (lower.startsWith("lib/")) {
                    String[] parts = name.split("/");
                    if (parts.length >= 3 && parts[1].length() > 0) {
                        abis.add(parts[1]);
                        if (lower.endsWith(".so")) libs.add(parts[parts.length - 1]);
                    }
                } else if (isDexName(lower)) {
                    info.dexCount++;
                } else if (lower.endsWith(".apk")) {
                    info.splitParts.add(name);
                }
            }
            info.entryCount = count;
            info.nativeAbis = new ArrayList<String>(abis);
            info.nativeLibs = new ArrayList<String>(libs);
            Collections.sort(info.nativeAbis);
            Collections.sort(info.nativeLibs);
            info.splitBundle = info.splitParts.size() >= 2
                    || (info.splitParts.size() == 1 && hasEntry(file, "manifest.json"));
        } catch (Exception ignored) {
            // Partial structure is fine; metadata above still stands.
        } finally {
            closeQuietly(zip);
        }
    }

    private static boolean isDexName(String lowerName) {
        // classes.dex, classes2.dex, ... at archive root only.
        if (lowerName.indexOf('/') >= 0 || !lowerName.endsWith(".dex")) return false;
        if (!lowerName.startsWith("classes")) return false;
        String mid = lowerName.substring("classes".length(), lowerName.length() - 4);
        if (mid.length() == 0) return true;
        for (int i = 0; i < mid.length(); i++) {
            if (!Character.isDigit(mid.charAt(i))) return false;
        }
        return true;
    }

    private static boolean hasEntry(File file, String wanted) {
        ZipFile zip = null;
        try {
            zip = new ZipFile(file);
            Enumeration<? extends ZipEntry> en = zip.entries();
            int count = 0;
            while (en.hasMoreElements() && count < MAX_ENTRIES) {
                ZipEntry e = en.nextElement();
                count++;
                if (e.getName() != null && e.getName().equalsIgnoreCase(wanted)) return true;
            }
        } catch (Exception ignored) { }
        finally { closeQuietly(zip); }
        return false;
    }

    /** Bounded list of zip entry names (for SDK-signature matching). */
    private static List<String> entryNames(File file) {
        List<String> names = new ArrayList<String>();
        if (file == null || !file.isFile()) return names;
        ZipFile zip = null;
        try {
            zip = new ZipFile(file);
            Enumeration<? extends ZipEntry> en = zip.entries();
            int count = 0;
            while (en.hasMoreElements() && count < MAX_ENTRIES) {
                ZipEntry e = en.nextElement();
                count++;
                if (e.getName() != null) names.add(e.getName());
            }
        } catch (Exception ignored) { }
        finally { closeQuietly(zip); }
        return names;
    }

    // =====================================================================
    // SBOM (CycloneDX-like)
    // =====================================================================

    // Small own SDK table: display name -> entry-name substrings. Tracker /
    // analytics SDKs come from ExtraTools.scanApkTrackers (dex-aware); this
    // table only covers well-known frameworks visible from entry names.
    private static final String[][] SDK_SIGNATURES = {
        {"Flutter", "libflutter.so", "flutter_assets/"},
        {"React Native", "libreactnative", "libhermes.so", "index.android.bundle"},
        {"Unity", "libunity.so", "assets/bin/data/"},
        {"Kotlin", "kotlin/", "kotlinx/", "meta-inf/kotlin"},
        {"Jetpack Compose", "androidx/compose", "compose/"},
        {"AndroidX", "androidx/", "meta-inf/androidx"},
        {"OkHttp / Okio", "okhttp3/", "okio/"},
        {"Retrofit", "retrofit2/"},
        {"ExoPlayer / Media3", "exoplayer", "media3"},
        {"Glide", "com/bumptech/glide"},
        {"Coil", "coil/"},
        {"Room", "androidx/room"},
        {"WorkManager", "androidx/work"},
        {"gRPC", "io/grpc"},
        {"Protobuf", "com/google/protobuf"},
        {"SQLite (native)", "libsqlite"},
        {"OpenSSL / BoringSSL", "libssl.so", "libcrypto.so"},
        {"FFmpeg", "libffmpeg", "libavcodec"},
        {"VLC", "libvlc"},
        {"WebRTC", "libjingle_peerconnection", "org/webrtc"},
        {"TensorFlow Lite", "libtensorflowlite", "tensorflow/lite"},
        {"ONNX Runtime", "libonnxruntime"},
        {"SQLCipher", "libsqlcipher"},
        {"Realm", "librealm"},
        {"MMKV", "libmmkv"},
    };

    /** Framework SDKs detectable from zip entry names alone. Never null. */
    public static List<String> detectSdks(File apk) {
        List<String> found = new ArrayList<String>();
        List<String> names = entryNames(apk);
        if (names.isEmpty()) return found;
        StringBuilder joined = new StringBuilder();
        for (String n : names) {
            joined.append(n.toLowerCase(Locale.US)).append('\n');
            if (joined.length() > 2 * 1024 * 1024) break;
        }
        String haystack = joined.toString();
        for (String[] sig : SDK_SIGNATURES) {
            for (int i = 1; i < sig.length; i++) {
                if (haystack.contains(sig[i])) { found.add(sig[0]); break; }
            }
        }
        return found;
    }

    /**
     * CycloneDX-like SBOM JSON for an APK: the app component, detected
     * native libraries, framework SDKs, tracker SDKs (via ExtraTools) and
     * requested permissions as properties. Component versions are honestly
     * reported as unknown — they cannot be read from an APK reliably.
     * Returns "" when the file cannot be inspected. Off UI thread.
     */
    public static String sbomJson(Context context, File file) {
        ApkInfo info = inspectApk(context, file);
        if (info == null) return "";
        List<String> trackers = ExtraTools.scanApkTrackers(file);
        List<String> sdks = detectSdks(file);

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"bomFormat\": \"CycloneDX\",\n");
        sb.append("  \"specVersion\": \"1.5\",\n");
        sb.append("  \"version\": 1,\n");
        sb.append("  \"metadata\": {\n");
        sb.append("    \"tools\": [{\"vendor\": \"Markeb Store\", \"name\": \"IntelSecurity\"}],\n");
        sb.append("    \"component\": {");
        sb.append("\"type\": \"application\"");
        sb.append(", \"name\": ").append(jsonStr(info.appLabel.length() > 0
                ? info.appLabel : info.packageName));
        if (info.versionName.length() > 0) {
            sb.append(", \"version\": ").append(jsonStr(info.versionName));
        }
        sb.append(", \"properties\": [");
        sb.append(prop("packageName", info.packageName));
        sb.append(", ").append(prop("versionCode", String.valueOf(info.versionCode)));
        sb.append(", ").append(prop("minSdk", String.valueOf(info.minSdk)));
        sb.append(", ").append(prop("targetSdk", String.valueOf(info.targetSdk)));
        sb.append(", ").append(prop("signerSha256", info.signerSha256));
        sb.append(", ").append(prop("fileSha256", info.fileSha256));
        sb.append(", ").append(prop("sizeBytes", String.valueOf(info.size)));
        sb.append(", ").append(prop("nativeAbis", join(info.nativeAbis, ",")));
        sb.append(", ").append(prop("dexCount", String.valueOf(info.dexCount)));
        sb.append(", ").append(prop("exportedComponents",
                String.valueOf(info.exportedCount)));
        sb.append(", ").append(prop("debuggable", String.valueOf(info.debuggable)));
        sb.append("]}\n  },\n");

        sb.append("  \"components\": [");
        boolean first = true;
        for (String lib : info.nativeLibs) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\n    {\"type\": \"library\", \"name\": ").append(jsonStr(lib));
            sb.append(", \"properties\": [")
              .append(prop("evidence", "native library in APK"))
              .append(", ").append(prop("version", "unknown")).append("]}");
        }
        for (String sdk : sdks) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\n    {\"type\": \"framework\", \"name\": ").append(jsonStr(sdk));
            sb.append(", \"properties\": [")
              .append(prop("evidence", "entry-name signature"))
              .append(", ").append(prop("version", "unknown")).append("]}");
        }
        for (String tracker : trackers) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\n    {\"type\": \"library\", \"name\": ").append(jsonStr(tracker));
            sb.append(", \"properties\": [")
              .append(prop("evidence", "tracker signature (ExtraTools)"))
              .append(", ").append(prop("category", "tracker/analytics"))
              .append(", ").append(prop("version", "unknown")).append("]}");
        }
        sb.append(first ? "],\n" : "\n  ],\n");

        sb.append("  \"properties\": [");
        sb.append(prop("permissionCount", String.valueOf(info.permissions.size())));
        for (String p : info.permissions) {
            sb.append(", ").append(prop("permission", p));
        }
        sb.append(", ").append(prop("note",
                "Generated from static APK inspection only; component versions "
                        + "are unknown and absence of a component is not proof "
                        + "it is not bundled/obfuscated."));
        sb.append("]\n}");
        return sb.toString();
    }

    /** Human-readable SBOM summary (fa/en). Off UI thread. */
    public static String sbomText(Context context, File file, boolean fa) {
        ApkInfo info = inspectApk(context, file);
        if (info == null) {
            return fa ? "فایل APK قابل بررسی نیست." : "APK could not be inspected.";
        }
        List<String> trackers = ExtraTools.scanApkTrackers(file);
        List<String> sdks = detectSdks(file);
        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "فهرست اجزای نرم‌افزار (SBOM)" : "Software bill of materials (SBOM)");
        sb.append("\n").append(info.appLabel.length() > 0 ? info.appLabel : info.packageName);
        if (info.versionName.length() > 0) sb.append("  v").append(info.versionName);
        sb.append("\n").append(info.packageName);
        sb.append(fa ? "\nحجم: " : "\nSize: ").append(ExtraTools.formatBytes(info.size));
        if (!info.nativeAbis.isEmpty()) {
            sb.append(fa ? "\nمعماری‌ها: " : "\nABIs: ").append(join(info.nativeAbis, ", "));
        }
        sb.append(fa ? "\nکتابخانه‌های بومی (" : "\nNative libraries (")
          .append(info.nativeLibs.size()).append("):");
        appendBullets(sb, info.nativeLibs, fa ? "هیچ‌کدام" : "none");
        sb.append(fa ? "\nچارچوب‌ها و SDKها (" : "\nFrameworks / SDKs (")
          .append(sdks.size()).append("):");
        appendBullets(sb, sdks, fa ? "تشخیص داده نشد" : "none detected");
        sb.append(fa ? "\nردیاب‌ها و تبلیغات (" : "\nTrackers / ads (")
          .append(trackers.size()).append("):");
        appendBullets(sb, trackers, fa ? "تشخیص داده نشد" : "none detected");
        sb.append(fa ? "\nدسترسی‌ها (" : "\nPermissions (")
          .append(info.permissions.size()).append("):");
        appendBullets(sb, shortPerms(info.permissions), fa ? "هیچ‌کدام" : "none");
        sb.append(fa
                ? "\nتوجه: نسخه‌ی اجزا از داخل APK به‌طور مطمئن خوانده نمی‌شود؛ "
                  + "نبودن یک جزء در فهرست یعنی «تشخیص داده نشد»، نه اینکه حتماً وجود ندارد."
                : "\nNote: component versions cannot be read reliably from an APK; "
                  + "a missing component means \"not detected\", not \"definitely absent\".");
        return sb.toString();
    }

    // =====================================================================
    // Permission anomalies vs declared purpose
    // =====================================================================

    // Sensitive permission (short name) -> purpose categories that plausibly
    // need it. Anything outside those categories is flagged as an anomaly.
    private static final String[][] SENSITIVE_PERMS = {
        {"CAMERA", "camera", "photo", "video", "chat", "qr", "scanner", "social"},
        {"RECORD_AUDIO", "music", "voice", "chat", "video", "recorder", "call"},
        {"ACCESS_FINE_LOCATION", "maps", "weather", "fitness", "delivery", "social", "camera"},
        {"ACCESS_COARSE_LOCATION", "maps", "weather", "fitness", "delivery", "social"},
        {"READ_CONTACTS", "chat", "social", "call", "backup"},
        {"WRITE_CONTACTS", "chat", "social", "call", "backup"},
        {"READ_SMS", "chat", "sms", "backup", "security"},
        {"SEND_SMS", "sms", "chat"},
        {"READ_CALL_LOG", "call", "backup"},
        {"CALL_PHONE", "call", "chat"},
        {"READ_PHONE_STATE", "call", "security", "vpn"},
        {"READ_EXTERNAL_STORAGE", "files", "photo", "music", "video", "backup", "editor"},
        {"WRITE_EXTERNAL_STORAGE", "files", "photo", "music", "video", "backup", "editor"},
        {"MANAGE_EXTERNAL_STORAGE", "files", "backup"},
        {"READ_MEDIA_IMAGES", "photo", "editor", "social", "chat"},
        {"READ_MEDIA_VIDEO", "video", "editor", "social", "chat"},
        {"READ_MEDIA_AUDIO", "music", "editor"},
        {"BODY_SENSORS", "fitness", "health"},
        {"ACTIVITY_RECOGNITION", "fitness", "health"},
        {"BLUETOOTH_CONNECT", "fitness", "health", "music", "files", "iot"},
        {"NEARBY_WIFI_DEVICES", "iot", "files", "vpn"},
        {"SYSTEM_ALERT_WINDOW", "browser", "chat", "security", "recorder"},
        {"REQUEST_INSTALL_PACKAGES", "store", "files", "security"},
        {"BIND_ACCESSIBILITY_SERVICE", "security", "automation"},
        {"QUERY_ALL_PACKAGES", "store", "security", "files"},
        {"GET_ACCOUNTS", "chat", "social", "backup"},
        {"USE_BIOMETRIC", "security", "finance", "chat"},
        {"POST_NOTIFICATIONS", "chat", "social", "music", "weather", "news", "store"},
    };

    // Purpose category -> keywords (en + fa) matched in the declared purpose.
    private static final String[][] PURPOSE_KEYWORDS = {
        {"calculator", "calculator", "ماشین حساب", "ماشین‌حساب"},
        {"flashlight", "flashlight", "torch", "چراغ قوه", "چراغ‌قوه"},
        {"music", "music", "player", "audio", "موسیقی", "آهنگ", "پخش‌کننده", "پخش کننده"},
        {"camera", "camera", "دوربین"},
        {"photo", "photo", "gallery", "عکس", "گالری"},
        {"video", "video", "ویدیو", "فیلم"},
        {"chat", "chat", "messenger", "message", "پیام‌رسان", "پیام رسان", "چت"},
        {"sms", "sms", "پیامک"},
        {"call", "call", "dialer", "phone", "تماس", "تلفن"},
        {"browser", "browser", "مرورگر"},
        {"files", "file manager", "files", "فایل"},
        {"game", "game", "بازی"},
        {"vpn", "vpn", "proxy", "فیلترشکن", "پروکسی"},
        {"notes", "notes", "note", "یادداشت"},
        {"weather", "weather", "آب‌وهوا", "آب و هوا", "هواشناسی"},
        {"wallpaper", "wallpaper", "پس‌زمینه", "والپیپر"},
        {"keyboard", "keyboard", "کیبورد"},
        {"maps", "map", "navigation", "نقشه", "مسیریاب"},
        {"fitness", "fitness", "sport", "step", "ورزش", "قدم"},
        {"health", "health", "سلامت"},
        {"finance", "bank", "wallet", "finance", "بانک", "کیف پول"},
        {"store", "store", "app store", "فروشگاه"},
        {"security", "security", "antivirus", "امنیت", "آنتی‌ویروس"},
        {"backup", "backup", "پشتیبان"},
        {"editor", "editor", "edit", "ویرایش"},
        {"recorder", "recorder", "record", "ضبط"},
        {"voice", "voice", "صدا"},
        {"qr", "qr", "barcode", "بارکد"},
        {"scanner", "scanner", "scan", "اسکنر"},
        {"social", "social", "شبکه اجتماعی"},
        {"news", "news", "خبر"},
        {"delivery", "delivery", "تحویل"},
        {"iot", "iot", "smart home", "خانه هوشمند"},
        {"automation", "automation", "اتوماسیون"},
    };

    /** True when a permission is in the sensitive set above. */
    public static boolean isSensitivePermission(String permission) {
        return sensitiveRow(permission) != null;
    }

    /** Sensitive permissions requested by this APK (full names). Never null. */
    public static List<String> sensitivePermissions(ApkInfo info) {
        List<String> out = new ArrayList<String>();
        if (info == null || info.permissions == null) return out;
        for (String p : info.permissions) {
            if (p != null && isSensitivePermission(p)) out.add(p);
        }
        return out;
    }

    private static String[] sensitiveRow(String permission) {
        if (permission == null) return null;
        String shortName = shortPerm(permission);
        for (String[] row : SENSITIVE_PERMS) {
            if (row[0].equals(shortName)) return row;
        }
        return null;
    }

    private static Set<String> purposeCategories(String declaredPurpose) {
        Set<String> cats = new HashSet<String>();
        if (declaredPurpose == null) return cats;
        String lower = declaredPurpose.toLowerCase(Locale.US);
        for (String[] row : PURPOSE_KEYWORDS) {
            for (int i = 1; i < row.length; i++) {
                if (lower.contains(row[i])) { cats.add(row[0]); break; }
            }
        }
        return cats;
    }

    /**
     * Flag sensitive permissions that do not fit the declared purpose
     * (e.g. a calculator asking for contacts/location). When the purpose is
     * empty/unknown, sensitive permissions are listed without an anomaly
     * verdict. This is a heuristic prompt to look closer, not proof of abuse.
     */
    public static String permissionAnomalies(ApkInfo info, String declaredPurpose,
                                             boolean fa) {
        if (info == null) {
            return fa ? "اطلاعات برنامه در دسترس نیست." : "No app info available.";
        }
        List<String> sensitive = sensitivePermissions(info);
        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "بررسی تناسب دسترسی‌ها با کاربرد برنامه"
                     : "Permission vs declared-purpose check");
        if (declaredPurpose != null && declaredPurpose.trim().length() > 0) {
            sb.append(fa ? "\nکاربرد اعلام‌شده: " : "\nDeclared purpose: ")
              .append(declaredPurpose.trim());
        }
        if (sensitive.isEmpty()) {
            sb.append(fa ? "\nدسترسی حساسی درخواست نشده است. ✅"
                         : "\nNo sensitive permissions requested. ✅");
            return sb.toString();
        }
        Set<String> cats = purposeCategories(declaredPurpose);
        if (cats.isEmpty()) {
            sb.append(fa ? "\nکاربرد برنامه مشخص نیست؛ دسترسی‌های حساس:"
                         : "\nPurpose unknown; sensitive permissions requested:");
            appendBullets(sb, shortPerms(sensitive), "");
            sb.append(fa ? "\nبدون دانستن کاربرد برنامه نمی‌شود گفت این‌ها نابجا هستند یا نه."
                         : "\nWithout a known purpose these cannot be judged as anomalies.");
            return sb.toString();
        }
        List<String> anomalies = new ArrayList<String>();
        List<String> plausible = new ArrayList<String>();
        for (String p : sensitive) {
            String[] row = sensitiveRow(p);
            boolean fits = false;
            if (row != null) {
                for (int i = 1; i < row.length && !fits; i++) {
                    if (cats.contains(row[i])) fits = true;
                }
            }
            (fits ? plausible : anomalies).add(shortPerm(p));
        }
        if (anomalies.isEmpty()) {
            sb.append(fa ? "\nهمه‌ی دسترسی‌های حساس با کاربرد اعلام‌شده جور درمی‌آیند. ✅"
                         : "\nAll sensitive permissions fit the declared purpose. ✅");
        } else {
            sb.append(fa ? "\n⚠ دسترسی‌هایی که با این کاربرد جور نیستند:"
                         : "\n⚠ Permissions that do not fit this purpose:");
            appendBullets(sb, anomalies, "");
            sb.append(fa
                    ? "\nاین یک هشدار اکتشافی است، نه اثبات سوءاستفاده؛ ممکن است برنامه دلیل موجهی داشته باشد."
                    : "\nThis is a heuristic flag, not proof of abuse; the app may have a valid reason.");
        }
        if (!plausible.isEmpty()) {
            sb.append(fa ? "\nدسترسی‌های حساسِ متناسب:" : "\nSensitive but plausible:");
            appendBullets(sb, plausible, "");
        }
        return sb.toString();
    }

    // =====================================================================
    // Security diff between two versions
    // =====================================================================

    /** Human diff of two APK versions: permissions, signer, SDK, size, dex/native. */
    public static String securityDiff(ApkInfo oldI, ApkInfo newI, boolean fa) {
        if (oldI == null || newI == null) {
            return fa ? "برای مقایسه، اطلاعات هر دو نسخه لازم است."
                      : "Both versions are needed for a comparison.";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "تفاوت امنیتی دو نسخه" : "Security diff between versions");
        sb.append("\n").append(label(oldI)).append("  →  ").append(label(newI));

        if (!oldI.packageName.equals(newI.packageName)
                && oldI.packageName.length() > 0 && newI.packageName.length() > 0) {
            sb.append(fa ? "\n⚠ نام پکیج عوض شده: " : "\n⚠ Package name changed: ")
              .append(oldI.packageName).append(" → ").append(newI.packageName);
        }
        boolean signerKnown = oldI.signerSha256.length() > 0
                && newI.signerSha256.length() > 0;
        if (signerKnown) {
            boolean same = normalizeHash(oldI.signerSha256)
                    .equals(normalizeHash(newI.signerSha256));
            sb.append(same
                    ? (fa ? "\nامضاکننده: همان قبلی ✅" : "\nSigner: unchanged ✅")
                    : (fa ? "\n⚠ امضاکننده عوض شده است! اندروید این را به‌عنوان به‌روزرسانی نصب نمی‌کند و ممکن است برنامه‌ی دیگری باشد."
                          : "\n⚠ Signer changed! Android will not install this as an update; it may be a different app."));
        } else {
            sb.append(fa ? "\nامضاکننده: نامشخص (قابل مقایسه نیست)"
                         : "\nSigner: unknown (cannot compare)");
        }

        Set<String> oldPerms = new HashSet<String>(safeList(oldI.permissions));
        Set<String> newPerms = new HashSet<String>(safeList(newI.permissions));
        List<String> added = new ArrayList<String>();
        List<String> removed = new ArrayList<String>();
        for (String p : newPerms) if (!oldPerms.contains(p)) added.add(p);
        for (String p : oldPerms) if (!newPerms.contains(p)) removed.add(p);
        Collections.sort(added);
        Collections.sort(removed);
        sb.append(fa ? "\nدسترسی‌های اضافه‌شده (" : "\nPermissions added (")
          .append(added.size()).append("):");
        appendBullets(sb, markSensitive(shortPerms(added), fa),
                fa ? "هیچ‌کدام" : "none");
        sb.append(fa ? "\nدسترسی‌های حذف‌شده (" : "\nPermissions removed (")
          .append(removed.size()).append("):");
        appendBullets(sb, shortPerms(removed), fa ? "هیچ‌کدام" : "none");

        if (oldI.minSdk > 0 && newI.minSdk > 0 && oldI.minSdk != newI.minSdk) {
            sb.append(fa ? "\nminSdk: " : "\nminSdk: ")
              .append(oldI.minSdk).append(" → ").append(newI.minSdk);
            if (newI.minSdk > Build.VERSION.SDK_INT) {
                sb.append(fa ? " ⚠ بالاتر از اندروید این گوشی است"
                             : " ⚠ above this device's Android");
            }
        }
        if (oldI.targetSdk > 0 && newI.targetSdk > 0 && oldI.targetSdk != newI.targetSdk) {
            sb.append("\ntargetSdk: ").append(oldI.targetSdk)
              .append(" → ").append(newI.targetSdk);
            if (newI.targetSdk < oldI.targetSdk) {
                sb.append(fa ? " ⚠ پایین آمده (قوانین امنیتی قدیمی‌تر)"
                             : " ⚠ lowered (older security rules)");
            }
        }
        if (oldI.size > 0 && newI.size >= 0) {
            long delta = newI.size - oldI.size;
            double pct = delta * 100.0 / oldI.size;
            sb.append(fa ? "\nحجم: " : "\nSize: ")
              .append(ExtraTools.formatBytes(oldI.size)).append(" → ")
              .append(ExtraTools.formatBytes(newI.size))
              .append(String.format(Locale.US, " (%+.1f%%)", pct));
        }
        if (oldI.dexCount != newI.dexCount) {
            sb.append(fa ? "\nفایل‌های dex: " : "\nDex files: ")
              .append(oldI.dexCount).append(" → ").append(newI.dexCount);
        }
        Set<String> oldAbis = new HashSet<String>(safeList(oldI.nativeAbis));
        Set<String> newAbis = new HashSet<String>(safeList(newI.nativeAbis));
        if (!oldAbis.equals(newAbis)) {
            sb.append(fa ? "\nمعماری‌های بومی: " : "\nNative ABIs: ")
              .append(oldAbis.isEmpty() ? "—" : join(new ArrayList<String>(oldAbis), ", "))
              .append(" → ")
              .append(newAbis.isEmpty() ? "—" : join(new ArrayList<String>(newAbis), ", "));
        }
        Set<String> oldLibs = new HashSet<String>(safeList(oldI.nativeLibs));
        Set<String> newLibs = new HashSet<String>(safeList(newI.nativeLibs));
        List<String> libsAdded = new ArrayList<String>();
        List<String> libsRemoved = new ArrayList<String>();
        for (String l : newLibs) if (!oldLibs.contains(l)) libsAdded.add(l);
        for (String l : oldLibs) if (!newLibs.contains(l)) libsRemoved.add(l);
        if (!libsAdded.isEmpty() || !libsRemoved.isEmpty()) {
            Collections.sort(libsAdded);
            Collections.sort(libsRemoved);
            sb.append(fa ? "\nکتابخانه‌های بومی اضافه: " : "\nNative libs added: ")
              .append(libsAdded.isEmpty() ? "—" : join(libsAdded, ", "));
            sb.append(fa ? "\nکتابخانه‌های بومی حذف: " : "\nNative libs removed: ")
              .append(libsRemoved.isEmpty() ? "—" : join(libsRemoved, ", "));
        }
        if (oldI.exportedCount != newI.exportedCount) {
            sb.append(fa ? "\nاجزای exported: " : "\nExported components: ")
              .append(oldI.exportedCount).append(" → ").append(newI.exportedCount);
            if (newI.exportedCount > oldI.exportedCount) {
                sb.append(fa ? " (سطح حمله‌ی بزرگ‌تر)" : " (larger attack surface)");
            }
        }
        if (!oldI.debuggable && newI.debuggable) {
            sb.append(fa ? "\n⚠ نسخه‌ی جدید debuggable است!"
                         : "\n⚠ New version is debuggable!");
        }
        if (!oldI.testOnly && newI.testOnly) {
            sb.append(fa ? "\n⚠ نسخه‌ی جدید test-only است."
                         : "\n⚠ New version is test-only.");
        }
        return sb.toString();
    }

    // =====================================================================
    // APK content diff (zip entries by CRC/size)
    // =====================================================================

    /**
     * Compare two APK files entry by entry (name -> CRC + size). Bounded to
     * MAX_ENTRIES per file; prints a summary plus the largest changes.
     * Entry contents are never extracted or executed. Off UI thread.
     */
    public static String apkContentDiff(File a, File b, boolean fa) {
        Map<String, long[]> mapA = entryMap(a);
        Map<String, long[]> mapB = entryMap(b);
        if (mapA == null || mapB == null) {
            return fa ? "یکی از فایل‌ها خوانا نیست." : "One of the files is unreadable.";
        }
        List<String> added = new ArrayList<String>();
        List<String> removed = new ArrayList<String>();
        List<String[]> changed = new ArrayList<String[]>(); // name, deltaBytes
        for (Map.Entry<String, long[]> e : mapB.entrySet()) {
            long[] old = mapA.get(e.getKey());
            if (old == null) {
                added.add(e.getKey());
            } else if (old[0] != e.getValue()[0] || old[1] != e.getValue()[1]) {
                changed.add(new String[]{e.getKey(),
                        String.valueOf(e.getValue()[1] - old[1])});
            }
        }
        for (String name : mapA.keySet()) {
            if (!mapB.containsKey(name)) removed.add(name);
        }
        Collections.sort(added);
        Collections.sort(removed);
        Collections.sort(changed, new Comparator<String[]>() {
            @Override public int compare(String[] x, String[] y) {
                long dx = Math.abs(parseLong(x[1]));
                long dy = Math.abs(parseLong(y[1]));
                return dx == dy ? x[0].compareTo(y[0]) : (dx > dy ? -1 : 1);
            }
        });

        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "تفاوت محتوای دو فایل APK" : "APK content diff");
        sb.append(fa ? "\nورودی‌ها: " : "\nEntries: ")
          .append(mapA.size()).append(" → ").append(mapB.size());
        sb.append(fa ? "\nاضافه‌شده: " : "\nAdded: ").append(added.size());
        sb.append(fa ? "  •  حذف‌شده: " : "  •  Removed: ").append(removed.size());
        sb.append(fa ? "  •  تغییرکرده: " : "  •  Changed: ").append(changed.size());
        if (added.isEmpty() && removed.isEmpty() && changed.isEmpty()) {
            sb.append(fa ? "\nمحتوای دو فایل یکسان است. ✅"
                         : "\nBoth files have identical contents. ✅");
            return sb.toString();
        }
        appendNamed(sb, fa ? "اضافه‌شده‌ها" : "Added", added, fa);
        appendNamed(sb, fa ? "حذف‌شده‌ها" : "Removed", removed, fa);
        if (!changed.isEmpty()) {
            sb.append(fa ? "\nتغییرکرده‌ها (بزرگ‌ترین تغییر حجم اول):"
                         : "\nChanged (largest size change first):");
            int limit = Math.min(changed.size(), MAX_REPORT_LINES);
            for (int i = 0; i < limit; i++) {
                long delta = parseLong(changed.get(i)[1]);
                sb.append("\n• ").append(changed.get(i)[0])
                  .append(" (").append(delta >= 0 ? "+" : "−")
                  .append(ExtraTools.formatBytes(Math.abs(delta))).append(')');
            }
            if (changed.size() > limit) {
                sb.append(fa ? "\n… و " : "\n… and ")
                  .append(changed.size() - limit)
                  .append(fa ? " مورد دیگر" : " more");
            }
        }
        sb.append(fa ? "\n(مقایسه بر اساس نام، CRC و حجم ورودی‌هاست؛ محتوا اجرا یا استخراج نشده.)"
                     : "\n(Compared by entry name, CRC and size; nothing was extracted or executed.)");
        return sb.toString();
    }

    /** name -> [crc, size]; null when the file is not a readable zip. */
    private static Map<String, long[]> entryMap(File file) {
        if (file == null || !file.isFile()) return null;
        Map<String, long[]> map = new LinkedHashMap<String, long[]>();
        ZipFile zip = null;
        try {
            zip = new ZipFile(file);
            Enumeration<? extends ZipEntry> en = zip.entries();
            int count = 0;
            while (en.hasMoreElements() && count < MAX_ENTRIES) {
                ZipEntry e = en.nextElement();
                count++;
                if (e.getName() == null || e.isDirectory()) continue;
                map.put(e.getName(), new long[]{e.getCrc(), Math.max(0, e.getSize())});
            }
            return map;
        } catch (Exception e) {
            return null;
        } finally {
            closeQuietly(zip);
        }
    }

    // =====================================================================
    // Compatibility report
    // =====================================================================

    /** Will this APK run on this device? ABI, minSdk, free space, splits. */
    public static String compatibilityReport(Context context, ApkInfo info, boolean fa) {
        if (info == null) {
            return fa ? "اطلاعات برنامه در دسترس نیست." : "No app info available.";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "سازگاری با این گوشی" : "Compatibility with this device");
        sb.append("\n").append(Build.MANUFACTURER).append(' ').append(Build.MODEL)
          .append(fa ? " • اندروید " : " • Android ").append(Build.VERSION.RELEASE)
          .append(" (API ").append(Build.VERSION.SDK_INT).append(')');

        boolean ok = true;
        // ABI
        List<String> deviceAbis = Build.SUPPORTED_ABIS == null
                ? new ArrayList<String>()
                : Arrays.asList(Build.SUPPORTED_ABIS);
        if (info.nativeAbis == null || info.nativeAbis.isEmpty()) {
            sb.append(fa ? "\nمعماری: بدون کتابخانه‌ی بومی (روی همه‌ی معماری‌ها کار می‌کند) ✅"
                         : "\nABI: no native code (runs on any architecture) ✅");
        } else {
            String match = null;
            for (String abi : deviceAbis) {
                if (info.nativeAbis.contains(abi)) { match = abi; break; }
            }
            if (match != null) {
                sb.append(fa ? "\nمعماری: " : "\nABI: ").append(match).append(" ✅");
            } else {
                ok = false;
                sb.append(fa ? "\nمعماری: ⚠ فایل برای " : "\nABI: ⚠ built for ")
                  .append(join(info.nativeAbis, ", "))
                  .append(fa ? " است ولی این گوشی " : " but this device is ")
                  .append(join(deviceAbis, ", "))
                  .append(fa ? " است؛ نصب/اجرا ممکن است شکست بخورد."
                             : "; install/run may fail.");
            }
        }
        // minSdk
        if (info.minSdk > 0) {
            if (info.minSdk <= Build.VERSION.SDK_INT) {
                sb.append(fa ? "\nحداقل اندروید: API " : "\nMinimum Android: API ")
                  .append(info.minSdk).append(" ✅");
            } else {
                ok = false;
                sb.append(fa ? "\nحداقل اندروید: API " : "\nMinimum Android: API ")
                  .append(info.minSdk)
                  .append(fa ? " ⚠ بالاتر از اندروید این گوشی (API "
                             : " ⚠ above this device (API ")
                  .append(Build.VERSION.SDK_INT).append(')');
            }
        } else {
            sb.append(fa ? "\nحداقل اندروید: نامشخص" : "\nMinimum Android: unknown");
        }
        if (info.targetSdk > 0) {
            sb.append("\ntargetSdk: API ").append(info.targetSdk);
        }
        // Free space: APK size is a floor; install needs roughly 2-3x.
        long free = ExtraTools.freeStorageBytes(context);
        if (free >= 0 && info.size > 0) {
            long needed = info.size * 3;
            sb.append(fa ? "\nفضای خالی: " : "\nFree space: ")
              .append(ExtraTools.formatBytes(free))
              .append(fa ? " (حجم فایل " : " (file ")
              .append(ExtraTools.formatBytes(info.size)).append(')');
            if (free < needed) {
                ok = false;
                sb.append(fa ? " ⚠ ممکن است برای نصب کافی نباشد"
                             : " ⚠ may not be enough to install");
            } else {
                sb.append(" ✅");
            }
        }
        // Splits
        if (info.splitBundle) {
            sb.append(fa ? "\nبسته‌ی چندبخشی است (" : "\nSplit bundle (")
              .append(info.splitParts.size())
              .append(fa ? " بخش)؛ همه‌ی بخش‌ها باید با هم نصب شوند."
                         : " parts); all parts must be installed together.");
        } else {
            sb.append(fa ? "\nفایل تکی (بدون بخش‌های جداگانه)" : "\nSingle APK (no splits)");
        }
        if (info.debuggable) {
            sb.append(fa ? "\n⚠ نسخه‌ی debuggable است." : "\n⚠ Debuggable build.");
        }
        if (info.testOnly) {
            sb.append(fa ? "\n⚠ نسخه‌ی test-only است؛ نصب عادی ممکن است رد شود."
                         : "\n⚠ Test-only build; normal install may be refused.");
        }
        sb.append(ok
                ? (fa ? "\nنتیجه: به نظر می‌رسد روی این گوشی نصب می‌شود. ✅"
                      : "\nVerdict: looks installable on this device. ✅")
                : (fa ? "\nنتیجه: احتمال مشکل در نصب روی این گوشی وجود دارد. ⚠"
                      : "\nVerdict: likely install problems on this device. ⚠"));
        return sb.toString();
    }

    // =====================================================================
    // Update risk
    // =====================================================================

    /**
     * Risk score 0..100 for replacing {@code installed} with {@code candidate}
     * (0 = routine update, 100 = do not install). Heuristic estimate.
     */
    public static int updateRisk(ApkInfo installed, ApkInfo candidate, boolean fa) {
        if (candidate == null) return 100;
        if (installed == null) {
            // Fresh install: only candidate-intrinsic flags count.
            int risk = 10;
            if (candidate.debuggable) risk += 25;
            if (candidate.testOnly) risk += 15;
            risk += Math.min(30, sensitivePermissions(candidate).size() * 4);
            return clamp(risk, 0, 100);
        }
        int risk = 0;
        boolean signerKnown = installed.signerSha256.length() > 0
                && candidate.signerSha256.length() > 0;
        if (signerKnown && !normalizeHash(installed.signerSha256)
                .equals(normalizeHash(candidate.signerSha256))) {
            risk += 55; // different publisher key: biggest red flag
        } else if (!signerKnown) {
            risk += 10;
        }
        if (!installed.packageName.equals(candidate.packageName)
                && installed.packageName.length() > 0
                && candidate.packageName.length() > 0) {
            risk += 40;
        }
        if (installed.versionCode >= 0 && candidate.versionCode >= 0
                && candidate.versionCode < installed.versionCode) {
            risk += 25; // downgrade
        }
        Set<String> oldPerms = new HashSet<String>(safeList(installed.permissions));
        int newSensitive = 0;
        int newTotal = 0;
        for (String p : safeList(candidate.permissions)) {
            if (!oldPerms.contains(p)) {
                newTotal++;
                if (isSensitivePermission(p)) newSensitive++;
            }
        }
        risk += Math.min(30, newSensitive * 8);
        risk += Math.min(8, Math.max(0, newTotal - newSensitive) * 2);
        if (candidate.debuggable && !installed.debuggable) risk += 20;
        if (candidate.testOnly && !installed.testOnly) risk += 10;
        if (installed.targetSdk > 0 && candidate.targetSdk > 0
                && candidate.targetSdk < installed.targetSdk) {
            risk += 10;
        }
        if (candidate.minSdk > Build.VERSION.SDK_INT) risk += 20;
        if (candidate.nativeAbis != null && !candidate.nativeAbis.isEmpty()
                && Build.SUPPORTED_ABIS != null) {
            boolean any = false;
            for (String abi : Build.SUPPORTED_ABIS) {
                if (candidate.nativeAbis.contains(abi)) { any = true; break; }
            }
            if (!any) risk += 20;
        }
        if (installed.size > 0 && candidate.size > installed.size * 3) risk += 8;
        if (candidate.exportedCount > installed.exportedCount + 5) risk += 5;
        return clamp(risk, 0, 100);
    }

    /** Human reasons behind {@link #updateRisk}. */
    public static String updateRiskReasons(ApkInfo installed, ApkInfo candidate,
                                           boolean fa) {
        int risk = updateRisk(installed, candidate, fa);
        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "ریسک به‌روزرسانی: " : "Update risk: ")
          .append(risk).append("/100 — ").append(riskLabel(risk, fa));
        if (candidate == null) {
            sb.append(fa ? "\nاطلاعات نسخه‌ی جدید در دسترس نیست."
                         : "\nNo info about the new version.");
            return sb.toString();
        }
        List<String> reasons = new ArrayList<String>();
        if (installed == null) {
            reasons.add(fa ? "نصب تازه است (نسخه‌ی قبلی برای مقایسه نیست)."
                           : "Fresh install (no previous version to compare).");
            if (candidate.debuggable) {
                reasons.add(fa ? "⚠ نسخه‌ی debuggable است." : "⚠ Debuggable build.");
            }
            List<String> sens = sensitivePermissions(candidate);
            if (!sens.isEmpty()) {
                reasons.add((fa ? "دسترسی‌های حساس: " : "Sensitive permissions: ")
                        + join(shortPerms(sens), ", "));
            }
        } else {
            boolean signerKnown = installed.signerSha256.length() > 0
                    && candidate.signerSha256.length() > 0;
            if (signerKnown && !normalizeHash(installed.signerSha256)
                    .equals(normalizeHash(candidate.signerSha256))) {
                reasons.add(fa ? "⚠ امضاکننده با نسخه‌ی نصب‌شده فرق دارد؛ ممکن است برنامه‌ی دیگری باشد."
                               : "⚠ Signer differs from the installed app; it may be a different app.");
            } else if (signerKnown) {
                reasons.add(fa ? "امضاکننده همان قبلی است. ✅"
                               : "Same signer as installed. ✅");
            } else {
                reasons.add(fa ? "امضاکننده قابل مقایسه نیست."
                               : "Signer could not be compared.");
            }
            if (installed.versionCode >= 0 && candidate.versionCode >= 0) {
                if (candidate.versionCode < installed.versionCode) {
                    reasons.add(fa ? "⚠ این نسخه قدیمی‌تر از نسخه‌ی نصب‌شده است (downgrade)."
                                   : "⚠ Older than the installed version (downgrade).");
                } else if (candidate.versionCode == installed.versionCode) {
                    reasons.add(fa ? "همان شماره‌ی نسخه‌ی نصب‌شده است."
                                   : "Same version code as installed.");
                }
            }
            Set<String> oldPerms = new HashSet<String>(safeList(installed.permissions));
            List<String> newSensitive = new ArrayList<String>();
            for (String p : safeList(candidate.permissions)) {
                if (!oldPerms.contains(p) && isSensitivePermission(p)) {
                    newSensitive.add(shortPerm(p));
                }
            }
            if (!newSensitive.isEmpty()) {
                reasons.add((fa ? "⚠ دسترسی حساس جدید: " : "⚠ New sensitive permissions: ")
                        + join(newSensitive, ", "));
            }
            if (candidate.debuggable && !installed.debuggable) {
                reasons.add(fa ? "⚠ نسخه‌ی جدید debuggable است."
                               : "⚠ New version is debuggable.");
            }
            if (installed.targetSdk > 0 && candidate.targetSdk > 0
                    && candidate.targetSdk < installed.targetSdk) {
                reasons.add(fa ? "targetSdk پایین آمده است."
                               : "targetSdk was lowered.");
            }
            if (candidate.minSdk > Build.VERSION.SDK_INT) {
                reasons.add(fa ? "⚠ به اندروید جدیدتری از این گوشی نیاز دارد."
                               : "⚠ Needs a newer Android than this device.");
            }
            if (reasons.size() == 1 && signerKnown) {
                reasons.add(fa ? "تغییر نگران‌کننده‌ی دیگری دیده نشد."
                               : "No other concerning changes found.");
            }
        }
        appendBullets(sb, reasons, "");
        sb.append(fa ? "\n(امتیاز برآوردی و اکتشافی است، نه تضمین امنیت.)"
                     : "\n(Heuristic estimate, not a safety guarantee.)");
        return sb.toString();
    }

    private static String riskLabel(int risk, boolean fa) {
        if (risk < 20) return fa ? "کم" : "low";
        if (risk < 45) return fa ? "متوسط" : "medium";
        if (risk < 70) return fa ? "بالا" : "high";
        return fa ? "خیلی بالا" : "very high";
    }

    // =====================================================================
    // Trust components
    // =====================================================================

    /**
     * Sectioned trust estimate for an APK: publisher, file authenticity,
     * dependencies, privacy, compatibility — each 0..100 with reasons.
     * {@code provenanceKnown} = the caller verified the file came from the
     * expected repo/release (e.g. hash matched the release asset).
     * Honestly labelled as an estimate from static signals only.
     */
    public static String trustComponentsApk(ApkInfo info, boolean provenanceKnown,
                                            boolean fa) {
        if (info == null) {
            return fa ? "اطلاعات برنامه در دسترس نیست." : "No app info available.";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "اعتماد به این فایل (برآورد از روی نشانه‌های ایستا)"
                     : "Trust in this file (estimate from static signals)");

        // Publisher
        int publisher = 30;
        List<String> pubReasons = new ArrayList<String>();
        if (info.signerSha256.length() > 0) {
            publisher += 35;
            pubReasons.add(fa ? "امضای دیجیتال دارد: " : "Signed: "
                    + shortenHash(info.signerSha256));
        } else {
            pubReasons.add(fa ? "امضاکننده خوانده نشد" : "Signer could not be read");
        }
        if (provenanceKnown) {
            publisher += 30;
            pubReasons.add(fa ? "منبع فایل (مخزن/ریلیز مورد انتظار) تأیید شده"
                              : "Provenance (expected repo/release) verified");
        } else {
            pubReasons.add(fa ? "منبع فایل تأیید نشده"
                              : "Provenance not verified");
        }
        if (info.debuggable) {
            publisher -= 20;
            pubReasons.add(fa ? "⚠ نسخه‌ی debuggable" : "⚠ Debuggable build");
        }
        if (info.testOnly) {
            publisher -= 10;
            pubReasons.add(fa ? "⚠ نسخه‌ی test-only" : "⚠ Test-only build");
        }
        appendSection(sb, fa ? "ناشر" : "Publisher", publisher, pubReasons, fa);

        // File authenticity
        int authenticity = 20;
        List<String> authReasons = new ArrayList<String>();
        if (info.fileSha256.length() > 0) {
            authenticity += 35;
            authReasons.add("SHA-256: " + shortenHash(info.fileSha256));
        } else {
            authReasons.add(fa ? "هش فایل محاسبه نشد" : "File hash not computed");
        }
        if (provenanceKnown) {
            authenticity += 40;
            authReasons.add(fa ? "با منبع مورد انتظار مطابقت دارد"
                               : "Matches the expected source");
        } else {
            authReasons.add(fa ? "با هیچ منبع شناخته‌شده‌ای مقایسه نشده"
                               : "Not compared against a known source");
        }
        appendSection(sb, fa ? "اصالت فایل" : "File authenticity",
                authenticity, authReasons, fa);

        // Dependencies (from ApkInfo alone: native libs + dex shape only;
        // tracker-level detail lives in the SBOM report).
        int deps = 75;
        List<String> depReasons = new ArrayList<String>();
        depReasons.add((fa ? "کتابخانه‌ی بومی: " : "Native libraries: ")
                + safeList(info.nativeLibs).size()
                + (fa ? " • فایل dex: " : " • dex files: ") + info.dexCount);
        if (safeList(info.nativeLibs).size() > 25) {
            deps -= 15;
            depReasons.add(fa ? "اجزای بومی زیاد (سطح حمله‌ی بزرگ‌تر)"
                              : "Many native components (larger attack surface)");
        }
        depReasons.add(fa ? "برای جزئیات ردیاب‌ها و SDKها گزارش SBOM را ببینید"
                          : "See the SBOM report for tracker/SDK detail");
        appendSection(sb, fa ? "وابستگی‌ها" : "Dependencies", deps, depReasons, fa);

        // Privacy
        List<String> sens = sensitivePermissions(info);
        int privacy = clamp(100 - sens.size() * 11
                - Math.max(0, safeList(info.permissions).size() - sens.size()) * 2,
                0, 100);
        List<String> privReasons = new ArrayList<String>();
        privReasons.add((fa ? "دسترسی‌ها: " : "Permissions: ")
                + safeList(info.permissions).size()
                + (fa ? " (حساس: " : " (sensitive: ") + sens.size() + ")");
        if (!sens.isEmpty()) {
            privReasons.add(join(shortPerms(sens), ", "));
        }
        if (info.exportedCount > 10) {
            privacy -= 8;
            privReasons.add((fa ? "اجزای exported زیاد: " : "Many exported components: ")
                    + info.exportedCount);
        }
        appendSection(sb, fa ? "حریم خصوصی" : "Privacy", privacy, privReasons, fa);

        // Compatibility
        int compat = 100;
        List<String> compatReasons = new ArrayList<String>();
        if (info.minSdk > Build.VERSION.SDK_INT) {
            compat -= 60;
            compatReasons.add(fa ? "⚠ به اندروید جدیدتر نیاز دارد"
                                 : "⚠ Needs a newer Android");
        } else if (info.minSdk > 0) {
            compatReasons.add("minSdk " + info.minSdk + " ✅");
        }
        if (info.nativeAbis != null && !info.nativeAbis.isEmpty()
                && Build.SUPPORTED_ABIS != null) {
            boolean any = false;
            for (String abi : Build.SUPPORTED_ABIS) {
                if (info.nativeAbis.contains(abi)) { any = true; break; }
            }
            if (any) {
                compatReasons.add(fa ? "معماری سازگار است ✅" : "ABI compatible ✅");
            } else {
                compat -= 60;
                compatReasons.add(fa ? "⚠ معماری ناسازگار: " : "⚠ Incompatible ABI: "
                        + join(info.nativeAbis, ", "));
            }
        } else {
            compatReasons.add(fa ? "بدون کد بومی (همه‌معماری)" : "No native code (any ABI)");
        }
        appendSection(sb, fa ? "سازگاری" : "Compatibility", compat, compatReasons, fa);

        int overall = clamp((clamp(publisher, 0, 100) + clamp(authenticity, 0, 100)
                + clamp(deps, 0, 100) + clamp(privacy, 0, 100)
                + clamp(compat, 0, 100)) / 5, 0, 100);
        sb.append(fa ? "\n\nامتیاز کلی (برآوردی): " : "\n\nOverall (estimate): ")
          .append(overall).append("/100");
        sb.append(fa
                ? "\nاین امتیاز فقط از نشانه‌های داخل فایل ساخته شده و امنیت واقعی برنامه را تضمین نمی‌کند."
                : "\nThis score uses only in-file signals and does not guarantee the app is safe.");
        return sb.toString();
    }

    private static void appendSection(StringBuilder sb, String title, int score,
                                      List<String> reasons, boolean fa) {
        sb.append("\n\n").append(title).append(": ")
          .append(clamp(score, 0, 100)).append("/100");
        appendBullets(sb, reasons, "");
    }

    // =====================================================================
    // Release-asset variant choice
    // =====================================================================

    private static final String[] KNOWN_ABIS = {
        "arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "mips64", "mips"
    };

    /**
     * Score a release asset as an APK choice for THIS device (higher =
     * better; negative = avoid). Rewards the device's primary ABI and
     * universal builds, heavily penalises a wrong architecture (e.g. x86
     * on ARM), non-APK assets and split/config fragments. Size is a mild
     * tie-breaker only.
     */
    public static int variantScore(String assetName, long size) {
        if (assetName == null) return -1000;
        String name = assetName.toLowerCase(Locale.US);
        if (name.endsWith(".aab")) return -500; // not directly installable
        boolean isApk = name.endsWith(".apk");
        boolean isBundle = name.endsWith(".apks") || name.endsWith(".xapk")
                || name.endsWith(".apkm");
        if (!isApk && !isBundle) return -1000;
        int score = isBundle ? 20 : 50;
        if (name.contains("config.") || name.contains("split")
                || name.contains("base.apk")) {
            score -= 60; // fragment, not a standalone install
        }
        if (name.contains("debug")) score -= 25;
        if (name.contains("unsigned")) score -= 40;

        String assetAbi = detectAbiInName(name);
        List<String> deviceAbis = Build.SUPPORTED_ABIS == null
                ? new ArrayList<String>() : Arrays.asList(Build.SUPPORTED_ABIS);
        if (assetAbi == null) {
            // No ABI in the name: universal / pure-Java build.
            score += name.contains("universal") ? 35 : 25;
        } else if (!deviceAbis.isEmpty() && assetAbi.equals(deviceAbis.get(0))) {
            score += 45; // exact primary ABI: smallest + fastest
        } else if (deviceAbis.contains(assetAbi)) {
            score += 30; // compatible secondary ABI
        } else {
            score -= 90; // wrong architecture (x86 on ARM, etc.)
        }
        // Density hints: mid/high densities suit most phones; ldpi looks bad.
        if (name.contains("xxhdpi") || name.contains("xhdpi")) score += 6;
        else if (name.contains("xxxhdpi")) score += 3;
        else if (name.contains("ldpi") || name.contains("mdpi")) score -= 6;
        // Mild size tie-break: prefer smaller among equals, capped effect.
        if (size > 0) {
            double mb = size / (1024.0 * 1024.0);
            score -= (int) Math.min(10, mb / 25.0);
        }
        return score;
    }

    private static String detectAbiInName(String lowerName) {
        // Longest first so arm64-v8a wins over arm, x86_64 over x86.
        String[] aliases = {
            "arm64-v8a", "arm64_v8a", "arm64", "aarch64",
            "armeabi-v7a", "armeabi_v7a", "arm-v7a", "armv7", "armeabi",
            "x86_64", "x86-64", "x64", "x86", "mips64", "mips"
        };
        String[] canonical = {
            "arm64-v8a", "arm64-v8a", "arm64-v8a", "arm64-v8a",
            "armeabi-v7a", "armeabi-v7a", "armeabi-v7a", "armeabi-v7a", "armeabi",
            "x86_64", "x86_64", "x86_64", "x86", "mips64", "mips"
        };
        for (int i = 0; i < aliases.length; i++) {
            if (lowerName.contains(aliases[i])) return canonical[i];
        }
        return null;
    }

    /** Why {@link #variantScore} rates this asset the way it does (fa/en). */
    public static String variantReason(String assetName, boolean fa) {
        if (assetName == null) {
            return fa ? "نام فایل مشخص نیست." : "No asset name.";
        }
        String name = assetName.toLowerCase(Locale.US);
        if (name.endsWith(".aab")) {
            return fa ? "فایل AAB است و مستقیم روی گوشی نصب نمی‌شود."
                      : "AAB bundle; not directly installable on the phone.";
        }
        if (!name.endsWith(".apk") && !name.endsWith(".apks")
                && !name.endsWith(".xapk") && !name.endsWith(".apkm")) {
            return fa ? "فایل APK نیست." : "Not an APK asset.";
        }
        List<String> parts = new ArrayList<String>();
        String assetAbi = detectAbiInName(name);
        List<String> deviceAbis = Build.SUPPORTED_ABIS == null
                ? new ArrayList<String>() : Arrays.asList(Build.SUPPORTED_ABIS);
        String primary = deviceAbis.isEmpty() ? "" : deviceAbis.get(0);
        if (assetAbi == null) {
            parts.add(name.contains("universal")
                    ? (fa ? "نسخه‌ی یونیورسال (همه‌ی معماری‌ها)" : "Universal build (all ABIs)")
                    : (fa ? "معماری در نامش نیست؛ احتمالاً یونیورسال است"
                          : "No ABI in name; likely universal"));
        } else if (assetAbi.equals(primary)) {
            parts.add(fa ? "دقیقاً معماری این گوشی (" + assetAbi + ") ✅"
                         : "Exact ABI for this device (" + assetAbi + ") ✅");
        } else if (deviceAbis.contains(assetAbi)) {
            parts.add(fa ? "معماری سازگار (" + assetAbi + ") ولی انتخاب اول گوشی نیست"
                         : "Compatible ABI (" + assetAbi + ") but not the device's first choice");
        } else {
            parts.add(fa ? "⚠ معماری ناسازگار (" + assetAbi + ")؛ این گوشی "
                            + primary + " است"
                         : "⚠ Wrong architecture (" + assetAbi + "); this device is "
                            + primary);
        }
        if (name.contains("config.") || name.contains("split")) {
            parts.add(fa ? "بخش جداگانه (split) است، به‌تنهایی نصب نمی‌شود"
                         : "Split fragment; cannot install alone");
        }
        if (name.endsWith(".apks") || name.endsWith(".xapk") || name.endsWith(".apkm")) {
            parts.add(fa ? "بسته‌ی چندبخشی است" : "Split bundle");
        }
        if (name.contains("debug")) {
            parts.add(fa ? "نسخه‌ی debug است" : "Debug build");
        }
        if (name.contains("unsigned")) {
            parts.add(fa ? "⚠ بدون امضا" : "⚠ Unsigned");
        }
        return join(parts, fa ? " • " : " • ");
    }

    // =====================================================================
    // Reproducible-build evidence checklist
    // =====================================================================

    /**
     * Honest evidence checklist for a release. This does NOT rebuild the app
     * and never claims the APK matches the source; it only reports which
     * public evidence exists (CI workflow, attestation) and what is missing.
     */
    public static String reproducibleEvidence(String repoFullName, String tag,
                                              boolean hasWorkflow,
                                              boolean hasAttestation,
                                              boolean fa) {
        StringBuilder sb = new StringBuilder();
        sb.append(fa ? "شواهد ساخت قابل بازتولید" : "Reproducible-build evidence");
        if (repoFullName != null && repoFullName.trim().length() > 0) {
            sb.append("\n").append(repoFullName.trim());
            if (tag != null && tag.trim().length() > 0) {
                sb.append("  @ ").append(tag.trim());
            }
        }
        sb.append("\n").append(hasWorkflow ? "✅ " : "❌ ")
          .append(fa ? "گردش‌کار ساخت عمومی (CI workflow) در مخزن هست"
                     : "Public CI build workflow in the repo");
        sb.append("\n").append(hasAttestation ? "✅ " : "❌ ")
          .append(fa ? "گواهی منشأ ساخت (build attestation / provenance) منتشر شده"
                     : "Build attestation / provenance published");
        sb.append("\n❌ ")
          .append(fa ? "بازسازی مستقل از سورس توسط این برنامه انجام نشده است"
                     : "Independent rebuild from source was NOT performed by this app");
        sb.append("\n❌ ")
          .append(fa ? "مطابقت بایت‌به‌بایت APK با سورس بررسی نشده است"
                     : "Byte-for-byte APK vs source match was NOT verified");
        int evidence = (hasWorkflow ? 1 : 0) + (hasAttestation ? 1 : 0);
        sb.append(fa ? "\nجمع‌بندی: " : "\nSummary: ");
        if (evidence == 2) {
            sb.append(fa
                    ? "شواهد عمومی خوبی وجود دارد (ساخت خودکار + گواهی منشأ)، ولی این هنوز اثبات قطعی مطابقت با سورس نیست."
                    : "Good public evidence exists (automated build + attestation), but that is still not proof the APK matches the source.");
        } else if (evidence == 1) {
            sb.append(fa
                    ? "شواهد جزئی وجود دارد؛ برای اطمینان بیشتر، هش فایل و امضاکننده را با ریلیز رسمی مقایسه کنید."
                    : "Partial evidence; for more confidence compare the file hash and signer with the official release.");
        } else {
            sb.append(fa
                    ? "شاهد عمومی‌ای پیدا نشد؛ اعتماد فقط بر اساس ناشر و منبع دانلود است."
                    : "No public evidence found; trust rests only on the publisher and download source.");
        }
        return sb.toString();
    }

    // =====================================================================
    // Small shared helpers
    // =====================================================================

    private static String label(ApkInfo info) {
        StringBuilder sb = new StringBuilder();
        sb.append(info.appLabel.length() > 0 ? info.appLabel : info.packageName);
        if (info.versionName.length() > 0) sb.append(" v").append(info.versionName);
        if (info.versionCode >= 0) sb.append(" (").append(info.versionCode).append(')');
        return sb.toString();
    }

    private static String shortPerm(String permission) {
        if (permission == null) return "";
        int dot = permission.lastIndexOf('.');
        return dot >= 0 ? permission.substring(dot + 1) : permission;
    }

    private static List<String> shortPerms(List<String> permissions) {
        List<String> out = new ArrayList<String>();
        if (permissions != null) {
            for (String p : permissions) if (p != null) out.add(shortPerm(p));
        }
        return out;
    }

    private static List<String> markSensitive(List<String> shortNames, boolean fa) {
        List<String> out = new ArrayList<String>();
        for (String p : shortNames) {
            out.add(isSensitivePermission(p)
                    ? p + (fa ? " ⚠ (حساس)" : " ⚠ (sensitive)") : p);
        }
        return out;
    }

    private static List<String> safeList(List<String> list) {
        return list == null ? Collections.<String>emptyList() : list;
    }

    private static void appendBullets(StringBuilder sb, List<String> items,
                                      String emptyText) {
        if (items == null || items.isEmpty()) {
            if (emptyText != null && emptyText.length() > 0) {
                sb.append("\n• ").append(emptyText);
            }
            return;
        }
        int limit = Math.min(items.size(), MAX_REPORT_LINES);
        for (int i = 0; i < limit; i++) sb.append("\n• ").append(items.get(i));
        if (items.size() > limit) {
            sb.append("\n… +").append(items.size() - limit);
        }
    }

    private static void appendNamed(StringBuilder sb, String title,
                                    List<String> names, boolean fa) {
        if (names.isEmpty()) return;
        sb.append('\n').append(title).append(':');
        appendBullets(sb, names, "");
    }

    private static String join(List<String> items, String sep) {
        if (items == null || items.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static String normalizeHash(String hash) {
        return hash == null ? ""
                : hash.replaceAll("[^0-9a-fA-F]", "").toLowerCase(Locale.US);
    }

    private static String shortenHash(String hash) {
        String clean = normalizeHash(hash);
        if (clean.length() <= 16) return hash == null ? "" : hash;
        return clean.substring(0, 8) + "…" + clean.substring(clean.length() - 8);
    }

    private static long parseLong(String s) {
        try { return Long.parseLong(s); } catch (Exception e) { return 0; }
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static void closeQuietly(ZipFile zip) {
        if (zip != null) try { zip.close(); } catch (Exception ignored) { }
    }

    private static String prop(String name, String value) {
        return "{\"name\": " + jsonStr(name) + ", \"value\": "
                + jsonStr(value == null ? "" : value) + "}";
    }

    private static String jsonStr(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.US, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

}
