package com.michael.githubstore;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Fail-closed install policy. Pure Java so its rules can be regression-tested. */
public final class SecurityPolicyEngine {
    private static final Pattern SHA256 = Pattern.compile("(?i)^[0-9a-f]{64}$");
    private SecurityPolicyEngine() {}

    public static final class Policy {
        public final boolean rejectDebuggable;
        public final boolean rejectTestOnly;
        public final boolean requirePackageIdentity;
        public final boolean requireSigner;
        public final boolean requireFileDigest;
        public final boolean requireKnownSdk;
        public final int minimumTargetSdk;

        public Policy(boolean rejectDebuggable, boolean rejectTestOnly,
                      boolean requirePackageIdentity, boolean requireSigner,
                      boolean requireFileDigest, boolean requireKnownSdk,
                      int minimumTargetSdk) {
            this.rejectDebuggable = rejectDebuggable;
            this.rejectTestOnly = rejectTestOnly;
            this.requirePackageIdentity = requirePackageIdentity;
            this.requireSigner = requireSigner;
            this.requireFileDigest = requireFileDigest;
            this.requireKnownSdk = requireKnownSdk;
            this.minimumTargetSdk = Math.max(0, minimumTargetSdk);
        }

        /** Conservative default: reject developer/test builds and incomplete identity. */
        public static Policy strictDefault() {
            return new Policy(true, true, true, true, true, true, 0);
        }
    }

    public static final class Result {
        public final boolean allowed;
        public final List<String> blockers;
        public final List<String> warnings;
        private Result(boolean allowed, List<String> blockers, List<String> warnings) {
            this.allowed = allowed;
            this.blockers = Collections.unmodifiableList(blockers);
            this.warnings = Collections.unmodifiableList(warnings);
        }
        public String summary() {
            StringBuilder b = new StringBuilder(allowed ? "ALLOW" : "BLOCK");
            for (String s : blockers) b.append("\n• BLOCK: ").append(s);
            for (String s : warnings) b.append("\n• WARN: ").append(s);
            return b.toString();
        }
    }

    public static Result evaluate(IntelSecurity.ApkInfo apk, Policy policy) {
        List<String> blockers = new ArrayList<String>();
        List<String> warnings = new ArrayList<String>();
        if (apk == null || policy == null) {
            blockers.add("APK facts or security policy are unavailable; verification fails closed.");
            return new Result(false, blockers, warnings);
        }
        String pkg = clean(apk.packageName);
        if (policy.requirePackageIdentity && (pkg.isEmpty() || !pkg.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")))
            blockers.add("Missing or invalid Android package identity.");
        String signer = clean(apk.signerSha256).replace(":", "").toLowerCase(Locale.ROOT);
        if (policy.requireSigner && !SHA256.matcher(signer).matches())
            blockers.add("Missing or invalid signer SHA-256 fingerprint.");
        String digest = clean(apk.fileSha256).replace(":", "").toLowerCase(Locale.ROOT);
        if (policy.requireFileDigest && !SHA256.matcher(digest).matches())
            blockers.add("Missing or invalid APK SHA-256 digest.");
        if (policy.rejectDebuggable && apk.debuggable)
            blockers.add("APK is marked debuggable.");
        if (policy.rejectTestOnly && apk.testOnly)
            blockers.add("APK is marked testOnly.");
        if (policy.requireKnownSdk && apk.targetSdk < 1)
            blockers.add("SDK compatibility metadata is incomplete.");
        else if (policy.requireKnownSdk && apk.minSdk < 1)
            // ApplicationInfo.minSdkVersion is unavailable before API 24;
            // do not block every install on Android 5/6 for that alone.
            warnings.add("Minimum SDK metadata is unavailable on this Android version.");
        if (policy.minimumTargetSdk > 0 && apk.targetSdk > 0 && apk.targetSdk < policy.minimumTargetSdk)
            blockers.add("Target SDK is below the configured minimum.");
        if (apk.splitBundle) warnings.add("Split bundle detected; verify that every required split is present and signed consistently.");
        if (apk.exportedCount > 0) warnings.add("APK declares exported components; review their access controls.");
        if (apk.permissions != null && apk.permissions.size() > 35)
            warnings.add("Large declared-permission surface; review the permission diff.");
        return new Result(blockers.isEmpty(), blockers, warnings);
    }

    private static String clean(String s) { return s == null ? "" : s.trim(); }
}
