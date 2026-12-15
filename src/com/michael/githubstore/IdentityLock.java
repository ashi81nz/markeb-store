package com.michael.githubstore;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Locale;

/** Persistent publisher identity lock: owner/repository/package/signer.
 *  Pure decision logic; Store owns persistence. A signer change is a hard
 *  block. A repository identity/ownership change needs explicit reconfirm. */
public final class IdentityLock {
    private IdentityLock() {}

    public enum Decision { FIRST_TRUST, MATCH, SIGNER_BLOCK, IDENTITY_RECONFIRM }

    public static final class Candidate {
        public String source = "";
        public String owner = "";
        public String repository = "";
        public long repositoryId = 0;
        public long ownerId = 0;
        public String packageName = "";
        public String signerSha256 = "";
        public String fileSha256 = "";
    }

    public static String normalizeSigner(String value) {
        return value == null ? "" : value.replace(":", "")
                .replace(" ", "").trim().toLowerCase(Locale.US);
    }

    public static String normalizeRepo(String value) {
        String v = value == null ? "" : value.trim();
        int colon = v.indexOf(':');
        if (colon > 0 && !v.substring(0, colon).contains("/")) {
            v = v.substring(colon + 1);
        }
        return v.toLowerCase(Locale.US);
    }

    public static String key(Candidate c) {
        if (c == null) return "";
        String pkg = c.packageName == null ? "" : c.packageName.trim();
        return pkg.toLowerCase(Locale.US);
    }

    public static JSONObject find(JSONArray locks, String packageName) {
        if (locks == null || packageName == null) return null;
        for (int i = 0; i < locks.length(); i++) {
            JSONObject o = locks.optJSONObject(i);
            if (o != null && packageName.equalsIgnoreCase(o.optString("package", ""))) {
                return o;
            }
        }
        return null;
    }

    public static Decision evaluate(JSONObject lock, Candidate c) {
        if (c == null || key(c).isEmpty()
                || !normalizeSigner(c.signerSha256).matches("[0-9a-f]{64}")) {
            return Decision.SIGNER_BLOCK;
        }
        if (lock == null) return Decision.FIRST_TRUST;
        String lockedSigner = normalizeSigner(lock.optString("signer_sha256", ""));
        if (!lockedSigner.matches("[0-9a-f]{64}")
                || !lockedSigner.equals(normalizeSigner(c.signerSha256))) {
            return Decision.SIGNER_BLOCK;
        }
        String lockedRepo = normalizeRepo(lock.optString("repository", ""));
        String candidateRepo = normalizeRepo(c.repository);
        if (!lockedRepo.isEmpty() && !candidateRepo.isEmpty()
                && !lockedRepo.equals(candidateRepo)) {
            return Decision.IDENTITY_RECONFIRM;
        }
        long lockedRepoId = lock.optLong("repository_id", 0);
        if (lockedRepoId > 0 && c.repositoryId > 0
                && lockedRepoId != c.repositoryId) {
            return Decision.IDENTITY_RECONFIRM;
        }
        long lockedOwnerId = lock.optLong("owner_id", 0);
        if (lockedOwnerId > 0 && c.ownerId > 0 && lockedOwnerId != c.ownerId) {
            return Decision.IDENTITY_RECONFIRM;
        }
        String lockedOwner = lock.optString("owner", "").trim().toLowerCase(Locale.US);
        String candidateOwner = c.owner == null ? ""
                : c.owner.trim().toLowerCase(Locale.US);
        if (!lockedOwner.isEmpty() && !candidateOwner.isEmpty()
                && !lockedOwner.equals(candidateOwner)) {
            return Decision.IDENTITY_RECONFIRM;
        }
        return Decision.MATCH;
    }

    public static JSONObject record(Candidate c, JSONObject previous, long now) {
        JSONObject o = new JSONObject();
        try {
            o.put("source", c.source == null ? "" : c.source);
            String repo = normalizeRepo(c.repository);
            String owner = c.owner == null ? "" : c.owner.trim();
            if (owner.isEmpty() && repo.contains("/")) owner = repo.split("/", 2)[0];
            o.put("owner", owner);
            o.put("repository", repo);
            o.put("repository_id", c.repositoryId);
            o.put("owner_id", c.ownerId);
            o.put("package", c.packageName == null ? "" : c.packageName.trim());
            o.put("signer_sha256", normalizeSigner(c.signerSha256));
            o.put("file_sha256", normalizeSigner(c.fileSha256));
            o.put("first_seen", previous == null ? now
                    : previous.optLong("first_seen", now));
            o.put("last_seen", now);
        } catch (Exception ignored) {}
        return o;
    }

    public static JSONArray upsert(JSONArray locks, Candidate c, long now) {
        JSONArray out = new JSONArray();
        JSONObject previous = find(locks, c == null ? "" : c.packageName);
        if (locks != null) {
            for (int i = 0; i < locks.length() && out.length() < 499; i++) {
                JSONObject o = locks.optJSONObject(i);
                if (o == null) continue;
                if (c != null && c.packageName != null
                        && c.packageName.equalsIgnoreCase(o.optString("package", ""))) {
                    continue;
                }
                out.put(o);
            }
        }
        if (c != null) out.put(record(c, previous, now));
        return out;
    }
}
