package com.michael.githubstore;

import android.os.Build;
import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.Enumeration;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Owner recovery kit (v44).
 *
 * Honest design limits: a code generated on one phone cannot be
 * verified offline on a fresh install unless some verifier survives
 * outside that phone. So this kit has two independent paths:
 *
 * 1) Recovery code: high-entropy code shown once to the owner. Only
 *    its PBKDF2 hash is stored locally (encrypted SecretStore) and,
 *    with the owner's explicit tap, only that hash is published to
 *    the official repository. A fresh install fetches the hash from
 *    an owner-authored issue there and verifies the entered code.
 *    The code itself is never stored or published anywhere.
 *
 * 2) Release-key file: if the GitHub account/repository are gone,
 *    the owner imports the release key backup file (keystore, or a
 *    zip containing it) and enters its password. The certificate
 *    SHA-256 fingerprint must equal the pinned official release
 *    certificate below (a public fingerprint, not a secret). This
 *    works fully offline because possession of the private signing
 *    key is the ownership proof.
 *
 * No recovery secret is hardcoded in source or the APK.
 */
final class OwnerRecovery {
    private OwnerRecovery() {}

    /** Public SHA-256 fingerprint of the official release certificate
     *  (CN=ASHKAN). Public information; safe to pin in the app. */
    static final String PINNED_CERT_SHA256 =
            "2cb2b5694dc34f52e956994179534e45cfb020c176dad2f27f1f1b40bcfef9d3";

    static final String ISSUE_TITLE = "[OwnerRecovery] Owner recovery verifier";
    static final String HASH_MARKER = "owner-recovery-pbkdf2:";

    private static final char[] ALPHABET =
            "ABCDEFGHJKMNPQRSTUVWXYZ23456789".toCharArray(); // no I,L,O,0,1

    /** 32 symbols from a 31-symbol alphabet ~= 158 bits of entropy. */
    static String generateCode() {
        SecureRandom random = new SecureRandom();
        StringBuilder raw = new StringBuilder(32);
        for (int i = 0; i < 32; i++)
            raw.append(ALPHABET[random.nextInt(ALPHABET.length)]);
        StringBuilder grouped = new StringBuilder("ASHKAN");
        for (int i = 0; i < 32; i += 4)
            grouped.append('-').append(raw, i, i + 4);
        return grouped.toString();
    }

    /** Canonical form for hashing: uppercase, alphanumerics only,
     *  without the ASHKAN prefix, so dashes/case never matter. */
    static String normalize(String code) {
        if (code == null) return "";
        String cleaned = code.toUpperCase(Locale.US)
                .replaceAll("[^A-Z0-9]", "");
        if (cleaned.startsWith("ASHKAN")) cleaned = cleaned.substring(6);
        return cleaned;
    }

    static boolean looksLikeCode(String code) {
        String n = normalize(code);
        return n.length() == 32;
    }

    /** PBKDF2 hash, same format family as the developer code hash:
     *  pbkdf2$iterations$saltB64$hashB64. */
    static String hashCode(String code) {
        try {
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            byte[] hash = pbkdf2(normalize(code), salt, 120000);
            return "pbkdf2$120000$"
                    + Base64.encodeToString(salt, Base64.NO_WRAP) + "$"
                    + Base64.encodeToString(hash, Base64.NO_WRAP);
        } catch (Throwable e) { return ""; }
    }

    static boolean verifyCode(String code, String stored) {
        try {
            if (stored == null || !stored.startsWith("pbkdf2$")) return false;
            String[] parts = stored.split("\\$");
            if (parts.length != 4) return false;
            int iterations = Integer.parseInt(parts[1]);
            if (iterations < 10000 || iterations > 2000000) return false;
            byte[] salt = Base64.decode(parts[2], Base64.NO_WRAP);
            byte[] expected = Base64.decode(parts[3], Base64.NO_WRAP);
            byte[] actual = pbkdf2(normalize(code), salt, iterations);
            return MessageDigest.isEqual(expected, actual);
        } catch (Throwable e) { return false; }
    }

    private static byte[] pbkdf2(String value, byte[] salt, int iterations)
            throws Exception {
        PBEKeySpec spec = new PBEKeySpec(value.toCharArray(), salt,
                iterations, 256);
        String algo = Build.VERSION.SDK_INT >= 26
                ? "PBKDF2WithHmacSHA256" : "PBKDF2WithHmacSHA1";
        return SecretKeyFactory.getInstance(algo)
                .generateSecret(spec).getEncoded();
    }

    static boolean isValidHash(String value) {
        return value != null && value.matches(
                "pbkdf2\\$[0-9]{5,7}\\$[A-Za-z0-9+/=]+\\$[A-Za-z0-9+/=]+");
    }

    /** Extract the published verifier hash from an issue body. */
    static String extractHash(String body) {
        if (body == null) return "";
        int at = body.indexOf(HASH_MARKER);
        if (at < 0) return "";
        String rest = body.substring(at + HASH_MARKER.length()).trim();
        String token = rest.split("\\s+")[0].trim();
        return isValidHash(token) ? token : "";
    }

    static String issueBody(String hash) {
        return "Owner recovery verifier (hash only — the recovery code "
                + "itself is never published and cannot be derived "
                + "from this hash in practice).\n\n"
                + HASH_MARKER + " " + hash + "\n";
    }

    /**
     * Verify an imported release-key file fully offline. Accepts a
     * PKCS12/JKS keystore, or a zip backup containing one. Returns
     * true only if a certificate inside matches the pinned official
     * release certificate fingerprint. The password is used in
     * memory only and never stored or logged.
     */
    static boolean keyFileMatchesPinnedCert(byte[] data, char[] password) {
        if (data == null || data.length == 0 || data.length > 4_000_000)
            return false;
        if (keystoreMatches(data, password)) return true;
        // Zip backup: look for a keystore entry inside.
        try (ZipInputStream zip = new ZipInputStream(
                new ByteArrayInputStream(data))) {
            ZipEntry entry;
            int scanned = 0;
            while ((entry = zip.getNextEntry()) != null && scanned < 20) {
                scanned++;
                String name = entry.getName() == null ? ""
                        : entry.getName().toLowerCase(Locale.US);
                if (entry.isDirectory()) continue;
                if (!(name.endsWith(".keystore") || name.endsWith(".jks")
                        || name.endsWith(".p12") || name.endsWith(".pfx")))
                    continue;
                byte[] inner = readBounded(zip, 2_000_000);
                if (inner != null && keystoreMatches(inner, password))
                    return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private static boolean keystoreMatches(byte[] data, char[] password) {
        for (String type : new String[]{"PKCS12", "JKS"}) {
            try {
                KeyStore ks = KeyStore.getInstance(type);
                ks.load(new ByteArrayInputStream(data), password);
                Enumeration<String> aliases = ks.aliases();
                while (aliases.hasMoreElements()) {
                    String alias = aliases.nextElement();
                    // A trusted-certificate entry proves nothing: the
                    // release certificate is public inside every APK.
                    // Require a private-key entry and prove possession
                    // by signing a random challenge.
                    if (!ks.isKeyEntry(alias)) continue;
                    Certificate cert = ks.getCertificate(alias);
                    if (cert == null) continue;
                    String fp = sha256Hex(cert.getEncoded());
                    if (!MessageDigest.isEqual(
                            fp.getBytes(StandardCharsets.UTF_8),
                            PINNED_CERT_SHA256.getBytes(StandardCharsets.UTF_8)))
                        continue;
                    java.security.Key key = ks.getKey(alias, password);
                    if (!(key instanceof java.security.PrivateKey)) continue;
                    byte[] challenge = new byte[32];
                    new java.security.SecureRandom().nextBytes(challenge);
                    String algo = "RSA".equalsIgnoreCase(key.getAlgorithm())
                            ? "SHA256withRSA" : "SHA256withECDSA";
                    java.security.Signature signer =
                            java.security.Signature.getInstance(algo);
                    signer.initSign((java.security.PrivateKey) key);
                    signer.update(challenge);
                    byte[] sig = signer.sign();
                    java.security.Signature verifier =
                            java.security.Signature.getInstance(algo);
                    verifier.initVerify(cert.getPublicKey());
                    verifier.update(challenge);
                    if (verifier.verify(sig)) return true;
                }
            } catch (Throwable ignored) {
                // Wrong type/password: try the next, fail closed.
            }
        }
        return false;
    }

    static String sha256Hex(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private static byte[] readBounded(InputStream in, int cap) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                if (out.size() + n > cap) return null;
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } catch (Throwable e) { return null; }
    }
}
