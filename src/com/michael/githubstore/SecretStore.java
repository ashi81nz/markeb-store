package com.michael.githubstore;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Base64;
import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Secrets encrypted with an Android Keystore AES-GCM key (API 23+),
 *  kept in a separate prefs file. On API 21-22 secrets are memory-only;
 *  plaintext-at-rest fallback is deliberately disabled. Legacy plaintext
 *  values are migrated only after encrypted persistence succeeds (API 23+). */
public class SecretStore {
    private static final String TAG = "GitHubStore";
    private static final String PREFS = "github_store_secrets";
    private static final String ALIAS = "github_store_secret_key";
    private static final String PREFIX = "enc1:";
    private final SharedPreferences prefs;
    private final SharedPreferences legacy;
    // Static: process-wide, so every Store instance on API 21-22 sees the same secrets.
    private static final Map<String, String> memoryOnly = new ConcurrentHashMap<>();
    private boolean lastDecryptWasLegacy;
    private static volatile String lastError = "";
    private static volatile boolean lastPutPersistent = true;
    public static String lastError() { return lastError; }
    public static boolean lastPutPersistent() { return lastPutPersistent; }
    public static void clearMemoryOnly() { memoryOnly.clear(); }

    public SecretStore(Context context) {
        Context app = context.getApplicationContext();
        if (app == null) app = context;
        prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        legacy = app.getSharedPreferences("github_store", Context.MODE_PRIVATE);
    }

    public synchronized String get(String key) {
        if (key == null || key.isEmpty()) return "";
        String session = memoryOnly.get(key);
        if (session != null && !session.isEmpty()) return session;
        if (Build.VERSION.SDK_INT < 23) {
            String cached = memoryOnly.get(key);
            if (cached != null) return cached;
            // Never persist credentials in plaintext on Android 5.x.
            try {
                String old = legacy.getString(key, "");
                if (old != null && !old.isEmpty()) {
                    memoryOnly.put(key, old);
                    legacy.edit().remove(key).commit();
                    prefs.edit().remove(key).commit();
                    return old;
                }
            } catch (Throwable t) { Log.w(TAG, "legacy secret migration failed", t); }
            return "";
        }
        try {
            String raw = prefs.getString(key, "");
            if (raw != null && !raw.isEmpty()) {
                if (raw.startsWith(PREFIX)) {
                    String payload = raw.substring(PREFIX.length());
                    String plain = decrypt(key, payload);
                    if (plain == null) return "";
                    // Rewrite ONLY legacy ciphertext created without AAD;
                    // current-format values are not re-encrypted on every read.
                    if (lastDecryptWasLegacy) {
                        String current = encrypt(key, plain);
                        if (current == null
                                || !prefs.edit().putString(key, PREFIX + current).commit())
                            Log.w(TAG, "legacy secret rewrite deferred");
                    }
                    return plain;
                }
                // Migrate plaintext values from the separate secret file.
                if (!putInternal(key, raw)) return "";
                return raw;
            }
            String old = "";
            try { old = legacy.getString(key, ""); } catch (Throwable t) {
                Log.w(TAG, "legacy secret read failed", t);
            }
            if (old != null && !old.isEmpty()) {
                if (!putInternal(key, old)) return "";
                // Remove the legacy value only after encrypted write succeeded.
                if (!legacy.edit().remove(key).commit()) return "";
                return old;
            }
        } catch (Throwable t) { Log.w(TAG, "secret read failed", t); }
        return "";
    }

    public synchronized boolean put(String key, String value) {
        if (key == null || key.isEmpty()) return false;
        if (value == null || value.isEmpty()) { remove(key); return true; }
        if (Build.VERSION.SDK_INT < 23) {
            // API 21-22 have no supported AES Keystore key API in this app.
            // Keep secrets process-memory-only rather than plaintext at rest.
            memoryOnly.put(key, value);
            try { legacy.edit().remove(key).commit(); } catch (Throwable ignored) { }
            try { prefs.edit().remove(key).commit(); } catch (Throwable ignored) { }
            return true;
        }
        if (putInternal(key, value)) { lastPutPersistent = true; memoryOnly.remove(key); return true; }
        // Keystore unavailable/invalidated: keep secret in process memory
        // only (never plaintext prefs) so sign-in still works this session.
        lastPutPersistent = false;
        memoryOnly.put(key, value);
        Log.w(TAG, "secret kept in memory only: " + lastError);
        return true;
    }

    private boolean putInternal(String key, String value) {
        try {
            String enc = encrypt(key, value);
            if (enc == null) return false;
            boolean saved = prefs.edit().putString(key, PREFIX + enc).commit();
            if (!saved) return false;
            // Remove old plaintext only after durable encrypted storage.
            // A failed legacy cleanup does not undo the saved secret.
            if (!legacy.edit().remove(key).commit())
                Log.w(TAG, "legacy secret cleanup deferred");
            return true;
        } catch (Throwable t) { Log.w(TAG, "secret write failed", t); return false; }
    }

    public synchronized void remove(String key) {
        if (key == null || key.isEmpty()) return;
        memoryOnly.remove(key);
        try { prefs.edit().remove(key).commit(); } catch (Throwable t) { Log.w(TAG, "secret remove failed", t); }
        try { legacy.edit().remove(key).commit(); } catch (Throwable t) { Log.w(TAG, "legacy secret remove failed", t); }
    }

    private SecretKey key() throws Exception {
        SecretKey k = Api23KeyStore.getOrCreate(ALIAS);
        if (k == null) { Api23KeyStore.delete(ALIAS); k = Api23KeyStore.getOrCreate(ALIAS); }
        return k;
    }

    /** Isolates API-23 Keystore classes from the API-21/22 verifier path. */
    private static final class Api23KeyStore {
        static void delete(String alias) {
            try { KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null); ks.deleteEntry(alias); }
            catch (Throwable ignored) { }
        }
        static SecretKey getOrCreate(String alias) throws Exception {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(alias)) {
                java.security.Key existing = ks.getKey(alias, null);
                if (existing instanceof SecretKey) return (SecretKey) existing;
                ks.deleteEntry(alias); // corrupted/invalidated entry: recreate
            }
            KeyGenerator gen = KeyGenerator.getInstance("AES", "AndroidKeyStore");
            android.security.keystore.KeyGenParameterSpec.Builder b =
                    new android.security.keystore.KeyGenParameterSpec.Builder(alias,
                            android.security.keystore.KeyProperties.PURPOSE_ENCRYPT
                                    | android.security.keystore.KeyProperties.PURPOSE_DECRYPT);
            b.setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM);
            b.setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE);
            b.setRandomizedEncryptionRequired(true);
            b.setKeySize(256);
            gen.init(b.build());
            return gen.generateKey();
        }
    }

    private String encrypt(String aadKey, String plain) {
        String first = encryptOnce(aadKey, plain);
        if (first != null) return first;
        if ("key-invalidated-relogin-required".equals(lastError)) {
            Api23KeyStore.delete(ALIAS);
            return encryptOnce(aadKey, plain);
        }
        return null;
    }

    private static boolean isKeyInvalidated(Throwable t) {
        Throwable cur = t;
        while (cur != null) {
            String name = cur.getClass().getName();
            String msg = cur.getMessage() == null ? "" : cur.getMessage();
            if (name.contains("KeyPermanentlyInvalidated")
                    || name.contains("InvalidKeyException")
                    || msg.contains("Key user not authenticated")
                    || msg.contains("keystore key")) return true;
            cur = cur.getCause();
        }
        return false;
    }

    private String encryptOnce(String aadKey, String plain) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            // AndroidKeyStore with randomizedEncryptionRequired(true) REJECTS
            // caller-provided IVs ("Caller-provided IV not permitted") - that
            // made every encrypt() fail on real devices. Let Keystore pick IV.
            cipher.init(Cipher.ENCRYPT_MODE, key());
            byte[] iv = cipher.getIV();
            if (iv == null || iv.length == 0) { lastError = "no-iv"; return null; }
            cipher.updateAAD(("github-store:" + aadKey)
                    .getBytes(StandardCharsets.UTF_8));
            byte[] body = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            byte[] all = new byte[iv.length + body.length];
            System.arraycopy(iv, 0, all, 0, iv.length);
            System.arraycopy(body, 0, all, iv.length, body.length);
            return Base64.encodeToString(all, Base64.NO_WRAP);
        } catch (Throwable t) {
            lastError = isKeyInvalidated(t)
                    ? "key-invalidated-relogin-required"
                    : t.getClass().getSimpleName();
            Log.w(TAG, "secret encrypt failed", t);
            return null;
        }
    }

    private String decrypt(String aadKey, String encoded) {
        lastDecryptWasLegacy = false;
        try {
            byte[] all = Base64.decode(encoded, Base64.NO_WRAP);
            if (all.length <= 12) return null;
            byte[] iv = new byte[12];
            System.arraycopy(all, 0, iv, 0, 12);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, iv));
            cipher.updateAAD(("github-store:" + aadKey)
                    .getBytes(StandardCharsets.UTF_8));
            byte[] plain;
            try {
                plain = cipher.doFinal(all, 12, all.length - 12);
            } catch (Throwable legacy) {
                lastDecryptWasLegacy = true;
                // Compatibility for older ciphertext. get() rewrites
                // the successfully decrypted value using the current AAD format.
                Cipher old = Cipher.getInstance("AES/GCM/NoPadding");
                old.init(Cipher.DECRYPT_MODE, key(),
                        new GCMParameterSpec(128, iv));
                plain = old.doFinal(all, 12, all.length - 12);
            }
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            lastError = t.getClass().getSimpleName();
            if (isKeyInvalidated(t)) {
                // The hardware key is gone/invalidated (lock-screen or
                // Keystore reset): old ciphertext can never be read.
                // Delete the dead key so the next put creates a fresh
                // one; caller treats the secret as absent and the user
                // signs in again. Never fall back to plaintext.
                lastError = "key-invalidated-relogin-required";
                Api23KeyStore.delete(ALIAS);
            }
            Log.w(TAG, "secret decrypt failed", t);
            return null;
        }
    }
}
