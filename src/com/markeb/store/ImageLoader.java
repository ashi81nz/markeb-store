package com.markeb.store;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.drawable.ColorDrawable;
import android.widget.ImageView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Avatar loader v5: bounded thread pool (no thread-per-card storms),
 * in-flight dedupe, memory LRU + disk cache, one retry, and the
 * placeholder is always the final state on failure so cards never
 * sit in a permanent "loading" look.
 */
public class ImageLoader {

    private static final int MAX_MEMORY = 90;
    private static final long MAX_DISK_BYTES = 48L * 1024 * 1024;
    private static final int PLACEHOLDER = 0xFF2A2F3D;

    private final Activity activity;
    private final File cacheDir;
    private final ExecutorService pool = Executors.newFixedThreadPool(3);
    public void shutdown() {
        try { pool.shutdownNow(); } catch (Throwable ignored) {}
    }
    private final Map<String, Long> failures = new ConcurrentHashMap<>();
    private final Set<String> inFlight =
            Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());
    // v22: duplicate requests wait here instead of occupying a pool
    // thread polling memory (that could block all loader threads while
    // fast-scrolling and freeze image loading).
    private static class Waiter {
        final ImageView view; final String fallbackUrl;
        Waiter(ImageView v, String f) { view = v; fallbackUrl = f; }
    }
    private final Map<String, java.util.List<Waiter>> waiters =
            new ConcurrentHashMap<>();
    private void addWaiter(String url, ImageView view, String fallbackUrl) {
        Compat.computeIfAbsent(waiters, url,
                k -> Collections.synchronizedList(new java.util.ArrayList<>()))
                .add(new Waiter(view, fallbackUrl));
    }
    private void notifyWaiters(String url, Bitmap bmp) {
        java.util.List<Waiter> list = waiters.remove(url);
        if (list == null) return;
        synchronized (list) {
            for (Waiter w : list) {
                if (bmp != null) {
                    post(w.view, url, bmp);
                } else if (w.fallbackUrl != null && !w.fallbackUrl.isEmpty()
                        && !sizedUrl(w.fallbackUrl).equals(url)) {
                    load(w.fallbackUrl, w.view);
                }
            }
        }
    }
    private final Map<String, Bitmap> memory =
            new LinkedHashMap<String, Bitmap>(MAX_MEMORY, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Bitmap> eldest) {
                    return size() > MAX_MEMORY;
                }
            };
    /** low=64, normal=144, high=256 (set from Tweaks). */
    public volatile int avatarSize = 128;
    public volatile boolean reduceMotion = false;
    private static final Map<String, Bitmap> LETTER_CACHE =
            Collections.synchronizedMap(new LinkedHashMap<String, Bitmap>(32, 0.75f, true) {
                @Override protected boolean removeEldestEntry(Map.Entry<String, Bitmap> e) {
                    return size() > 32;
                }
            });

    public ImageLoader(Activity activity) {
        this.activity = activity;
        this.cacheDir = new File(activity.getCacheDir(), "avatars");
        pool.execute(this::trimDiskCache);
    }

    /** Keep the disk cache under the cap, deleting oldest files first. */
    public void trimDiskCache() {
        try {
            File[] files = cacheDir.listFiles();
            if (files == null) return;
            long total = 0;
            for (File f : files) total += f.length();
            if (total <= MAX_DISK_BYTES) return;
            java.util.Arrays.sort(files,
                    (a, b) -> Long.compare(a.lastModified(), b.lastModified()));
            for (File f : files) {
                if (total <= MAX_DISK_BYTES) break;
                long len = f.length();
                if (f.delete()) total -= len;
            }
        } catch (Throwable t) {
            android.util.Log.w("MarkebStore", "image cache trim failed", t);
        }
    }

    private String sizedUrl(String url) {
        if (url == null || url.isEmpty()) return "";
        String u = url.trim();
        u = u.replaceAll("([?&])s=\\d+", "$1").replaceAll("([?&])size=\\d+", "$1");
        u = u.replace("?&", "?").replaceAll("[?&]$", "");
        if (u.contains("avatars.githubusercontent.com") || u.contains("github.com/")) {
            return u + (u.contains("?") ? "&" : "?") + "s=" + avatarSize;
        }
        return u;
    }

    private File cacheFile(String url) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(url.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return new File(cacheDir, sb.toString() + ".img");
        } catch (Exception e) {
            return null;
        }
    }

    /** Colourful letter avatar used as placeholder/fallback so a card
     *  never looks blank or stuck loading when the network image fails. */
    public static Bitmap letterAvatar(String label) {
        String letter = "?";
        if (label != null) {
            String t = label.trim();
            if (t.contains("/")) t = t.substring(t.indexOf('/') + 1);
            if (!t.isEmpty()) letter = t.substring(0, 1).toUpperCase();
        }
        Bitmap cachedLetter = LETTER_CACHE.get(letter);
        if (cachedLetter != null) return cachedLetter;
        int[] palette = {0xFF7C6FA6, 0xFF4E8FA6, 0xFFB46A8A, 0xFF4E9A82,
                0xFFC07A4A, 0xFF5B7FB4, 0xFF8A6FB0, 0xFF4A9A94};
        int color = palette[Math.abs(letter.hashCode()) % palette.length];
        Bitmap bmp = Bitmap.createBitmap(144, 144, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(bmp);
        Paint bg = new Paint(Paint.ANTI_ALIAS_FLAG);
        bg.setColor(color);
        canvas.drawRect(0, 0, 144, 144, bg);
        Paint fg = new Paint(Paint.ANTI_ALIAS_FLAG);
        fg.setColor(0xFFFFFFFF);
        fg.setTextSize(72f);
        fg.setFakeBoldText(true);
        fg.setTextAlign(Paint.Align.CENTER);
        Paint.FontMetrics fm = fg.getFontMetrics();
        canvas.drawText(letter, 72f, 72f - (fm.ascent + fm.descent) / 2f, fg);
        LETTER_CACHE.put(letter, bmp);
        return bmp;
    }

    /** Load with a letter-avatar placeholder/fallback and an optional
     *  fallback URL (e.g. github.com/owner.png) tried on failure. */
    public void loadWithFallback(String rawUrl, String fallbackUrl,
                                 String label, final ImageView view) {
        try {
            view.setImageBitmap(letterAvatar(label));
        } catch (Throwable ignored) {}
        final String primary = sizedUrl(rawUrl);
        if (primary.isEmpty()) {
            if (fallbackUrl != null && !fallbackUrl.isEmpty()) load(fallbackUrl, view);
            return;
        }
        view.setTag(primary);
        synchronized (memory) {
            Bitmap cached = memory.get(primary);
            if (cached != null) { view.setImageBitmap(cached); return; }
        }
        if (!inFlight.add(primary)) {
            addWaiter(primary, view, fallbackUrl);
            return;
        }
        pool.execute(() -> {
            Bitmap bmp = null;
            try {
                bmp = loadBlocking(primary);
                if (bmp == null && fallbackUrl != null && !fallbackUrl.isEmpty()) {
                    String fb = sizedUrl(fallbackUrl);
                    if (!fb.equals(primary)) bmp = loadBlocking(fb);
                }
            } catch (Throwable ignored) {
            }
            if (bmp != null) {
                synchronized (memory) { memory.put(primary, bmp); }
                failures.remove(primary);
                inFlight.remove(primary);
                post(view, primary, bmp);
                notifyWaiters(primary, bmp);
            } else {
                failures.put(primary, System.currentTimeMillis());
                inFlight.remove(primary);
                notifyWaiters(primary, null);
            }
            // On total failure the letter avatar stays: never blank/stuck.
        });
    }

    public void load(String rawUrl, final ImageView view) {
        try {
            loadInternal(rawUrl, view);
        } catch (Throwable ignored) {
            try {
                view.setImageDrawable(new ColorDrawable(PLACEHOLDER));
            } catch (Throwable ignored2) {
            }
        }
    }

    private void loadInternal(String rawUrl, final ImageView view) {
        final String url = sizedUrl(rawUrl);
        view.setTag(url);
        if (url.isEmpty()) {
            view.setImageDrawable(new ColorDrawable(PLACEHOLDER));
            return;
        }
        synchronized (memory) {
            Bitmap cached = memory.get(url);
            if (cached != null) {
                view.setImageBitmap(cached);
                return;
            }
        }
        view.setImageDrawable(new ColorDrawable(PLACEHOLDER));
        if (!inFlight.add(url)) {
            addWaiter(url, view, null);
            return;
        }
        pool.execute(() -> {
            Bitmap bmp = null;
            try {
                Long failedAt = failures.get(url);
                if (failedAt == null
                        || System.currentTimeMillis() - failedAt > 120000) {
                    bmp = loadBlocking(url);
                }
            } catch (Throwable ignored) {
            }
            if (bmp != null) {
                synchronized (memory) {
                    memory.put(url, bmp);
                }
                failures.remove(url);
                inFlight.remove(url);
                post(view, url, bmp);
                notifyWaiters(url, bmp);
            } else {
                failures.put(url, System.currentTimeMillis());
                inFlight.remove(url);
                notifyWaiters(url, null);
            }
        });
    }

    private void post(final ImageView view, final String url, final Bitmap bmp) {
        activity.runOnUiThread(() -> {
            if (activity.isFinishing() || activity.isDestroyed()) return;
            if (url.equals(view.getTag())) {
                view.setImageBitmap(bmp);
            }
        });
    }

    static boolean isAllowedImageUrl(String url) {
        try {
            URL u = new URL(url);
            if (!"https".equals(u.getProtocol()) || u.getUserInfo() != null
                    || (u.getPort() != -1 && u.getPort() != 443)) return false;
            String h = u.getHost().toLowerCase(java.util.Locale.US);
            return h.equals("avatars.githubusercontent.com")
                    || h.equals("github.com")
                    || h.equals("raw.githubusercontent.com")
                    || h.equals("camo.githubusercontent.com")
                    || h.equals("f-droid.org")
                    || h.equals("gitlab.com")
                    || h.equals("codeberg.org")
                    || h.equals("img.youtube.com") || h.equals("i.duckduckgo.com")
                    || h.endsWith(".githubusercontent.com");
        } catch (Exception e) { return false; }
    }

    private Bitmap loadBlocking(String url) {
        Bitmap first = loadBlockingOnce(url);
        if (first != null) return first;
        // One retry for transient network failures.
        try { Thread.sleep(400); } catch (InterruptedException ignored) {}
        return loadBlockingOnce(url);
    }

    private Bitmap loadBlockingOnce(String url) {
        File file = cacheFile(url);
        try {
            if (file != null && file.isFile() && file.length() > 0) {
                Bitmap bmp = decodeFileSampled(file.getAbsolutePath(),
                        maxDimFor(url));
                if (bmp != null) { file.setLastModified(System.currentTimeMillis()); return bmp; }
                file.delete();
            }
        } catch (Exception ignored) {
        }
        HttpURLConnection conn = null;
        try {
            if (!isAllowedImageUrl(url)) return null; // initial host too, not only redirects
            WowSecurity.recordDestination(url);
            conn = (HttpURLConnection) new URL(url).openConnection();
            conn.setConnectTimeout(6000);
            conn.setReadTimeout(9000);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("User-Agent", "MarkebStore/1.0 (Android)");
            conn.setRequestProperty("Accept", "image/*");
            int code = conn.getResponseCode();
            // v52: github.com/owner.png (the fallback for seeded repos
            // like Mihon/NewPipe) answers 302 to
            // avatars.githubusercontent.com. Follow redirects manually,
            // HTTPS only, exact known image hosts only, max 4 hops -
            // this was why app icons stayed letter placeholders.
            int hops = 0;
            while ((code == 301 || code == 302 || code == 303
                    || code == 307 || code == 308) && hops < 4) {
                String loc = conn.getHeaderField("Location");
                java.net.URL base = conn.getURL();
                conn.disconnect();
                if (loc == null) return null;
                try { loc = new java.net.URL(base, loc).toString(); }
                catch (Exception e) { return null; }
                if (!isAllowedImageUrl(loc)) return null;
                WowSecurity.recordDestination(loc);
                conn = (HttpURLConnection) new URL(loc).openConnection();
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(9000);
                conn.setInstanceFollowRedirects(false);
                conn.setRequestProperty("User-Agent", "MarkebStore/1.0 (Android)");
                conn.setRequestProperty("Accept", "image/*");
                code = conn.getResponseCode();
                hops++;
            }
            if (code < 200 || code >= 300) return null;
            byte[] data;
            try (InputStream in = conn.getInputStream()) {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    if (out.size() > 4 * 1024 * 1024) return null;
                }
                data = out.toByteArray();
            }
            Bitmap bmp = decodeSampled(data, maxDimFor(url));
            if (bmp == null) return null;
            if (file != null) {
                try {
                    if (!cacheDir.exists()) cacheDir.mkdirs();
                    try (FileOutputStream fos = new FileOutputStream(file)) {
                        fos.write(data);
                    }
                    if (diskCacheBytes() > MAX_DISK_BYTES) trimDiskCache();
                } catch (Exception ignored) {
                }
            }
            return bmp;
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private int maxDimFor(String url) {
        // Avatars render at <=118dp; decoding 900px for them wasted
        // memory/CPU on the A05s. Screenshots keep the larger cap.
        return url != null && (url.contains("avatars.githubusercontent.com")
                || url.contains("github.com/")) ? 256 : 900;
    }

    private static Bitmap decodeFileSampled(String path, int maxDim) {
        try {
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            BitmapFactory.decodeFile(path, bounds);
            int sample = 1;
            while (bounds.outWidth / (sample * 2) >= maxDim
                    || bounds.outHeight / (sample * 2) >= maxDim) {
                sample *= 2;
                if (sample >= 16) break;
            }
            BitmapFactory.Options opts = new BitmapFactory.Options();
            opts.inSampleSize = sample;
            return BitmapFactory.decodeFile(path, opts);
        } catch (Throwable e) { return null; }
    }

    private static Bitmap decodeSampled(byte[] data, int maxDim) {
        try {
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            BitmapFactory.decodeByteArray(data, 0, data.length, bounds);
            int sample = 1;
            while (bounds.outWidth / (sample * 2) >= maxDim
                    || bounds.outHeight / (sample * 2) >= maxDim) {
                sample *= 2;
                if (sample >= 16) break;
            }
            BitmapFactory.Options opts = new BitmapFactory.Options();
            opts.inSampleSize = sample;
            return BitmapFactory.decodeByteArray(data, 0, data.length, opts);
        } catch (Throwable e) {
            return null;
        }
    }

    public void clearMemory() {
        synchronized (memory) {
            memory.clear();
        }
    }

    public long diskCacheBytes() {
        long total = 0;
        try {
            File[] files = cacheDir.listFiles();
            if (files != null) for (File f : files) total += f.length();
        } catch (Exception ignored) {
        }
        return total;
    }

    public void clearDiskCache() {
        clearMemory();
        try {
            File[] files = cacheDir.listFiles();
            if (files != null) for (File f : files) f.delete();
        } catch (Exception ignored) {
        }
    }
}
