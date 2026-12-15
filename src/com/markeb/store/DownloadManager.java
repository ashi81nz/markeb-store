package com.markeb.store;

import android.content.ContentResolver;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.NetworkRequest;
import android.os.Build;
import android.util.Log;
import android.net.Uri;
import android.provider.DocumentsContract;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;

/**
 * Built-in IDM+-style segmented download manager (framework only, minSdk 21).
 *
 * <p>Downloads are probed with a {@code Range: bytes=0-0} request, redirects are
 * followed manually (no Authorization header is ever sent), and when the server
 * supports ranges and the file is larger than 1 MB the body is fetched with
 * several parallel Range connections writing into a {@code .part} file in
 * app-private storage. Otherwise a single connection is used.</p>
 *
 * <p>Task and segment progress is persisted in SharedPreferences as JSON, so a
 * paused/failed download can be resumed after the app process restarts.
 * At most {@value #MAX_CONCURRENT} downloads run at the same time; the rest
 * stay queued and are started automatically.</p>
 *
 * <p>All public methods are thread-safe and safe to call from the UI thread.
 * {@link Listener#onUpdate(Task)} may be called from background threads, at
 * most about 4 times per second for progress plus once per status change;
 * listeners that touch UI must post to the main thread themselves.</p>
 *
 * <p>Conventions: {@link Task#total} is -1 while the size is unknown,
 * {@link Task#etaSeconds} is -1 while unknown and 0 when completed.</p>
 */
public class DownloadManager {

    public static final String STATUS_QUEUED = "queued";
    public static final String STATUS_DOWNLOADING = "downloading";
    public static final String STATUS_PAUSED = "paused";
    public static final String STATUS_COMPLETED = "completed";
    public static final String STATUS_FAILED = "failed";
    public static final String STATUS_CANCELLED = "cancelled";

    private static final int MAX_CONCURRENT = 2;
    private static final long SEGMENT_THRESHOLD_BYTES = 1024L * 1024L; // 1 MB
    private static final int BUFFER_BYTES = 64 * 1024;
    private static final int MAX_SEGMENT_RETRIES = 2;
    private static final long NOTIFY_INTERVAL_MS = 250L;
    private static final long PERSIST_INTERVAL_MS = 2000L;
    private static final String PREFS_NAME = "github_store_downloads";
    private static final String PREFS_KEY_TASKS = "tasks_v1";

    public interface Listener {
        /** May be called from background threads. */
        void onUpdate(Task task);
    }

    public static class Task {
        public volatile String id;
        public volatile String url;
        public volatile String fileName;
        public volatile String repo;
        public volatile String tag;
        /** One of queued / downloading / paused / completed / failed / cancelled. */
        public volatile String status;
        public volatile String error;
        /** SAF document Uri string when saved via a tree Uri, otherwise "". */
        public volatile String destUri;
        /** Total bytes, or -1 while unknown. */
        public volatile long total;
        public volatile long downloaded;
        public volatile double speedBps;
        /** Estimated seconds remaining, -1 while unknown, 0 when completed. */
        public volatile long etaSeconds;
        /** Final file (or the internal copy when destUri is set); null until completed. */
        public volatile File destFile;
        /** Expected "sha256:<hex>" digest from the release, or "". */
        public volatile String expectedDigest = "";
        public volatile String sha256 = "";
    }

    // ------------------------------------------------------------------ internals

    private static class Segment {
        long start;
        long end; // inclusive, -1 = unknown (single-connection stream)
        long downloaded;

        Segment(long start, long end, long downloaded) {
            this.start = start;
            this.end = end;
            this.downloaded = downloaded;
        }

        long length() {
            return end >= start ? end - start + 1 : -1;
        }

        boolean isComplete() {
            long len = length();
            return len >= 0 && downloaded >= len;
        }
    }

    private static class Internal {
        final Task task = new Task();
        Listener listener;
        List<Segment> segments = new ArrayList<>();
        File partFile;
        String treeUri = "";
        String destDirPath = "";
        String finalUrl;
        String etag = "";
        String lastModified = "";
        boolean rangeSupported;
        boolean preallocated;
        boolean workerActive;
        volatile boolean pauseRequested;
        volatile boolean cancelRequested;
        boolean resumePending;
        volatile String segmentFailure;
        final Set<HttpURLConnection> activeConnections =
                Collections.newSetFromMap(new ConcurrentHashMap<HttpURLConnection, Boolean>());
        final Object probeLock = new Object();
        long lastNotifyMs;
        long lastPersistMs;
        long lastSpeedMs;
        long lastSpeedBytes;

        Internal(String id) {
            task.id = id;
        }
    }

    private static class ProbeResult {
        String finalUrl;
        long total = -1;
        boolean rangeSupported;
        String etag = "";
        String lastModified = "";
    }

    private static class HttpStatusException extends IOException {
        private static final long serialVersionUID = 1L;
        final int code;

        HttpStatusException(int code, String url) {
            super("HTTP " + code + " for " + url);
            this.code = code;
        }
    }

    private static class AbortException extends Exception {
        private static final long serialVersionUID = 1L;

        AbortException() {
            super("aborted");
        }
    }

    private final Object lock = new Object();
    private final Map<String, Internal> internals = new LinkedHashMap<>();
    private final Context appContext;
    private final SharedPreferences prefs;
    private final File downloadsDir;
    private int threads;
    private int running;
    private volatile int maxConcurrent = MAX_CONCURRENT;
    private volatile long speedLimitBps = 0; // 0 = unlimited
    private volatile boolean wifiOnly = false;
    private volatile int scheduledHour = -1; // -1 = off, else 0..23
    private volatile long maxDownloadBytes = 2L * 1024L * 1024L * 1024L;
    private final java.util.concurrent.atomic.AtomicLong throttleWindowBytes =
            new java.util.concurrent.atomic.AtomicLong();
    private volatile long throttleWindowStart = System.currentTimeMillis();

    public void setMaxConcurrent(int value) {
        maxConcurrent = Math.max(1, Math.min(4, value));
        schedule();
    }
    public int getMaxConcurrent() { return maxConcurrent; }
    public void setSpeedLimitBps(long bps) { speedLimitBps = Math.max(0, bps); }
    /** Global hard cap; 0 in settings means the 2 GiB safety default. */
    public void setMaxDownloadBytes(long bytes) {
        maxDownloadBytes = bytes > 0 ? bytes : 2L * 1024L * 1024L * 1024L;
    }
    public long getMaxDownloadBytes() { return maxDownloadBytes; }
    private void enforceSizeCap(long bytes) throws IOException {
        if (bytes > maxDownloadBytes) {
            throw new IOException("Download exceeds the configured size limit ("
                    + maxDownloadBytes + " bytes)");
        }
    }
    public long getSpeedLimitBps() { return speedLimitBps; }
    public void setWifiOnly(boolean value) {
        wifiOnly = value;
        if (value && !isOnWifi()) {
            // Pause active downloads now; queued ones wait for Wi-Fi and
            // the NetworkCallback reschedules them when it arrives.
            for (Task t : tasks()) {
                if (STATUS_DOWNLOADING.equals(t.status)) pause(t.id);
            }
        }
        schedule();
    }
    private boolean isOnWifi() {
        try {
            ConnectivityManager cm = (ConnectivityManager)
                    appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return false;
            if (Build.VERSION.SDK_INT >= 23) {
                Network network = cm.getActiveNetwork();
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                return caps != null && caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_WIFI);
            }
            NetworkInfo info = cm.getActiveNetworkInfo();
            return info != null && info.isConnected()
                    && info.getType() == ConnectivityManager.TYPE_WIFI;
        } catch (Throwable t) {
            Log.w("MarkebStore", "wifi check failed", t);
            return false;
        }
    }
    public boolean isWifiOnly() { return wifiOnly; }
    public void setScheduledHour(int hour) {
        scheduledHour = (hour < 0 || hour > 23) ? -1 : hour;
        if (scheduledHour >= 0) {
            AppJobs.scheduleDownloadWake(appContext, scheduledHour);
        }
        schedule();
    }
    public int getScheduledHour() { return scheduledHour; }

    private boolean downloadsAllowedNow() {
        try {
            if (scheduledHour >= 0) {
                int hour = java.util.Calendar.getInstance()
                        .get(java.util.Calendar.HOUR_OF_DAY);
                if (hour != scheduledHour) return false;
            }
            if (wifiOnly) {
                ConnectivityManager cm = (ConnectivityManager)
                        appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) {
                    boolean wifi;
                    if (android.os.Build.VERSION.SDK_INT >= 23) {
                        android.net.Network network = cm.getActiveNetwork();
                        android.net.NetworkCapabilities caps =
                                cm.getNetworkCapabilities(network);
                        wifi = caps != null && caps.hasTransport(
                                android.net.NetworkCapabilities.TRANSPORT_WIFI);
                    } else {
                        NetworkInfo info = cm.getActiveNetworkInfo();
                        wifi = info != null && info.isConnected()
                                && info.getType() == ConnectivityManager.TYPE_WIFI;
                    }
                    if (!wifi) return false;
                }
            }
        } catch (Throwable ignored) {}
        return true;
    }

    /** Global speed-limit throttle, called after each chunk write. */
    private void throttle(Internal in, int bytes) {
        long limit = speedLimitBps;
        if (limit <= 0) return;
        long now = System.currentTimeMillis();
        synchronized (throttleWindowBytes) {
            if (now - throttleWindowStart >= 1000) {
                throttleWindowStart = now;
                throttleWindowBytes.set(0);
            }
            long used = throttleWindowBytes.addAndGet(bytes);
            if (used > limit) {
                long waitMs = 1000 - (now - throttleWindowStart);
                if (waitMs > 0) sleepCheckingFlags(in, Math.min(waitMs, 1000));
                throttleWindowStart = System.currentTimeMillis();
                throttleWindowBytes.set(0);
            }
        }
    }


    private static volatile DownloadManager instance;
    public static DownloadManager instance() { return instance; }
    public int activeCount() {
        int n = 0;
        for (Task t : tasks()) {
            if (STATUS_DOWNLOADING.equals(t.status)
                    || STATUS_QUEUED.equals(t.status)) n++;
        }
        return n;
    }
    public void pauseAllActive() {
        for (Task t : tasks()) {
            if (STATUS_DOWNLOADING.equals(t.status)
                    || STATUS_QUEUED.equals(t.status)) pause(t.id);
        }
    }
    public void resumeQueued() { schedule(); }

    public DownloadManager(Context context, int threads) {
        Context app = context.getApplicationContext();
        this.appContext = app != null ? app : context;
        this.threads = clampThreads(threads);
        this.downloadsDir = resolveDownloadsDir(this.appContext);
        this.prefs = this.appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        loadPersisted();
        instance = this;
        registerNetworkCallback();
        // Queued tasks from a previous session resume their place in the queue.
        schedule();
    }

    private void registerNetworkCallback() {
        try {
            if (Build.VERSION.SDK_INT < 21) return;
            ConnectivityManager cm = (ConnectivityManager)
                    appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return;
            ConnectivityManager.NetworkCallback callback =
                    new ConnectivityManager.NetworkCallback() {
                        @Override public void onAvailable(Network network) { schedule(); }
                        @Override public void onCapabilitiesChanged(Network network,
                                NetworkCapabilities caps) { schedule(); }
                        @Override public void onLost(Network network) { schedule(); }
                    };
            if (Build.VERSION.SDK_INT >= 24) {
                cm.registerDefaultNetworkCallback(callback);
            } else {
                cm.registerNetworkCallback(new NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .build(), callback);
            }
        } catch (Throwable t) {
            Log.w("MarkebStore", "network callback registration failed", t);
        }
    }

    private static File resolveDownloadsDir(Context context) {
        File base = null;
        try {
            base = context.getExternalFilesDir(null);
        } catch (Throwable ignored) {
            // fall through to internal storage
        }
        if (base == null) {
            base = context.getFilesDir();
        }
        File dir = new File(base, "downloads");
        if (!dir.isDirectory()) {
            dir.mkdirs();
        }
        if (!dir.isDirectory()) {
            File fallback = new File(context.getFilesDir(), "downloads");
            fallback.mkdirs();
            return fallback;
        }
        return dir;
    }

    private static int clampThreads(int value) {
        if (value < 1) return 1;
        if (value > 8) return 8;
        return value;
    }

    // ------------------------------------------------------------------ public API

    /**
     * Queues a download. {@code destDir} is used when {@code treeUri} is empty;
     * when {@code treeUri} is a SAF tree Uri string the finished file is copied
     * into that tree and {@link Task#destUri} is set. Either may be null/empty,
     * in which case the app-private downloads directory is used.
     */
    public Task enqueue(String url, String fileName, String repo, String tag,
                        File destDir, String treeUri, Listener listener) {
        return enqueue(url, fileName, repo, tag, destDir, treeUri, listener, "");
    }

    public Task enqueue(String url, String fileName, String repo, String tag,
                        File destDir, String treeUri, Listener listener,
                        String expectedDigest) {
        return enqueue(url, fileName, repo, tag, destDir, treeUri,
                listener, expectedDigest, false);
    }

    /** Enqueue atomically paused (imports must never auto-start). */
    public Task enqueuePaused(String url, String fileName, String repo,
                              String tag, File destDir, String treeUri,
                              String expectedDigest) {
        return enqueue(url, fileName, repo, tag, destDir, treeUri, null,
                expectedDigest, true);
    }

    private Task enqueue(String url, String fileName, String repo, String tag,
                        File destDir, String treeUri, Listener listener,
                        String expectedDigest, boolean startPaused) {
        Internal in = new Internal(UUID.randomUUID().toString());
        Task t = in.task;
        t.url = url == null ? "" : url;
        t.fileName = sanitizeFileName(fileName);
        t.repo = repo == null ? "" : repo;
        t.tag = tag == null ? "" : tag;
        t.status = startPaused ? STATUS_PAUSED : STATUS_QUEUED;
        t.error = "";
        t.destUri = "";
        t.total = -1;
        t.downloaded = 0;
        t.speedBps = 0;
        t.etaSeconds = -1;
        t.destFile = null;
        t.expectedDigest = expectedDigest == null ? "" : expectedDigest.trim();
        t.sha256 = "";
        in.listener = listener;
        in.treeUri = treeUri == null ? "" : treeUri.trim();
        in.destDirPath = destDir == null ? "" : destDir.getAbsolutePath();
        in.partFile = new File(downloadsDir, in.task.id + ".part");
        synchronized (lock) {
            internals.put(t.id, in);
        }
        persist();
        notifyForce(in);
        if (!startPaused) schedule();
        return t;
    }

    /** Pauses a queued or downloading task, keeping partial data for resume. */
    public void pause(String id) {
        Internal in = find(id);
        if (in == null) return;
        boolean changed = false;
        synchronized (lock) {
            String s = in.task.status;
            if (STATUS_DOWNLOADING.equals(s) || (STATUS_QUEUED.equals(s) && in.workerActive)) {
                in.pauseRequested = true;
                in.resumePending = false;
                in.task.status = STATUS_PAUSED;
                in.task.speedBps = 0;
                in.task.etaSeconds = -1;
                changed = true;
            } else if (STATUS_QUEUED.equals(s)) {
                in.task.status = STATUS_PAUSED;
                in.task.speedBps = 0;
                in.task.etaSeconds = -1;
                changed = true;
            }
        }
        if (changed) {
            disconnectActive(in);
            persist();
            notifyForce(in);
        }
    }

    /** Resumes a paused or failed task from its persisted segment offsets. */
    public void resume(String id, Listener listener) {
        requeue(id, listener, false);
    }

    /**
     * Retries a failed task keeping partial data, restarts a cancelled task
     * from scratch, and re-downloads a completed task from scratch.
     */
    public void retry(String id, Listener listener) {
        requeue(id, listener, true);
    }

    private void requeue(String id, Listener listener, boolean isRetry) {
        Internal in = find(id);
        if (in == null) return;
        boolean changed = false;
        synchronized (lock) {
            if (listener != null) {
                in.listener = listener;
            }
            String s = in.task.status;
            if (STATUS_DOWNLOADING.equals(s) || STATUS_QUEUED.equals(s)) {
                // Already on its way; listener above is updated.
            } else if (STATUS_COMPLETED.equals(s) && !isRetry) {
                // Nothing to resume.
            } else {
                if (STATUS_COMPLETED.equals(s) || STATUS_CANCELLED.equals(s)) {
                    if (!in.workerActive) {
                        resetProgressLocked(in, true);
                    }
                    // If a cancel is still unwinding, the worker resets
                    // progress before the pending resume starts.
                }
                in.task.error = "";
                in.task.speedBps = 0;
                in.task.etaSeconds = -1;
                in.task.status = STATUS_QUEUED;
                if (in.workerActive) {
                    in.resumePending = true;
                } else {
                    in.pauseRequested = false;
                    in.cancelRequested = false;
                    in.resumePending = false;
                }
                changed = true;
            }
        }
        if (changed) {
            persist();
            notifyForce(in);
            schedule();
        } else {
            notifyForce(in);
        }
    }

    /** Cancels a task and deletes its partial data. Completed tasks are left alone. */
    public void cancel(String id) {
        Internal in = find(id);
        if (in == null) return;
        boolean changed = false;
        synchronized (lock) {
            String s = in.task.status;
            if (!STATUS_COMPLETED.equals(s) && !STATUS_CANCELLED.equals(s)) {
                in.cancelRequested = true;
                in.pauseRequested = false;
                in.resumePending = false;
                in.task.status = STATUS_CANCELLED;
                in.task.speedBps = 0;
                in.task.etaSeconds = 0;
                if (!in.workerActive) {
                    resetProgressLocked(in, true);
                    in.task.destUri = "";
                    in.task.destFile = null;
                }
                // If a worker is active it deletes the .part file and resets
                // progress in its cleanup, after segment threads have stopped.
                changed = true;
            }
        }
        if (changed) {
            disconnectActive(in);
            persist();
            notifyForce(in);
            schedule();
        }
    }

    /** Snapshot of all known tasks, oldest first. Task objects are live. */
    public List<Task> tasks() {
        synchronized (lock) {
            List<Task> out = new ArrayList<>(internals.size());
            for (Internal in : internals.values()) {
                out.add(in.task);
            }
            return out;
        }
    }

    /** Removes a task from the list (and its partial file). */
    public void delete(String id) {
        Internal in = find(id);
        if (in == null) return;
        cancel(id);
        synchronized (lock) { internals.remove(id); }
        try {
            if (in.partFile != null && in.partFile.exists()) in.partFile.delete();
        } catch (Throwable ignored) {}
        persist();
    }

    /** Removes completed/cancelled/failed tasks from the list. */
    public void clearFinished() {
        java.util.List<String> ids = new ArrayList<>();
        synchronized (lock) {
            for (Internal in : internals.values()) {
                String st = in.task.status;
                if (STATUS_COMPLETED.equals(st) || STATUS_CANCELLED.equals(st)
                        || STATUS_FAILED.equals(st)) ids.add(in.task.id);
            }
        }
        for (String id : ids) delete(id);
    }

    /** Segment count for new downloads, clamped to 1..8. */
    public void setThreads(int threads) {
        synchronized (lock) {
            this.threads = clampThreads(threads);
        }
    }

    public int getThreads() {
        synchronized (lock) {
            return threads;
        }
    }

    private Internal find(String id) {
        if (id == null) return null;
        synchronized (lock) {
            return internals.get(id);
        }
    }

    /** Caller must hold lock. Deletes the .part file when deletePart is true. */
    private void resetProgressLocked(Internal in, boolean deletePart) {
        in.segments = new ArrayList<>();
        in.task.downloaded = 0;
        in.task.total = -1;
        in.preallocated = false;
        in.finalUrl = null;
        if (deletePart && in.partFile != null && in.partFile.exists()) {
            in.partFile.delete();
        }
    }

    // ------------------------------------------------------------------ queue / worker

    private void schedule() {
        List<Internal> started = new ArrayList<>();
        synchronized (lock) {
            while (running < maxConcurrent && downloadsAllowedNow()) {
                Internal next = null;
                for (Internal in : internals.values()) {
                    if (STATUS_QUEUED.equals(in.task.status) && !in.workerActive) {
                        next = in;
                        break;
                    }
                }
                if (next == null) break;
                next.task.status = STATUS_DOWNLOADING;
                next.task.error = "";
                next.pauseRequested = false;
                next.cancelRequested = false;
                next.resumePending = false;
                next.workerActive = true;
                running++;
                started.add(next);
                final Internal toRun = next;
                Thread worker = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        runWorker(toRun);
                    }
                }, "gh-download-" + next.task.id.substring(0, Math.min(8, next.task.id.length())));
                worker.setDaemon(true);
                worker.start();
            }
        }
        if (!started.isEmpty()) DownloadService.ensureRunning(appContext);
        for (Internal in : started) {
            notifyForce(in);
        }
        if (!started.isEmpty()) {
            persist();
        }
    }

    private void runWorker(Internal in) {
        try {
            doDownload(in);
        } catch (Throwable t) {
            // doDownload handles its own errors; this is only a safety net so a
            // bug can never wedge the queue.
            if (!in.pauseRequested && !in.cancelRequested) {
                synchronized (lock) {
                    in.task.status = STATUS_FAILED;
                    in.task.error = errorMessage(t);
                    in.task.speedBps = 0;
                    in.task.etaSeconds = -1;
                }
                persist();
                notifyForce(in);
            }
        } finally {
            String before;
            String after;
            synchronized (lock) {
                before = in.task.status;
                in.workerActive = false;
                running--;
                if (in.cancelRequested) {
                    resetProgressLocked(in, true);
                    in.task.destUri = "";
                    in.task.destFile = null;
                    in.task.speedBps = 0;
                    in.task.etaSeconds = 0;
                    if (in.resumePending) {
                        in.cancelRequested = false;
                        in.pauseRequested = false;
                        in.resumePending = false;
                        in.task.error = "";
                        in.task.status = STATUS_QUEUED;
                    } else {
                        in.task.status = STATUS_CANCELLED;
                    }
                } else if (in.resumePending) {
                    in.resumePending = false;
                    in.pauseRequested = false;
                    in.task.error = "";
                    in.task.status = STATUS_QUEUED;
                } else if (in.pauseRequested
                        && !STATUS_COMPLETED.equals(in.task.status)
                        && !STATUS_FAILED.equals(in.task.status)) {
                    in.task.status = STATUS_PAUSED;
                }
                if (!STATUS_DOWNLOADING.equals(in.task.status)) {
                    in.task.speedBps = 0;
                }
                after = in.task.status;
            }
            persist();
            if (!after.equals(before)) {
                notifyForce(in);
            }
            schedule();
        }
    }

    private void doDownload(Internal in) {
        synchronized (lock) {
            in.segmentFailure = null;
            in.task.error = "";
            in.task.speedBps = 0;
            in.task.etaSeconds = -1;
            in.lastSpeedBytes = in.task.downloaded;
            in.lastSpeedMs = System.currentTimeMillis();
            in.lastNotifyMs = 0;
        }
        try {
            if (!isAlreadyComplete(in)) {
                ProbeResult probe = probe(in);
                if (in.pauseRequested || in.cancelRequested) return;
                synchronized (lock) {
                    applyProbeLocked(in, probe);
                }
                notifyForce(in);
                if (in.pauseRequested || in.cancelRequested) return;
                runSegments(in);
                if (in.pauseRequested || in.cancelRequested) return;
                verifyComplete(in);
            }
            finalizeDownload(in);
        } catch (AbortException e) {
            // Pause/cancel: status was already set by pause()/cancel() and the
            // worker cleanup settles it. Partial data stays on disk.
        } catch (Exception e) {
            if (in.pauseRequested || in.cancelRequested) return;
            synchronized (lock) {
                in.task.status = STATUS_FAILED;
                in.task.error = errorMessage(e);
                in.task.speedBps = 0;
                in.task.etaSeconds = -1;
            }
            persist();
            notifyForce(in);
        }
    }

    /** True when every byte is already on disk (e.g. retry after a SAF copy failed). */
    private boolean isAlreadyComplete(Internal in) {
        synchronized (lock) {
            if (in.task.total < 0 || in.task.downloaded != in.task.total) return false;
            for (Segment s : in.segments) {
                if (!s.isComplete()) return false;
            }
            if (in.partFile != null && in.partFile.isFile()
                    && in.partFile.length() == in.task.total) {
                return true;
            }
            return in.task.destFile != null && in.task.destFile.isFile()
                    && in.task.destFile.length() == in.task.total;
        }
    }

    private void verifyComplete(Internal in) throws IOException {
        synchronized (lock) {
            recomputeDownloadedLocked(in);
            if (in.task.total >= 0 && in.task.downloaded != in.task.total) {
                throw new IOException("Download incomplete: " + in.task.downloaded
                        + " of " + in.task.total + " bytes");
            }
            if (in.task.total >= 0) {
                if (in.partFile == null || !in.partFile.isFile()) {
                    throw new IOException("Downloaded file is missing");
                }
                long len = in.partFile.length();
                if (len > in.task.total) {
                    RandomAccessFile raf = new RandomAccessFile(in.partFile, "rw");
                    try {
                        raf.setLength(in.task.total);
                    } finally {
                        raf.close();
                    }
                    len = in.partFile.length();
                }
                if (len != in.task.total) {
                    throw new IOException("File size mismatch: " + len
                            + " bytes, expected " + in.task.total);
                }
            }
        }
    }

    // ------------------------------------------------------------------ probing / planning

    private ProbeResult probe(Internal in) throws Exception {
        HttpURLConnection conn = openFollowing(in.task.url, "bytes=0-0", in);
        try {
            int code = conn.getResponseCode();
            ProbeResult result = new ProbeResult();
            result.finalUrl = conn.getURL().toString();
            String etag = conn.getHeaderField("ETag");
            result.etag = etag == null ? "" : etag.trim();
            String modified = conn.getHeaderField("Last-Modified");
            result.lastModified = modified == null ? "" : modified.trim();
            if (code == 206) {
                result.rangeSupported = true;
                result.total = parseContentRangeTotal(conn.getHeaderField("Content-Range"));
            } else if (code == 200) {
                // Server ignored the Range header: ranges are not usable.
                result.rangeSupported = false;
                result.total = parseLongHeader(conn.getHeaderField("Content-Length"));
            } else if (code == 416) {
                result.rangeSupported = true;
                result.total = parseContentRangeTotal(conn.getHeaderField("Content-Range"));
                if (result.total < 0) {
                    throw new HttpStatusException(code, in.task.url);
                }
            } else {
                throw new HttpStatusException(code, in.task.url);
            }
            enforceSizeCap(result.total);
            return result;
        } finally {
            in.activeConnections.remove(conn);
            conn.disconnect();
        }
    }

    /** Caller must hold lock. Decides segment layout and prepares the .part file. */
    private void applyProbeLocked(Internal in, ProbeResult probe) throws IOException {
        long oldTotal = in.task.total;
        in.finalUrl = probe.finalUrl;
        in.rangeSupported = probe.rangeSupported;
        in.task.total = probe.total;

        if (probe.total == 0) {
            in.segments = new ArrayList<>();
            in.task.downloaded = 0;
            preparePartFileLocked(in, 0);
            return;
        }

        // If the upstream file identity changed, old offsets are unsafe.
        if ((!probe.etag.isEmpty() && !in.etag.isEmpty()
                && !probe.etag.equals(in.etag))
                || (!probe.lastModified.isEmpty() && !in.lastModified.isEmpty()
                && !probe.lastModified.equals(in.lastModified)
                && probe.etag.isEmpty())) {
            in.segments = new ArrayList<>();
            in.task.downloaded = 0;
            in.etag = probe.etag;
            in.lastModified = probe.lastModified;
            createSegmentsLocked(in, probe);
            return;
        }
        if (!probe.etag.isEmpty()) in.etag = probe.etag;
        if (!probe.lastModified.isEmpty()) in.lastModified = probe.lastModified;
        boolean hasProgress = false;
        boolean segmentsValid = !in.segments.isEmpty();
        for (Segment s : in.segments) {
            if (s.downloaded > 0) hasProgress = true;
            if (s.start < 0 || s.downloaded < 0 || s.end < -1
                    || (s.length() >= 0 && s.downloaded > s.length())) {
                segmentsValid = false;
            }
        }
        if (segmentsValid && probe.total > 0 && in.segments.size() > 1) {
            long maxEnd = -1;
            for (Segment s : in.segments) maxEnd = Math.max(maxEnd, s.end);
            if (maxEnd != probe.total - 1) segmentsValid = false;
        }

        if (!segmentsValid) {
            in.segments = new ArrayList<>();
            in.task.downloaded = 0;
            createSegmentsLocked(in, probe);
            return;
        }

        if (oldTotal > 0 && probe.total > 0 && oldTotal != probe.total) {
            // The file changed upstream; old offsets are meaningless.
            in.segments = new ArrayList<>();
            in.task.downloaded = 0;
            createSegmentsLocked(in, probe);
            return;
        }

        if (!probe.rangeSupported && hasProgress) {
            // Cannot resume at an offset without range support: start over.
            in.segments = new ArrayList<>();
            in.task.downloaded = 0;
            createSegmentsLocked(in, probe);
            return;
        }

        // Resuming existing segments: make sure the .part file still matches.
        if (hasProgress && (in.partFile == null || !in.partFile.isFile())) {
            for (Segment s : in.segments) s.downloaded = 0;
            in.task.downloaded = 0;
            hasProgress = false;
            preparePartFileLocked(in, probe.total);
        } else if (probe.total > 0 && in.preallocated && in.partFile != null
                && in.partFile.isFile() && in.partFile.length() != probe.total) {
            if (in.partFile.length() > probe.total) {
                RandomAccessFile raf = new RandomAccessFile(in.partFile, "rw");
                try {
                    raf.setLength(probe.total);
                } finally {
                    raf.close();
                }
            } else {
                // Preallocated file shrank: segment data may be holes. Restart
                // the bytes (segment layout is kept).
                for (Segment s : in.segments) s.downloaded = 0;
                in.task.downloaded = 0;
                hasProgress = false;
                preparePartFileLocked(in, probe.total);
            }
        } else if (probe.total < 0 && in.segments.size() == 1 && in.partFile != null
                && in.partFile.isFile()) {
            Segment s = in.segments.get(0);
            long len = in.partFile.length();
            if (len > s.downloaded) {
                RandomAccessFile raf = new RandomAccessFile(in.partFile, "rw");
                try {
                    raf.setLength(s.downloaded);
                } finally {
                    raf.close();
                }
            } else if (len < s.downloaded) {
                s.downloaded = len;
            }
        }

        if (in.segments.size() == 1) {
            Segment s = in.segments.get(0);
            if (s.end < 0 && probe.total > 0) {
                s.end = probe.total - 1;
            }
            // A single remaining stream can be split for the rest of the file.
            if (probe.rangeSupported && probe.total > SEGMENT_THRESHOLD_BYTES
                    && threads > 1 && s.start == 0) {
                long done = s.downloaded;
                long remaining = probe.total - done;
                if (remaining > SEGMENT_THRESHOLD_BYTES) {
                    List<Segment> split = new ArrayList<>();
                    if (done > 0) {
                        split.add(new Segment(0, done - 1, done));
                    }
                    addSegmentRange(split, done, probe.total - 1, threads);
                    in.segments = split;
                    if (!in.preallocated) {
                        preparePartFileLocked(in, probe.total);
                    }
                }
            }
        }
        recomputeDownloadedLocked(in);
        in.lastSpeedBytes = in.task.downloaded;
        in.lastSpeedMs = System.currentTimeMillis();
    }

    /** Caller must hold lock. Builds a fresh segment layout and truncates .part. */
    private void createSegmentsLocked(Internal in, ProbeResult probe) throws IOException {
        List<Segment> segments = new ArrayList<>();
        if (probe.rangeSupported && probe.total > SEGMENT_THRESHOLD_BYTES && threads > 1) {
            addSegmentRange(segments, 0, probe.total - 1, threads);
        } else {
            segments.add(new Segment(0, probe.total > 0 ? probe.total - 1 : -1, 0));
        }
        in.segments = segments;
        in.task.downloaded = 0;
        preparePartFileLocked(in, probe.total);
        in.lastSpeedBytes = 0;
        in.lastSpeedMs = System.currentTimeMillis();
    }

    private static void addSegmentRange(List<Segment> out, long start, long end, int count) {
        long total = end - start + 1;
        int n = (int) Math.min(count, Math.max(1, total / (256L * 1024L)));
        long size = (total + n - 1) / n;
        for (long s = start; s <= end; s += size) {
            out.add(new Segment(s, Math.min(end, s + size - 1), 0));
        }
    }

    /** Caller must hold lock. Creates/truncates .part, preallocating when size is known. */
    private void preparePartFileLocked(Internal in, long total) throws IOException {
        if (in.partFile == null) {
            in.partFile = new File(downloadsDir, in.task.id + ".part");
        }
        File parent = in.partFile.getParentFile();
        if (parent != null && !parent.isDirectory()) {
            parent.mkdirs();
        }
        RandomAccessFile raf = new RandomAccessFile(in.partFile, "rw");
        try {
            raf.setLength(total > 0 ? total : 0);
            in.preallocated = total > 0;
        } catch (IOException e) {
            // Preallocation is an optimisation; segmented writes still work
            // without it (the file grows sparsely as segments land).
            in.preallocated = false;
            try {
                raf.setLength(0);
            } catch (IOException ignored) {
                // keep going; writes will surface any real storage error
            }
        } finally {
            raf.close();
        }
    }

    private void recomputeDownloadedLocked(Internal in) {
        if (in.segments.isEmpty()) return;
        long sum = 0;
        for (Segment s : in.segments) sum += s.downloaded;
        in.task.downloaded = sum;
    }

    // ------------------------------------------------------------------ segment downloads

    private void runSegments(final Internal in) throws Exception {
        List<Segment> pending = new ArrayList<>();
        synchronized (lock) {
            in.segmentFailure = null;
            for (Segment s : in.segments) {
                if (!s.isComplete()) pending.add(s);
            }
        }
        if (pending.isEmpty()) return;

        int poolSize;
        synchronized (lock) {
            poolSize = Math.max(1, Math.min(threads, pending.size()));
        }
        ExecutorService pool = Executors.newFixedThreadPool(poolSize, new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "gh-segment");
                t.setDaemon(true);
                return t;
            }
        });
        try {
            List<Future<String>> futures = new ArrayList<>();
            for (final Segment segment : pending) {
                futures.add(pool.submit(new java.util.concurrent.Callable<String>() {
                    @Override
                    public String call() {
                        return downloadSegment(in, segment);
                    }
                }));
            }
            String failure = null;
            for (Future<String> future : futures) {
                String result = future.get();
                if (result != null && failure == null) {
                    failure = result;
                }
            }
            if (in.pauseRequested || in.cancelRequested) return;
            if (failure != null) {
                throw new IOException(failure);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            disconnectActive(in);
            throw new IOException("Download interrupted");
        } finally {
            pool.shutdownNow();
        }
    }

    /** Returns null on success/abort, or an error message after all retries. */
    private String downloadSegment(Internal in, Segment segment) {
        for (int attempt = 0; attempt <= MAX_SEGMENT_RETRIES; attempt++) {
            if (in.pauseRequested || in.cancelRequested || in.segmentFailure != null) {
                return null;
            }
            if (segment.isComplete()) return null;
            String usedFinalUrl;
            synchronized (lock) {
                usedFinalUrl = in.finalUrl;
            }
            try {
                attemptSegment(in, segment, usedFinalUrl);
                return null;
            } catch (AbortException e) {
                return null;
            } catch (Exception e) {
                if (in.pauseRequested || in.cancelRequested) return null;
                if (attempt >= MAX_SEGMENT_RETRIES) {
                    String message = errorMessage(e);
                    if (in.segmentFailure == null) {
                        in.segmentFailure = message;
                    }
                    // Stop sibling segments; partial data is kept for retry.
                    disconnectActive(in);
                    return message;
                }
                // Signed asset URLs expire: refresh the final URL on auth-ish
                // failures before retrying the segment.
                if (e instanceof HttpStatusException) {
                    int code = ((HttpStatusException) e).code;
                    if (code == 401 || code == 403 || code == 410) {
                        refreshFinalUrl(in, usedFinalUrl);
                    }
                }
                if (!sleepCheckingFlags(in, attempt == 0 ? 500L : 1500L)) {
                    return null;
                }
            }
        }
        return null;
    }

    private void attemptSegment(Internal in, Segment segment, String finalUrl) throws Exception {
        long segLength = segment.length();
        if (segLength >= 0 && segment.downloaded >= segLength) return;
        long offset = segment.start + segment.downloaded;
        long remaining = segLength >= 0 ? segLength - segment.downloaded : -1;

        boolean rangeSupported;
        synchronized (lock) {
            rangeSupported = in.rangeSupported;
        }
        String rangeHeader = null;
        if (rangeSupported || offset > 0 || segment.start > 0) {
            rangeHeader = "bytes=" + offset + "-"
                    + (segment.end >= 0 ? String.valueOf(segment.end) : "");
        }

        String requestUrl = finalUrl != null ? finalUrl : in.task.url;
        HttpURLConnection conn = openFollowing(requestUrl, rangeHeader, in);
        try {
            int code = conn.getResponseCode();
            if (code == 416) {
                long total = parseContentRangeTotal(conn.getHeaderField("Content-Range"));
                synchronized (lock) {
                    if (total > 0 && in.task.total < 0) in.task.total = total;
                    if (segLength >= 0 && offset >= segment.start + segLength) {
                        segment.downloaded = segLength;
                        recomputeDownloadedLocked(in);
                        return;
                    }
                }
                throw new HttpStatusException(code, requestUrl);
            }
            if (code != 200 && code != 206) {
                throw new HttpStatusException(code, requestUrl);
            }
            if (code == 206) {
                String contentRange = conn.getHeaderField("Content-Range");
                long rangeStart = parseContentRangeStart(contentRange);
                if (rangeStart < 0) {
                    throw new IOException("Server sent 206 without a valid "
                            + "Content-Range start");
                }
                if (rangeStart != offset) {
                    throw new IOException("Server returned wrong range start "
                            + rangeStart + ", expected " + offset);
                }
                long rangeEnd = parseContentRangeEnd(contentRange);
                if (segment.end >= 0 && rangeEnd >= 0 && rangeEnd > segment.end) {
                    throw new IOException("Server returned range beyond segment");
                }
                long rangeTotal = parseContentRangeTotal(contentRange);
                synchronized (lock) {
                    if (rangeTotal > 0 && in.task.total > 0
                            && rangeTotal != in.task.total) {
                        throw new IOException("File size changed during download");
                    }
                }
            }
            String responseEtag = conn.getHeaderField("ETag");
            if (responseEtag != null && !responseEtag.trim().isEmpty()) {
                synchronized (lock) {
                    if (!in.etag.isEmpty()
                            && !in.etag.equals(responseEtag.trim())) {
                        throw new IOException("File changed during download (ETag)");
                    }
                    in.etag = responseEtag.trim();
                }
            }

            InputStream input = conn.getInputStream();
            try {
                if (code == 200 && offset > 0) {
                    // Server ignored Range and sent the whole file: skip ahead
                    // to this segment's offset, then read only its bytes.
                    skipFully(in, input, offset);
                }
                long maxToRead = remaining >= 0 ? remaining : Long.MAX_VALUE;
                RandomAccessFile raf = new RandomAccessFile(in.partFile, "rw");
                try {
                    raf.seek(offset);
                    byte[] buffer = new byte[BUFFER_BYTES];
                    while (maxToRead > 0) {
                        if (in.pauseRequested || in.cancelRequested
                                || in.segmentFailure != null) {
                            throw new AbortException();
                        }
                        int want = (int) Math.min(buffer.length, maxToRead);
                        int read = input.read(buffer, 0, want);
                        if (read < 0) break;
                        if (read == 0) continue;
                        synchronized (lock) {
                            enforceSizeCap(in.task.downloaded + read);
                        }
                        raf.write(buffer, 0, read);
                        maxToRead -= read;
                        throttle(in, read);
                        synchronized (lock) {
                            segment.downloaded += read;
                            recomputeDownloadedLocked(in);
                            updateSpeedLocked(in);
                        }
                        notifyProgress(in);
                        persistProgress(in);
                    }
                } finally {
                    raf.close();
                }
            } finally {
                try {
                    input.close();
                } catch (IOException ignored) {
                }
            }

            if (in.pauseRequested || in.cancelRequested || in.segmentFailure != null) {
                throw new AbortException();
            }
            synchronized (lock) {
                if (segLength >= 0 && segment.downloaded < segLength) {
                    throw new IOException("Connection closed early at "
                            + segment.downloaded + " of " + segLength
                            + " bytes in one segment");
                }
                if (segLength < 0) {
                    // Unknown-size stream reached EOF: now the size is known.
                    recomputeDownloadedLocked(in);
                    in.task.total = in.task.downloaded;
                    segment.end = segment.downloaded > 0
                            ? segment.start + segment.downloaded - 1 : -1;
                    in.task.etaSeconds = 0;
                }
            }
        } finally {
            in.activeConnections.remove(conn);
            conn.disconnect();
        }
    }

    private void refreshFinalUrl(Internal in, String oldFinalUrl) {
        synchronized (in.probeLock) {
            synchronized (lock) {
                if (in.finalUrl != null && !in.finalUrl.equals(oldFinalUrl)) {
                    return; // another segment already refreshed it
                }
            }
            try {
                ProbeResult probe = probe(in);
                synchronized (lock) {
                    if (probe.total > 0 && in.task.total > 0
                            && probe.total != in.task.total) {
                        return;
                    }
                    in.finalUrl = probe.finalUrl;
                    in.rangeSupported = probe.rangeSupported;
                    if (in.task.total < 0) in.task.total = probe.total;
                }
            } catch (Exception ignored) {
                // The segment retry will surface the real error if this persists.
            }
        }
    }

    private boolean sleepCheckingFlags(Internal in, long millis) {
        long deadline = System.currentTimeMillis() + millis;
        while (System.currentTimeMillis() < deadline) {
            if (in.pauseRequested || in.cancelRequested || in.segmentFailure != null) {
                return false;
            }
            try {
                Thread.sleep(Math.min(100L, Math.max(1L, deadline - System.currentTimeMillis())));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    private void skipFully(Internal in, InputStream input, long bytes) throws Exception {
        byte[] buffer = new byte[BUFFER_BYTES];
        long left = bytes;
        while (left > 0) {
            if (in.pauseRequested || in.cancelRequested || in.segmentFailure != null) {
                throw new AbortException();
            }
            int read = input.read(buffer, 0, (int) Math.min(buffer.length, left));
            if (read < 0) {
                throw new IOException("Connection closed while skipping to segment offset");
            }
            left -= read;
        }
    }

    /** Caller must hold lock. Smoothed speed and ETA. */
    private void updateSpeedLocked(Internal in) {
        long now = System.currentTimeMillis();
        long elapsed = now - in.lastSpeedMs;
        if (elapsed >= 250L) {
            long delta = in.task.downloaded - in.lastSpeedBytes;
            if (delta >= 0) {
                double instant = delta * 1000.0 / elapsed;
                in.task.speedBps = in.task.speedBps <= 0
                        ? instant
                        : in.task.speedBps * 0.65 + instant * 0.35;
            }
            in.lastSpeedBytes = in.task.downloaded;
            in.lastSpeedMs = now;
        }
        if (in.task.total >= 0 && in.task.downloaded >= in.task.total) {
            in.task.etaSeconds = 0;
        } else if (in.task.total > 0 && in.task.speedBps > 0) {
            in.task.etaSeconds = (long) Math.ceil(
                    (in.task.total - in.task.downloaded) / in.task.speedBps);
        } else {
            in.task.etaSeconds = -1;
        }
    }

    // ------------------------------------------------------------------ HTTP

    /**
     * Opens a GET connection following redirects manually. No Authorization
     * header is ever set, so nothing can leak to redirect targets. The caller
     * owns the returned connection and must disconnect it and remove it from
     * the active set.
     */
    private HttpURLConnection openFollowing(String startUrl, String rangeHeader, Internal in)
            throws Exception {
        String current = startUrl;
        for (int hop = 0; hop <= 10; hop++) {
            URL url = new URL(current);
            if (!DownloadSecurity.isHttpsUrl(current)
                    || !DownloadSecurity.isAllowedRedirect(startUrl, current)) {
                throw new IOException("Unsafe download or redirect address blocked");
            }
            WowSecurity.recordDestination(current);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(30000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", "MarkebStore/1.0 (Android)");
            conn.setRequestProperty("Accept", "*/*");
            conn.setRequestProperty("Accept-Encoding", "identity");
            if (rangeHeader != null) {
                conn.setRequestProperty("Range", rangeHeader);
            }
            in.activeConnections.add(conn);
            try {
                int code = conn.getResponseCode();
                if (code == 301 || code == 302 || code == 303
                        || code == 307 || code == 308) {
                    String location = conn.getHeaderField("Location");
                    in.activeConnections.remove(conn);
                    conn.disconnect();
                    if (location == null || location.trim().isEmpty()) {
                        throw new IOException("Redirect without Location header");
                    }
                    if (hop == 10) {
                        throw new IOException("Too many redirects");
                    }
                    current = new URL(url, location.trim()).toString();
                    continue;
                }
                return conn;
            } catch (Exception e) {
                in.activeConnections.remove(conn);
                conn.disconnect();
                throw e;
            }
        }
        throw new IOException("Too many redirects");
    }

    private void disconnectActive(Internal in) {
        for (HttpURLConnection conn : in.activeConnections) {
            try {
                conn.disconnect();
            } catch (Throwable ignored) {
            }
        }
    }

    private static long parseLongHeader(String value) {
        if (value == null) return -1;
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** Parses the total from a Content-Range header; -1 if unknown. */
    private static long parseContentRangeTotal(String value) {
        if (value == null) return -1;
        int slash = value.lastIndexOf('/');
        if (slash < 0 || slash == value.length() - 1) return -1;
        return parseLongHeader(value.substring(slash + 1));
    }

    /** Parses the start from "bytes 100-199/1234"; -1 if absent/unknown. */
    private static long parseContentRangeStart(String value) {
        if (value == null) return -1;
        String v = value.trim();
        if (v.startsWith("bytes")) v = v.substring(5).trim();
        int dash = v.indexOf('-');
        if (dash <= 0) return -1;
        return parseLongHeader(v.substring(0, dash));
    }

    private static long parseContentRangeEnd(String value) {
        if (value == null) return -1;
        String v = value.trim();
        if (v.startsWith("bytes")) v = v.substring(5).trim();
        int dash = v.indexOf('-');
        int slash = v.indexOf('/');
        if (dash < 0 || slash <= dash) return -1;
        return parseLongHeader(v.substring(dash + 1, slash));
    }

    // ------------------------------------------------------------------ finalising

    private void finalizeDownload(Internal in) throws Exception {
        if (in.cancelRequested) throw new AbortException();
        synchronized (lock) {
            // Every byte is downloaded; a pause that raced the last segment
            // should not strand a complete file in "paused".
            in.pauseRequested = false;
            if (!STATUS_COMPLETED.equals(in.task.status)) {
                in.task.status = STATUS_DOWNLOADING;
            }
        }

        File source;
        synchronized (lock) {
            if (in.partFile != null && in.partFile.isFile()) {
                source = in.partFile;
            } else if (in.task.destFile != null && in.task.destFile.isFile()) {
                source = in.task.destFile;
            } else {
                throw new IOException("Downloaded file is missing");
            }
            enforceSizeCap(source.length());
            if (in.task.total >= 0 && source.length() != in.task.total) {
                throw new IOException("File size mismatch: " + source.length()
                        + " bytes, expected " + in.task.total);
            }
        }

        // Integrity: SHA-256 of the finished file; compare with the
        // release digest when GitHub provided one.
        final String actualDigest;
        try {
            actualDigest = ExtraTools.sha256(source);
        } catch (Throwable t) {
            throw new IOException("Unable to calculate SHA-256; refusing to finalize download", t);
        }
        if (actualDigest == null || !actualDigest.matches("[0-9a-fA-F]{64}")) {
            throw new IOException("Unable to calculate SHA-256; refusing to finalize download");
        }
        synchronized (lock) { in.task.sha256 = actualDigest.toLowerCase(java.util.Locale.US); }
        String expected = in.task.expectedDigest == null
                ? "" : in.task.expectedDigest.trim().toLowerCase(java.util.Locale.US);
        if (expected.startsWith("sha256:")) expected = expected.substring(7);
        if (!expected.isEmpty()) {
            if (!expected.matches("[0-9a-f]{64}"))
                throw new IOException("Release SHA-256 value has an invalid format");
            if (!java.security.MessageDigest.isEqual(
                    expected.getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                    actualDigest.toLowerCase(java.util.Locale.US).getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
                throw new IOException("SHA-256 mismatch: file does not match the release digest");
            }
        }
        // If the publisher supplies no digest, the computed hash is an identity
        // value only; it is NOT proof of publisher authenticity. APK signer
        // verification must be performed separately before installation.

        String treeUri;
        String destDirPath;
        String fileName;
        synchronized (lock) {
            treeUri = in.treeUri;
            destDirPath = in.destDirPath;
            fileName = in.task.fileName;
        }

        if (treeUri != null && !treeUri.isEmpty()) {
            Uri documentUri = copyIntoTree(in, source, treeUri, fileName);
            File internalCopy;
            if (source.equals(in.partFile)) {
                File target = uniqueFile(downloadsDir, fileName);
                try {
                    moveFile(source, target);
                    internalCopy = target;
                } catch (IOException e) {
                    // The SAF copy is the deliverable; keep the .part as the
                    // internal copy rather than failing a finished download.
                    internalCopy = source;
                }
            } else {
                internalCopy = source;
            }
            synchronized (lock) {
                in.task.destUri = documentUri.toString();
                in.task.destFile = internalCopy;
            }
        } else {
            File destDir = destDirPath == null || destDirPath.isEmpty()
                    ? downloadsDir : new File(destDirPath);
            if (!destDir.isDirectory()) {
                destDir.mkdirs();
            }
            if (!destDir.isDirectory()) {
                throw new IOException("Destination folder is not available: " + destDir);
            }
            File dest = new File(destDir, fileName);
            if (!sameFile(source, dest)) {
                moveFile(source, dest);
            }
            synchronized (lock) {
                in.task.destUri = "";
                in.task.destFile = dest;
            }
        }

        synchronized (lock) {
            if (in.task.total >= 0) {
                in.task.downloaded = in.task.total;
            }
            in.task.status = STATUS_COMPLETED;
            in.task.error = "";
            in.task.speedBps = 0;
            in.task.etaSeconds = 0;
        }
        persist();
        notifyForce(in);
    }

    private Uri copyIntoTree(Internal in, File source, String treeUri, String fileName)
            throws Exception {
        ContentResolver resolver = appContext.getContentResolver();
        Uri tree = Uri.parse(treeUri);
        String treeDocumentId = DocumentsContract.getTreeDocumentId(tree);
        Uri parent = DocumentsContract.buildDocumentUriUsingTree(tree, treeDocumentId);
        Uri document = DocumentsContract.createDocument(
                resolver, parent, mimeTypeFor(fileName), fileName);
        if (document == null) {
            throw new IOException("Could not create file in the selected folder");
        }
        try {
            OutputStream out = resolver.openOutputStream(document, "w");
            if (out == null) {
                throw new IOException("Could not open the selected folder for writing");
            }
            try {
                InputStream input = new FileInputStream(source);
                try {
                    byte[] buffer = new byte[BUFFER_BYTES];
                    int read;
                    while ((read = input.read(buffer)) >= 0) {
                        if (in.cancelRequested) throw new AbortException();
                        if (read > 0) out.write(buffer, 0, read);
                    }
                    out.flush();
                } finally {
                    input.close();
                }
            } finally {
                out.close();
            }
        } catch (Exception e) {
            try {
                DocumentsContract.deleteDocument(resolver, document);
            } catch (Throwable ignored) {
            }
            throw e;
        }
        return document;
    }

    private static String mimeTypeFor(String fileName) {
        String lower = fileName == null ? "" : fileName.toLowerCase(java.util.Locale.US);
        if (lower.endsWith(".apk")) return "application/vnd.android.package-archive";
        if (lower.endsWith(".zip")) return "application/zip";
        if (lower.endsWith(".pdf")) return "application/pdf";
        String guessed = URLConnection.guessContentTypeFromName(lower);
        return guessed != null ? guessed : "application/octet-stream";
    }

    private static boolean sameFile(File a, File b) {
        try {
            return a.getCanonicalPath().equals(b.getCanonicalPath());
        } catch (IOException e) {
            return a.getAbsolutePath().equals(b.getAbsolutePath());
        }
    }

    private static File uniqueFile(File dir, String fileName) {
        File candidate = new File(dir, fileName);
        if (!candidate.exists()) return candidate;
        int dot = fileName.lastIndexOf('.');
        String base = dot > 0 ? fileName.substring(0, dot) : fileName;
        String ext = dot > 0 ? fileName.substring(dot) : "";
        for (int i = 1; i < 1000; i++) {
            candidate = new File(dir, base + " (" + i + ")" + ext);
            if (!candidate.exists()) return candidate;
        }
        return new File(dir, base + "-" + System.currentTimeMillis() + ext);
    }

    /** Moves src to dest, overwriting dest, with a copy fallback across volumes. */
    private static void moveFile(File src, File dest) throws IOException {
        File parent = dest.getParentFile();
        if (parent != null && !parent.isDirectory()) {
            parent.mkdirs();
        }
        if (dest.exists() && !dest.delete()) {
            throw new IOException("Could not replace existing file: " + dest.getName());
        }
        if (src.renameTo(dest)) return;
        InputStream input = new FileInputStream(src);
        try {
            OutputStream out = new FileOutputStream(dest);
            try {
                byte[] buffer = new byte[BUFFER_BYTES];
                int read;
                while ((read = input.read(buffer)) >= 0) {
                    if (read > 0) out.write(buffer, 0, read);
                }
                out.flush();
            } finally {
                out.close();
            }
        } finally {
            input.close();
        }
        if (dest.length() != src.length()) {
            throw new IOException("Copy to destination was incomplete");
        }
        src.delete();
    }

    // ------------------------------------------------------------------ persistence

    private void loadPersisted() {
        String json = prefs.getString(PREFS_KEY_TASKS, null);
        if (json == null || json.isEmpty()) return;
        try {
            JSONArray array = new JSONArray(json);
            synchronized (lock) {
                for (int i = 0; i < array.length(); i++) {
                    JSONObject o = array.optJSONObject(i);
                    if (o == null) continue;
                    String id = o.optString("id", "");
                    if (id.isEmpty() || internals.containsKey(id)) continue;
                    Internal in = new Internal(id);
                    Task t = in.task;
                    t.url = o.optString("url", "");
                    t.fileName = sanitizeFileName(o.optString("fileName", ""));
                    t.repo = o.optString("repo", "");
                    t.tag = o.optString("tag", "");
                    t.error = o.optString("error", "");
                    t.destUri = o.optString("destUri", "");
                    t.total = o.optLong("total", -1);
                    t.downloaded = o.optLong("downloaded", 0);
                    t.speedBps = 0;
                    String status = o.optString("status", STATUS_PAUSED);
                    if (STATUS_DOWNLOADING.equals(status)) {
                        // The process died mid-download; the user resumes it.
                        status = STATUS_PAUSED;
                    }
                    if (!STATUS_QUEUED.equals(status) && !STATUS_PAUSED.equals(status)
                            && !STATUS_COMPLETED.equals(status) && !STATUS_FAILED.equals(status)
                            && !STATUS_CANCELLED.equals(status)) {
                        status = STATUS_PAUSED;
                    }
                    t.status = status;
                    t.etaSeconds = STATUS_COMPLETED.equals(status) ? 0 : -1;
                    String destFilePath = o.optString("destFilePath", "");
                    t.destFile = destFilePath.isEmpty() ? null : new File(destFilePath);
                    in.treeUri = o.optString("treeUri", "");
                    in.destDirPath = o.optString("destDirPath", "");
                    t.expectedDigest = o.optString("expectedDigest", "");
                    t.sha256 = o.optString("sha256", "");
                    in.etag = o.optString("etag", "");
                    in.lastModified = o.optString("lastModified", "");
                    in.rangeSupported = o.optBoolean("rangeSupported", false);
                    in.preallocated = o.optBoolean("preallocated", false);
                    String partPath = o.optString("partPath", "");
                    in.partFile = partPath.isEmpty()
                            ? new File(downloadsDir, id + ".part") : new File(partPath);
                    JSONArray segments = o.optJSONArray("segments");
                    if (segments != null) {
                        for (int j = 0; j < segments.length(); j++) {
                            JSONObject s = segments.optJSONObject(j);
                            if (s == null) continue;
                            in.segments.add(new Segment(
                                    s.optLong("start", 0),
                                    s.optLong("end", -1),
                                    s.optLong("downloaded", 0)));
                        }
                    }
                    if (!in.segments.isEmpty()) {
                        recomputeDownloadedLocked(in);
                    }
                    if (!STATUS_COMPLETED.equals(status) && t.downloaded > 0
                            && !in.partFile.isFile()) {
                        // Partial data is gone; offsets would create a corrupt file.
                        in.segments = new ArrayList<>();
                        t.downloaded = 0;
                        in.preallocated = false;
                    }
                    internals.put(id, in);
                }
            }
        } catch (JSONException e) {
            // Corrupt persisted state must never crash app startup.
        }
    }

    private void persist() {
        JSONArray array = new JSONArray();
        synchronized (lock) {
            for (Internal in : internals.values()) {
                try {
                    JSONObject o = new JSONObject();
                    Task t = in.task;
                    o.put("id", t.id);
                    o.put("url", t.url);
                    o.put("fileName", t.fileName);
                    o.put("repo", t.repo);
                    o.put("tag", t.tag);
                    o.put("status", t.status);
                    o.put("error", t.error);
                    o.put("destUri", t.destUri);
                    o.put("destFilePath",
                            t.destFile == null ? "" : t.destFile.getAbsolutePath());
                    o.put("total", t.total);
                    o.put("downloaded", t.downloaded);
                    o.put("treeUri", in.treeUri);
                    o.put("destDirPath", in.destDirPath);
                    o.put("partPath",
                            in.partFile == null ? "" : in.partFile.getAbsolutePath());
                    o.put("expectedDigest", t.expectedDigest);
                    o.put("sha256", t.sha256);
                    o.put("etag", in.etag);
                    o.put("lastModified", in.lastModified);
                    o.put("rangeSupported", in.rangeSupported);
                    o.put("preallocated", in.preallocated);
                    JSONArray segments = new JSONArray();
                    for (Segment s : in.segments) {
                        JSONObject so = new JSONObject();
                        so.put("start", s.start);
                        so.put("end", s.end);
                        so.put("downloaded", s.downloaded);
                        segments.put(so);
                    }
                    o.put("segments", segments);
                    array.put(o);
                } catch (JSONException ignored) {
                    // Skip a task that cannot be serialised rather than losing all.
                }
            }
            for (Internal in : internals.values()) {
                in.lastPersistMs = System.currentTimeMillis();
            }
        }
        prefs.edit().putString(PREFS_KEY_TASKS, array.toString()).apply();
    }

    private void persistProgress(Internal in) {
        synchronized (lock) {
            if (System.currentTimeMillis() - in.lastPersistMs < PERSIST_INTERVAL_MS) {
                return;
            }
        }
        persist();
    }

    // ------------------------------------------------------------------ listener / misc

    private void notifyForce(Internal in) {
        Listener listener;
        synchronized (lock) {
            in.lastNotifyMs = System.currentTimeMillis();
            listener = in.listener;
        }
        invokeListener(listener, in.task);
    }

    private void notifyProgress(Internal in) {
        Listener listener;
        synchronized (lock) {
            long now = System.currentTimeMillis();
            if (now - in.lastNotifyMs < NOTIFY_INTERVAL_MS) return;
            in.lastNotifyMs = now;
            listener = in.listener;
        }
        invokeListener(listener, in.task);
    }

    private static void invokeListener(Listener listener, Task task) {
        if (listener == null) return;
        try {
            listener.onUpdate(task);
        } catch (Throwable ignored) {
            // A broken listener must never break a download.
        }
    }

    /** Strips any path components and characters unsafe for a file name. */
    static String sanitizeFileName(String fileName) {
        String name = fileName == null ? "" : fileName.trim();
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        StringBuilder cleaned = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 32 || c == 127 || c == '/' || c == '\\' || c == ':'
                    || c == '*' || c == '?' || c == '"' || c == '<' || c == '>'
                    || c == '|') {
                cleaned.append('_');
            } else {
                cleaned.append(c);
            }
        }
        name = cleaned.toString().trim();
        while (name.startsWith(".")) {
            name = name.substring(1).trim();
        }
        if (name.isEmpty()) {
            return "download.apk";
        }
        if (name.length() > 180) {
            int dot = name.lastIndexOf('.');
            String ext = dot > 0 && name.length() - dot <= 16
                    ? name.substring(dot) : "";
            name = name.substring(0, 180 - ext.length()) + ext;
        }
        return name;
    }

    /** Full resumable state (offsets + segment layout) for cross-device
     *  transfer. The .part bytes themselves are not included; on the new
     *  device the download resumes from these offsets only if the partial
     *  file is also copied, otherwise it safely restarts. */
    public String exportStateJson() {
        JSONArray array = new JSONArray();
        synchronized (lock) {
            for (Internal in : internals.values()) {
                try {
                    JSONObject o = new JSONObject();
                    o.put("url", in.task.url);
                    o.put("fileName", in.task.fileName);
                    o.put("repo", in.task.repo);
                    o.put("tag", in.task.tag);
                    o.put("total", in.task.total);
                    o.put("downloaded", in.task.downloaded);
                    o.put("expectedDigest", in.task.expectedDigest);
                    o.put("etag", in.etag);
                    o.put("lastModified", in.lastModified);
                    JSONArray segments = new JSONArray();
                    for (Segment seg : in.segments) {
                        JSONObject so = new JSONObject();
                        so.put("start", seg.start);
                        so.put("end", seg.end);
                        so.put("downloaded", seg.downloaded);
                        segments.put(so);
                    }
                    o.put("segments", segments);
                    array.put(o);
                } catch (Throwable t) {
                    Log.w("MarkebStore", "download export item failed", t);
                }
            }
        }
        return array.toString();
    }

    public int importStateJson(String json, File destDir, String treeUri) {
        int imported = 0;
        try {
            JSONArray array = new JSONArray(json == null ? "[]" : json);
            for (int i = 0; i < array.length() && imported < 50; i++) {
                JSONObject o = array.optJSONObject(i);
                if (o == null) continue;
                String url = o.optString("url", "");
                if (!DownloadSecurity.isHttpsUrl(url)) continue;
                String digest = o.optString("expectedDigest", "").trim()
                        .toLowerCase(java.util.Locale.US);
                if (!digest.isEmpty() && !digest.matches("[0-9a-f]{64}")) {
                    digest = "";
                }
                // Imported repo attribution is untrusted: keep it only
                // when the download host is a known forge/CDN host.
                String repo = DownloadSecurity.isKnownHost(
                        DownloadSecurity.host(url))
                        ? o.optString("repo", "") : "";
                Task task = enqueuePaused(url,
                        o.optString("fileName", "download.apk"),
                        repo, o.optString("tag", ""),
                        destDir, treeUri, digest);
                Internal in = find(task.id);
                if (in != null) {
                    synchronized (lock) {
                        in.etag = o.optString("etag", "");
                        in.lastModified = o.optString("lastModified", "");
                        in.task.total = o.optLong("total", -1);
                        // Restore segment offsets only when a matching .part
                        // file exists on this device; otherwise restart clean.
                        JSONArray segments = o.optJSONArray("segments");
                        if (segments != null && in.partFile != null
                                && in.partFile.isFile()
                                && in.partFile.length() > 0) {
                            in.segments = new ArrayList<>();
                            for (int j = 0; j < segments.length(); j++) {
                                JSONObject so = segments.optJSONObject(j);
                                if (so != null) in.segments.add(new Segment(
                                        so.optLong("start", 0),
                                        so.optLong("end", -1),
                                        so.optLong("downloaded", 0)));
                            }
                            in.rangeSupported = true;
                            recomputeDownloadedLocked(in);
                        }
                    }
                }
                imported++;
            }
        } catch (Throwable t) {
            Log.w("MarkebStore", "download import failed", t);
        }
        persist();
        return imported;
    }

    private static String errorMessage(Throwable t) {
        String message = t.getMessage();
        if (message == null || message.trim().isEmpty()) {
            message = t.getClass().getSimpleName();
        }
        return message;
    }
}
