package com.michael.githubstore;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Calendar;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Periodic background work (JobScheduler, network-constrained,
 *  battery-safe): update check, permission-change security sweep,
 *  offline queued actions, and scheduled-download wake-up. */
public class AppJobs extends JobService {
    private static final String TAG = "GitHubStore";
    private static final int JOB_PERIODIC = 90210;
    private static final int JOB_SCHEDULED_DOWNLOAD = 90211;
    private Thread worker;

    public static void scheduleAll(Context context) {
        try {
            JobScheduler scheduler = (JobScheduler)
                    context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (scheduler == null) return;
            Store store = new Store(context);
            long intervalMs = Math.max(1, store.getAutoCheckIntervalHours())
                    * 60L * 60 * 1000;
            JobInfo job = new JobInfo.Builder(JOB_PERIODIC,
                    new ComponentName(context, AppJobs.class))
                    .setPeriodic(Math.max(intervalMs, 15 * 60 * 1000L))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .build();
            scheduler.schedule(job);
        } catch (Throwable t) {
            Log.w(TAG, "job schedule failed", t);
        }
    }

    /** Wake at the next allowed download hour so queued downloads start. */
    public static void scheduleDownloadWake(Context context, int hour) {
        try {
            if (hour < 0 || hour > 23) return;
            JobScheduler scheduler = (JobScheduler)
                    context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (scheduler == null) return;
            Calendar next = Calendar.getInstance();
            next.set(Calendar.HOUR_OF_DAY, hour);
            next.set(Calendar.MINUTE, 0);
            next.set(Calendar.SECOND, 0);
            next.set(Calendar.MILLISECOND, 0);
            if (next.getTimeInMillis() <= System.currentTimeMillis()) {
                next.add(Calendar.DAY_OF_YEAR, 1);
            }
            long latency = next.getTimeInMillis() - System.currentTimeMillis();
            JobInfo job = new JobInfo.Builder(JOB_SCHEDULED_DOWNLOAD,
                    new ComponentName(context, AppJobs.class))
                    .setMinimumLatency(latency)
                    .setOverrideDeadline(latency + 15 * 60 * 1000L)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .build();
            scheduler.schedule(job);
        } catch (Throwable t) {
            Log.w(TAG, "download wake schedule failed", t);
        }
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        worker = new Thread(() -> {
            try {
                runAll();
            } catch (Throwable t) {
                Log.w(TAG, "background job failed", t);
            } finally {
                jobFinished(params, false);
            }
        }, "gh-app-jobs");
        worker.setDaemon(true);
        worker.start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }

    private void runAll() {
        Store store = new Store(this);
        // First-run legal gate: no background work (downloads, update
        // checks, queued actions) until the user has accepted the terms.
        if (store.legalGateAcceptedVersion() < 1) return;
        // Mandatory first-run region gate (v53): no background work
        // until a region has been chosen once (existing users who
        // already set one are not blocked).
        if (!store.regionGateSatisfied()) return;
        // Scheduled downloads: constructing the manager resumes the queue;
        // its own allowed-hours / Wi-Fi rules still apply.
        try {
            DownloadManager dm = DownloadManager.instance();
            if (dm == null) dm = new DownloadManager(this, store.getDownloadThreads());
            dm.resumeQueued();
            int hour = store.getIntPref("dl_schedule_hour", -1);
            if (hour >= 0) scheduleDownloadWake(this, hour);
        } catch (Throwable t) {
            Log.w(TAG, "scheduled download wake failed", t);
        }
        runOfflineQueue(store);
        refreshSources(store);
        // Iran-region VPN section: daily refresh in the background so
        // the ranked list is ready on open (cache-first, 24h TTL).
        try {
            if (IranVpn.isIranRegion(store) && IranVpn.refreshDue(store)) {
                IranVpn.load(store, false);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Iran VPN daily refresh failed", t);
        }
        // Smart collections: one rotating collection refreshed daily in
        // the background (cache-first, 24h TTL, rate-limit safe).
        try {
            String region = store.getStringPref("region", "");
            if (region == null || region.isEmpty()) {
                String c = java.util.Locale.getDefault().getCountry();
                region = (c != null && c.length() == 2)
                        ? c.toUpperCase(java.util.Locale.US) : "GLOBAL";
            }
            SmartCollections.dailyBackgroundRefresh(store, region);
        } catch (Throwable t) {
            Log.w(TAG, "smart collections daily refresh failed", t);
        }
        securitySweep(store);
        // Developer notifications: periodic check of the official
        // repository; only owner announcements reach users.
        try {
            DevNotifications.check(this, store, false);
        } catch (Throwable t) {
            Log.w(TAG, "developer notification job failed", t);
        }
        if (store.isAutoUpdateCheck()) updateCheck(store);
    }

    /** Queued offline actions: [{"type":"save|star|follow","repo":"o/r"}] */
    /** v52: keep every source (GitHub, F-Droid, GitLab, Codeberg)
     *  fresh: lightweight check at most once per 6 hours in the
     *  periodic network-constrained job (battery/rate-limit safe),
     *  timestamps recorded for stale indicators. Exact HTTPS hosts,
     *  no token/account data sent to non-GitHub sources. */
    private void refreshSources(Store store) {
        try {
            if (!store.getBoolPref("auto_refresh_sources", true)) return;
            long now = System.currentTimeMillis();
            long last = store.getLongPref("sources_last_refresh", 0L);
            if (now - last < 6L * 60 * 60 * 1000) return;
            String[][] sources = {
                {"github", "https://api.github.com/rate_limit"},
                {"fdroid", "https://search.f-droid.org/api/v1/packages?query=android"},
                {"gitlab", "https://gitlab.com/api/v4/version"},
                {"codeberg", "https://codeberg.org/api/v1/version"}};
            for (String[] src : sources) {
                try {
                    java.net.HttpURLConnection c = (java.net.HttpURLConnection)
                            new java.net.URL(src[1]).openConnection();
                    c.setConnectTimeout(6000); c.setReadTimeout(8000);
                    c.setInstanceFollowRedirects(false);
                    c.setRequestProperty("User-Agent", "GitHubStore/1.0 (Android)");
                    int code = c.getResponseCode();
                    if (code >= 200 && code < 500)
                        store.setLongPref("source_fresh_" + src[0], now);
                    c.disconnect();
                } catch (Throwable ignored) {}
            }
            store.setLongPref("sources_last_refresh", now);
        } catch (Throwable t) {
            Log.w(TAG, "sources refresh failed", t);
        }
    }

    private void runOfflineQueue(Store store) {
        try {
            if (!store.getBoolPref("pro_sync_online", true)) return;
            String raw = store.getStringPref("offline_actions_json", "[]");
            JSONArray arr = new JSONArray(raw);
            if (arr.length() == 0) return;
            GitHubApi api = new GitHubApi(store.getToken());
            JSONArray remaining = new JSONArray();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item == null) continue;
                String type = item.optString("type", "");
                String repo = item.optString("repo", "");
                try {
                    if ("save".equals(type) && repo.contains("/")) {
                        store.saveApp(repo, "");
                    } else if ("star".equals(type) && store.isSignedIn()) {
                        api.starRepo(repo);
                    } else if ("follow".equals(type) && store.isSignedIn()) {
                        api.followUser(repo);
                    } else {
                        remaining.put(item);
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "offline action failed: " + type, t);
                    remaining.put(item);
                }
            }
            store.setStringPref("offline_actions_json", remaining.toString());
        } catch (Throwable t) {
            Log.w(TAG, "offline queue failed", t);
        }
    }

    /** Name-based permission diff for linked apps. Returns alert count. */
    public static int securitySweep(Context context, Store store) {
        int alerts = 0;
        try {
            PackageManager pm = context.getPackageManager();
            for (Map.Entry<String, String> e : store.getLinks().entrySet()) {
                try {
                    PackageInfo pi = pm.getPackageInfo(e.getKey(),
                            PackageManager.GET_PERMISSIONS);
                    Set<String> now = new HashSet<>();
                    if (pi.requestedPermissions != null) {
                        for (String p : pi.requestedPermissions) now.add(p);
                    }
                    String key = "perm_names_" + e.getKey();
                    String oldRaw = store.getStringPref(key, "");
                    if (!oldRaw.isEmpty()) {
                        Set<String> old = new HashSet<>();
                        for (String p : oldRaw.split(",")) {
                            if (!p.trim().isEmpty()) old.add(p.trim());
                        }
                        List<String> added = new ArrayList<>();
                        for (String p : now) if (!old.contains(p)) added.add(p);
                        if (!added.isEmpty()) {
                            boolean fa = "fa".equals(store.getLanguage());
                            store.addNotification(
                                    fa ? "تغییر مجوز" : "Permission change",
                                    e.getValue() + ": " + String.join(", ", added));
                            alerts++;
                        }
                    }
                    store.setStringPref(key, String.join(",", now));
                    store.setIntPref("perm_hist_" + e.getKey(), now.size());
                } catch (Throwable t) {
                    Log.w(TAG, "security sweep item failed", t);
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "security sweep failed", t);
        }
        return alerts;
    }

    private void securitySweep(Store store) {
        if (store.getBoolPref("live_security_alerts", true)) {
            securitySweep(this, store);
        }
    }

    private void updateCheck(Store store) {
        try {
            Map<String, String> targets = new LinkedHashMap<>();
            for (Store.SavedApp app : store.getSavedApps()) {
                targets.put(app.fullName, app.tag == null ? "" : app.tag);
            }
            PackageManager pm = getPackageManager();
            for (Map.Entry<String, String> e : store.getLinks().entrySet()) {
                try {
                    PackageInfo pi = pm.getPackageInfo(e.getKey(), 0);
                    String version = pi.versionName == null ? "" : pi.versionName;
                    if (!version.isEmpty() || !targets.containsKey(e.getValue())) {
                        targets.put(e.getValue(), version);
                    }
                } catch (Throwable ignored) {
                    // Linked but uninstalled: keep saved tag if present.
                }
            }
            GitHubApi api = new GitHubApi(store.getToken());
            int updates = 0;
            int checked = 0;
            for (Map.Entry<String, String> e : targets.entrySet()) {
                try {
                    GitHubApi.Release release = api.latestRelease(e.getKey());
                    checked++;
                    if (release != null && isNewer(release.tag, e.getValue())) {
                        updates++;
                    }
                } catch (Throwable t) {
                    // Continue with the rest; one failure must not stop all.
                    Log.w(TAG, "update check failed for " + e.getKey(), t);
                }
            }
            store.setLastUpdateCheck(System.currentTimeMillis());
            store.setIntPref("fav_update_badge", updates);
            UpdatesWidgetProvider.refresh(this);
            if (updates > 0 && store.isNotificationsEnabled()) {
                boolean fa = "fa".equals(store.getLanguage());
                store.addNotification(
                        fa ? "بروزرسانی جدید" : "New updates available",
                        updates + (fa ? " برنامه بروزرسانی داره."
                                : " apps have updates."));
                notifyUser(fa ? "بروزرسانی جدید" : "New updates available",
                        updates + (fa ? " برنامه بروزرسانی داره."
                                : " apps have updates."));
            }
            Log.i(TAG, "background update check: " + checked
                    + " checked, " + updates + " updates");
        } catch (Throwable t) {
            Log.w(TAG, "background update check failed", t);
        }
    }

    static boolean isNewer(String latestTag, String current) {
        if (latestTag == null || latestTag.isEmpty()) return false;
        if (current == null || current.isEmpty()) return true;
        List<Integer> latest = versionParts(latestTag);
        List<Integer> cur = versionParts(current);
        if (latest.isEmpty() || cur.isEmpty()) {
            return !latestTag.trim().equalsIgnoreCase(current.trim());
        }
        int n = Math.max(latest.size(), cur.size());
        for (int i = 0; i < n; i++) {
            int a = i < latest.size() ? latest.get(i) : 0;
            int b = i < cur.size() ? cur.get(i) : 0;
            if (a != b) return a > b;
        }
        return false;
    }

    private static List<Integer> versionParts(String value) {
        List<Integer> out = new ArrayList<>();
        String cleaned = value.trim().toLowerCase();
        if (cleaned.startsWith("v")) cleaned = cleaned.substring(1);
        for (String part : cleaned.split("[^0-9]+")) {
            if (part.isEmpty()) continue;
            try { out.add(Integer.parseInt(part)); } catch (Throwable ignored) {}
            if (out.size() >= 4) break;
        }
        return out;
    }

    private void notifyUser(String title, String text) {
        try {
            NotificationManager nm = (NotificationManager)
                    getSystemService(NOTIFICATION_SERVICE);
            if (nm == null) return;
            if (Build.VERSION.SDK_INT >= 26
                    && nm.getNotificationChannel("updates") == null) {
                nm.createNotificationChannel(new NotificationChannel(
                        "updates", "Updates", NotificationManager.IMPORTANCE_DEFAULT));
            }
            Intent open = new Intent(this, MainActivity.class);
            open.putExtra("open_tab", 3);
            PendingIntent pending = PendingIntent.getActivity(this, 3, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(this, "updates")
                    : new Notification.Builder(this);
            nm.notify(90212, builder
                    .setSmallIcon(android.R.drawable.stat_sys_download_done)
                    .setContentTitle(title)
                    .setContentText(text)
                    .setContentIntent(pending)
                    .setVisibility(Notification.VISIBILITY_PRIVATE)
                    .setAutoCancel(true)
                    .build());
        } catch (Throwable t) {
            Log.w(TAG, "update notification failed", t);
        }
    }
}
