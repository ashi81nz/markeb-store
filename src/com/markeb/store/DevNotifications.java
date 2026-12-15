package com.markeb.store;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Developer notifications to all users (v42).
 *
 * Publishing: the developer (owner) files an announcement issue in the
 * official app repository whose title starts with "[DevNotification] "
 * (labels: announcement, dev-notification, from-app). It therefore also
 * appears in the official channel, whose announcement mechanism it uses.
 *
 * Receiving: the app checks the official repository on open and from the
 * periodic background job. ONLY announcements written by the repository
 * owner count, so no other user can push a notification to everyone.
 * New ones are added to the in-app notifications list (unread badge via
 * Store.unreadNotificationCount) and shown as an Android notification
 * (POST_NOTIFICATIONS permission respected on Android 13+, private
 * lockscreen visibility with a generic public version). Tapping opens
 * the in-app notifications list. Each notification is delivered once:
 * seen issue numbers are remembered on the device.
 */
public final class DevNotifications {
    private static final String TAG = "MarkebStore";
    public static final String TITLE_PREFIX = "[DevNotification] ";
    public static final String CHANNEL_ID = "developer_notifications";
    private static final String KEY_SEEN = "dev_notif_seen_ids";
    private static final String KEY_INIT = "dev_notif_initialized";
    private static final String KEY_LAST_CHECK = "dev_notif_last_check";
    /** On-open checks are throttled so reopening does not burn the
     *  signed-out GitHub rate limit; the periodic job is the backstop. */
    private static final long OPEN_CHECK_MIN_GAP_MS = 10L * 60 * 1000;

    private DevNotifications() {}

    /** Validated official "owner/repo", or "" when unset/invalid. */
    public static String officialRepo(Store store) {
        try {
            // Developer notifications trust only the built-in repo.
            String repo = "ashi81nz/markeb-store";
            repo = repo == null ? "" : repo.trim();
            return repo.matches("[A-Za-z0-9-]+/[A-Za-z0-9_.-]+")
                    && !repo.contains("..") ? repo : "";
        } catch (Throwable e) {
            return "";
        }
    }

    /** True only for a developer notification written by the repo owner. */
    public static boolean isDeveloperNotification(GitHubApi.Issue issue,
                                                  String owner) {
        if (issue == null || owner == null || owner.isEmpty()) return false;
        // Only the repository owner's announcements count.
        if (issue.userLogin == null
                || !owner.equalsIgnoreCase(issue.userLogin.trim())) {
            return false;
        }
        boolean marked = (issue.title != null
                && issue.title.startsWith(TITLE_PREFIX))
                || (issue.labels != null
                && issue.labels.contains("dev-notification"));
        return marked;
    }

    public static String cleanTitle(GitHubApi.Issue issue) {
        String title = issue == null || issue.title == null
                ? "" : issue.title.trim();
        if (title.startsWith(TITLE_PREFIX)) {
            title = title.substring(TITLE_PREFIX.length()).trim();
        }
        if (title.length() > 120) title = title.substring(0, 120);
        return title;
    }

    /**
     * Check the official repository for new developer notifications.
     * Runs network I/O: call off the UI thread. Returns how many new
     * notifications were added to the in-app list.
     *
     * @param fromOpen true for the on-open check (throttled), false for
     *                 the periodic background job.
     */
    public static int check(Context context, Store store, boolean fromOpen) {
        try {
            if (context == null || store == null) return 0;
            // No network/notification work before terms acceptance.
            if (store.legalGateAcceptedVersion() < 2) return 0;
            String repo = officialRepo(store);
            if (repo.isEmpty()) return 0;
            long now = System.currentTimeMillis();
            if (fromOpen) {
                long last = store.getLongPref(KEY_LAST_CHECK, 0L);
                if (now - last < OPEN_CHECK_MIN_GAP_MS) return 0;
            }
            store.setLongPref(KEY_LAST_CHECK, now);
            String owner = repo.substring(0, repo.indexOf('/'));
            GitHubApi api = new GitHubApi(store.getToken());
            List<GitHubApi.Issue> issues = api.listIssues(repo, "all", 1, 50);
            String seen = store.getStringPref(KEY_SEEN, "|");
            if (seen == null || seen.isEmpty()) seen = "|";
            List<GitHubApi.Issue> fresh = new ArrayList<>();
            for (GitHubApi.Issue issue : issues) {
                if (!isDeveloperNotification(issue, owner)) continue;
                if (seen.contains("|" + issue.number + "|")) continue;
                fresh.add(issue);
            }
            boolean firstCheck = !store.getBoolPref(KEY_INIT, false);
            store.setBoolPref(KEY_INIT, true);
            if (fresh.isEmpty()) return 0;
            // Issues arrive newest first; add oldest first so the
            // in-app list (which prepends) ends up newest on top.
            Collections.reverse(fresh);
            StringBuilder seenOut = new StringBuilder(seen);
            for (GitHubApi.Issue issue : fresh) {
                String title = cleanTitle(issue);
                if (title.isEmpty()) continue;
                String body = issue.body == null ? "" : issue.body.trim();
                if (body.length() > 2000) body = body.substring(0, 2000);
                store.addNotification(title, body);
                seenOut.append(issue.number).append('|');
            }
            // Bound the seen list; the check window is the newest 50
            // issues, so keeping the newest few hundred ids is plenty.
            String seenText = seenOut.toString();
            if (seenText.length() > 4000) {
                int cut = seenText.indexOf('|', seenText.length() - 4000);
                if (cut >= 0) seenText = seenText.substring(cut);
            }
            store.setStringPref(KEY_SEEN, seenText);
            if (store.isNotificationsEnabled()) {
                notifyNew(context, store, fresh, firstCheck);
            }
            return fresh.size();
        } catch (Throwable t) {
            // Offline / rate-limited / repo not published yet: stay
            // silent, the next open or periodic job retries.
            Log.w(TAG, "developer notification check failed", t);
            return 0;
        }
    }

    private static void notifyNew(Context context, Store store,
                                  List<GitHubApi.Issue> freshOldestFirst,
                                  boolean firstCheck) {
        try {
            if (Build.VERSION.SDK_INT >= 33
                    && context.checkSelfPermission(
                            "android.permission.POST_NOTIFICATIONS")
                    != PackageManager.PERMISSION_GRANTED) {
                // No permission: in-app list + unread badge still work.
                return;
            }
            NotificationManager nm = (NotificationManager)
                    context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            boolean fa = "fa".equals(store.getLanguage());
            if (Build.VERSION.SDK_INT >= 26
                    && nm.getNotificationChannel(CHANNEL_ID) == null) {
                NotificationChannel channel = new NotificationChannel(
                        CHANNEL_ID,
                        fa ? "اعلان‌های توسعه‌دهنده"
                                : "Developer notifications",
                        NotificationManager.IMPORTANCE_DEFAULT);
                channel.setLockscreenVisibility(
                        Notification.VISIBILITY_PRIVATE);
                nm.createNotificationChannel(channel);
            }
            // First ever check may find several past notifications:
            // they go to the in-app list, but only the newest pops up
            // so a fresh install is never spammed.
            List<GitHubApi.Issue> toShow = new ArrayList<>();
            if (firstCheck || freshOldestFirst.size() > 3) {
                toShow.add(freshOldestFirst.get(freshOldestFirst.size() - 1));
            } else {
                toShow.addAll(freshOldestFirst);
            }
            for (GitHubApi.Issue issue : toShow) {
                String title = cleanTitle(issue);
                if (title.isEmpty()) continue;
                String body = issue.body == null ? "" : issue.body.trim();
                Intent open = new Intent(context, MainActivity.class);
                open.putExtra("shortcut", "dev_notifications");
                open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                PendingIntent pending = PendingIntent.getActivity(
                        context, 7900 + issue.number, open,
                        PendingIntent.FLAG_UPDATE_CURRENT
                                | PendingIntent.FLAG_IMMUTABLE);
                // Generic public version: title/body stay off the
                // lockscreen (private visibility).
                Notification publicVersion = new Notification.Builder(context)
                        .setSmallIcon(R.mipmap.ic_launcher)
                        .setContentTitle(fa ? "اعلان جدید از توسعه‌دهنده"
                                : "New developer notification")
                        .setContentText(fa
                                ? "برای خواندن، برنامه را باز کن."
                                : "Open the app to read it.")
                        .build();
                Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                        ? new Notification.Builder(context, CHANNEL_ID)
                        : new Notification.Builder(context);
                builder.setSmallIcon(R.mipmap.ic_launcher)
                        .setContentTitle(title)
                        .setContentText(body)
                        .setStyle(new Notification.BigTextStyle()
                                .bigText(body))
                        .setContentIntent(pending)
                        .setVisibility(Notification.VISIBILITY_PRIVATE)
                        .setPublicVersion(publicVersion)
                        .setAutoCancel(true);
                nm.notify(7900 + issue.number, builder.build());
            }
        } catch (Throwable t) {
            Log.w(TAG, "developer notification failed", t);
        }
    }
}
