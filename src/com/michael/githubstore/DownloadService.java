package com.michael.githubstore;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;

/** Foreground service that keeps the process (and therefore the
 *  in-process download workers) alive while downloads are active.
 *  Shows progress and a Stop action that pauses active downloads. */
public class DownloadService extends Service {
    private static final String TAG = "GitHubStore";
    private static final String CHANNEL = "downloads";
    private static final int NOTIF_ID = 4711;
    public static final String ACTION_STOP = "com.michael.githubstore.STOP_DOWNLOADS";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private boolean looping;

    public static void ensureRunning(Context context) {
        try {
            Intent intent = new Intent(context, DownloadService.class);
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
        } catch (Throwable t) {
            Log.w(TAG, "download service start failed", t);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            DownloadManager dm = DownloadManager.instance();
            if (dm != null) dm.pauseAllActive();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        try {
            Notification notification = buildNotification();
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(NOTIF_ID, notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } else {
                startForeground(NOTIF_ID, notification);
            }
        } catch (Throwable t) {
            Log.w(TAG, "startForeground failed", t);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!looping) {
            looping = true;
            handler.postDelayed(this::tick, 1500);
        }
        return START_STICKY;
    }

    private void tick() {
        DownloadManager dm = DownloadManager.instance();
        int active = dm == null ? 0 : dm.activeCount();
        if (active <= 0) {
            looping = false;
            try { stopForeground(true); } catch (Throwable ignored) {}
            stopSelf();
            return;
        }
        try {
            NotificationManager nm = (NotificationManager)
                    getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(NOTIF_ID, buildNotification());
        } catch (Throwable t) {
            Log.w(TAG, "download notification update failed", t);
        }
        handler.postDelayed(this::tick, 2000);
    }

    private Notification buildNotification() {
        boolean fa = false;
        try {
            fa = "fa".equals(getSharedPreferences("github_store", MODE_PRIVATE)
                    .getString("language", "en"));
        } catch (Throwable ignored) {}
        DownloadManager dm = DownloadManager.instance();
        int active = dm == null ? 0 : dm.activeCount();
        long done = 0;
        long total = 0;
        if (dm != null) {
            for (DownloadManager.Task task : dm.tasks()) {
                if (DownloadManager.STATUS_DOWNLOADING.equals(task.status)
                        || DownloadManager.STATUS_QUEUED.equals(task.status)) {
                    done += Math.max(0, task.downloaded);
                    if (task.total > 0) total += task.total;
                }
            }
        }
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = (NotificationManager)
                    getSystemService(NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(CHANNEL) == null) {
                nm.createNotificationChannel(new NotificationChannel(
                        CHANNEL, fa ? "دانلودها" : "Downloads",
                        NotificationManager.IMPORTANCE_LOW));
            }
        }
        Intent open = new Intent(this, MainActivity.class);
        open.putExtra("open_tab", 3);
        PendingIntent openPending = PendingIntent.getActivity(this, 1, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Intent stop = new Intent(this, DownloadService.class);
        stop.setAction(ACTION_STOP);
        PendingIntent stopPending = PendingIntent.getService(this, 2, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL)
                : new Notification.Builder(this);
        builder.setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle(fa ? "در حال دانلود" : "Downloading")
                .setContentText(active + (fa ? " دانلود فعال" : " active download(s)"))
                .setContentIntent(openPending)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                    .setOngoing(true)
                .addAction(android.R.drawable.ic_media_pause,
                        fa ? "توقف" : "Stop", stopPending);
        if (total > 0) {
            builder.setProgress(100,
                    (int) Math.min(100, done * 100 / total), false);
        } else {
            builder.setProgress(0, 0, true);
        }
        return builder.build();
    }

    @Override
    public void onDestroy() {
        looping = false;
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
