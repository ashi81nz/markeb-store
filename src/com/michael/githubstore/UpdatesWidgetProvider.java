package com.michael.githubstore;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.widget.RemoteViews;

public class UpdatesWidgetProvider extends AppWidgetProvider {
    @Override
    public void onUpdate(Context context, AppWidgetManager manager, int[] ids) {
        SharedPreferences prefs =
                context.getSharedPreferences("github_store", Context.MODE_PRIVATE);
        int badge = 0;
        boolean fa = false;
        try {
            badge = prefs.getInt("fav_update_badge", 0);
            fa = "fa".equals(prefs.getString("language", "en"));
        } catch (Throwable ignored) {}
        for (int id : ids) {
            RemoteViews views = new RemoteViews(
                    context.getPackageName(), R.layout.widget_updates);
            views.setTextViewText(R.id.widget_text, badge > 0
                    ? (fa ? badge + " بروزرسانی موجوده"
                            : badge + " updates available")
                    : (fa ? "برای چک بروزرسانی بزن"
                            : "Tap to check updates"));
            Intent intent = new Intent(context, MainActivity.class);
            intent.putExtra("open_tab", 3);
            intent.putExtra("check_updates", true);
            intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pending = PendingIntent.getActivity(context, id, intent,
                    PendingIntent.FLAG_UPDATE_CURRENT
                            | PendingIntent.FLAG_IMMUTABLE);
            views.setOnClickPendingIntent(R.id.widget_root, pending);
            manager.updateAppWidget(id, views);
        }
        // Tapping also schedules a fresh background check.
        AppJobs.scheduleAll(context);
    }

    /** Push the current badge count to all widgets immediately. */
    public static void refresh(Context context) {
        try {
            AppWidgetManager manager = AppWidgetManager.getInstance(context);
            int[] ids = manager.getAppWidgetIds(new ComponentName(
                    context, UpdatesWidgetProvider.class));
            if (ids.length > 0) {
                new UpdatesWidgetProvider().onUpdate(context, manager, ids);
            }
        } catch (Throwable ignored) {}
    }
}
