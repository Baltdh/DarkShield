package com.darkshield.security;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.admin.DevicePolicyManager;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.provider.Settings;
import android.util.Log;
import android.view.accessibility.AccessibilityManager;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Periodically inspects apps that were installed, updated or given special
 * access since the last run, and notifies when one of them looks dangerous.
 */
public final class AppWatch extends JobService {
    private static final int JOB_ID = 1;
    /** Shortest interval that Android accepts for a periodic job. */
    private static final long INTERVAL_MILLIS = 15L * 60L * 1000L;
    private static final String CHANNEL = "app_watch";
    private static final String PREFS = "darkshield_app_watch";

    private Thread worker;

    static boolean isEnabled(Context context) {
        return context.getSystemService(JobScheduler.class).getPendingJob(JOB_ID) != null;
    }

    static boolean enable(Context context) {
        // Forget the old state: the first run only records what is already installed.
        state(context).edit().clear().apply();
        JobInfo job = new JobInfo.Builder(JOB_ID, new ComponentName(context, AppWatch.class))
                .setPeriodic(INTERVAL_MILLIS)
                .setPersisted(true)
                .build();
        return context.getSystemService(JobScheduler.class).schedule(job)
                == JobScheduler.RESULT_SUCCESS;
    }

    static void disable(Context context) {
        context.getSystemService(JobScheduler.class).cancel(JOB_ID);
    }

    @Override public boolean onStartJob(JobParameters params) {
        worker = new Thread(() -> {
            try {
                check(this);
            } catch (Exception e) {
                Log.w("DarkShield", "Vigia interrompida; nova tentativa no próximo ciclo", e);
            }
            jobFinished(params, false);
        }, "AppWatch");
        worker.start();
        return true;
    }

    @Override public boolean onStopJob(JobParameters params) {
        if (worker != null) worker.interrupt();
        return false;
    }

    static void check(Context context) {
        SharedPreferences prefs = state(context);
        Map<String, String> previous = new HashMap<>();
        for (Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
            previous.put(entry.getKey(), String.valueOf(entry.getValue()));
        }
        Map<String, String> current = snapshot(context);
        if (!previous.isEmpty()) {
            SecurityScanner scanner = new SecurityScanner(context);
            for (String packageName : changed(previous, current)) {
                if (Thread.currentThread().isInterrupted()) return;
                List<ScanFinding> findings = scanner.scanPackage(packageName);
                ScanReport report = new ScanReport(findings);
                if (report.highestLevel().ordinal() >= ScanFinding.Level.HIGH.ordinal()) {
                    notifyRisk(context, packageName, report);
                }
                // Saved one by one so that an interrupted run never repeats a warning.
                prefs.edit().putString(packageName, current.get(packageName)).apply();
            }
        }
        SharedPreferences.Editor editor = prefs.edit().clear();
        for (Map.Entry<String, String> entry : current.entrySet()) {
            editor.putString(entry.getKey(), entry.getValue());
        }
        editor.apply();
    }

    static List<String> changed(Map<String, String> previous, Map<String, String> current) {
        List<String> result = new ArrayList<>();
        for (Map.Entry<String, String> entry : current.entrySet()) {
            if (!entry.getValue().equals(previous.get(entry.getKey()))) result.add(entry.getKey());
        }
        return result;
    }

    /** Update time plus special access of every app, so that a change in either is noticed. */
    private static Map<String, String> snapshot(Context context) {
        Set<String> accessibility = new HashSet<>();
        AccessibilityManager manager = context.getSystemService(AccessibilityManager.class);
        for (AccessibilityServiceInfo info : manager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
            ComponentName component = ComponentName.unflattenFromString(info.getId());
            if (component != null) accessibility.add(component.getPackageName());
        }
        Set<String> listeners = new HashSet<>();
        String enabled = Settings.Secure.getString(
                context.getContentResolver(), "enabled_notification_listeners");
        for (String entry : enabled == null ? new String[0] : enabled.split(":")) {
            ComponentName component = ComponentName.unflattenFromString(entry);
            if (component != null) listeners.add(component.getPackageName());
        }
        Set<String> admins = new HashSet<>();
        List<ComponentName> active =
                context.getSystemService(DevicePolicyManager.class).getActiveAdmins();
        if (active != null) {
            for (ComponentName admin : active) admins.add(admin.getPackageName());
        }

        Map<String, String> result = new HashMap<>();
        for (PackageInfo app : context.getPackageManager().getInstalledPackages(0)) {
            String name = app.packageName;
            result.put(name, app.lastUpdateTime
                    + (accessibility.contains(name) ? "a" : "")
                    + (listeners.contains(name) ? "n" : "")
                    + (admins.contains(name) ? "d" : ""));
        }
        return result;
    }

    private static void notifyRisk(Context context, String packageName, ScanReport report) {
        String label = packageName;
        try {
            label = String.valueOf(context.getPackageManager().getApplicationLabel(
                    context.getPackageManager().getApplicationInfo(packageName, 0)));
        } catch (Exception ignored) {
            // Keep the package name when the label is not available.
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(
                CHANNEL, "Aplicativos de risco", NotificationManager.IMPORTANCE_HIGH));
        PendingIntent open = PendingIntent.getActivity(context, 0,
                new Intent(context, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        String reason = report.groups(report.highestLevel()).get(0).findings.get(0).title;
        manager.notify(packageName, 1, new Notification.Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_notification)
                .setColor(context.getColor(R.color.accent))
                .setContentTitle("Risco " + report.highestLevel().label.toLowerCase(
                        java.util.Locale.ROOT) + ": " + label)
                .setContentText(reason)
                .setStyle(new Notification.BigTextStyle().bigText(
                        reason + ". Abra o DarkShield e faça uma verificação para ver os detalhes."))
                .setContentIntent(open)
                .setAutoCancel(true)
                .build());
    }

    private static SharedPreferences state(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
