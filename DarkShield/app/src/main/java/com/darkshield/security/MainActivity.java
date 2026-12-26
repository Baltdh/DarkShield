package com.darkshield.security;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.provider.Settings;
import android.view.MotionEvent;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import com.darkshield.security.analysis.StaticApkAnalyzer;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class MainActivity extends android.app.Activity {
    private static final int REQUEST_NOTIFICATIONS = 1;
    private static final String PREFS = "darkshield_ui";
    private static final String KEY_LAST_SCAN_MILLIS = "last_scan_millis";
    private TextView score, summary, report, lastScan, nextAction, coverageHint;
    private ScanProgressView scanProgress;
    private View resultSection;
    private Button scan, cancelScan, remediation, toggleTechnical;
    private Switch appWatch;
    private ResultsPresenter results;
    private ScanReport lastScanReport;
    private String lastReport = "";

    private final ExecutorService exec = Executors.newSingleThreadExecutor();
    private Future<?> scanTask;
    private boolean cancelRequested;

    private final Handler progressHandler = new Handler(Looper.getMainLooper());
    private long phaseStartedAt;
    private final Runnable phaseTicker = new Runnable() {
        @Override public void run() {
            long elapsed = Math.max(0L, (System.nanoTime() - phaseStartedAt) / 1_000_000_000L);
            lastScan.setText("Nesta etapa há " + elapsed + " s");
            progressHandler.postDelayed(this, 1000L);
        }
    };

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        score = findViewById(R.id.score);
        summary = findViewById(R.id.summary);
        report = findViewById(R.id.report);
        lastScan = findViewById(R.id.last_scan);
        nextAction = findViewById(R.id.next_action);
        coverageHint = findViewById(R.id.coverage_hint);
        scanProgress = findViewById(R.id.scan_progress);
        resultSection = findViewById(R.id.result_section);
        scan = findViewById(R.id.scan);
        cancelScan = findViewById(R.id.cancel_scan);
        remediation = findViewById(R.id.remediation);
        toggleTechnical = findViewById(R.id.toggle_technical);
        results = new ResultsPresenter(this);
        protectSensitiveAction(remediation);

        scan.setOnClickListener(v -> startScan());
        cancelScan.setOnClickListener(v -> cancelActiveScan());
        remediation.setOnClickListener(v -> showRemediationCenter());
        toggleTechnical.setOnClickListener(v ->
                showTechnicalDetails(report.getVisibility() != View.VISIBLE));
        findViewById(R.id.settings).setOnClickListener(v -> openSecuritySettings());
        findViewById(R.id.share).setOnClickListener(v -> shareReport());
        findViewById(R.id.copy).setOnClickListener(v -> copyReport());
        restoreLastScanTimestamp();

        appWatch = findViewById(R.id.app_watch);
        appWatch.setChecked(AppWatch.isEnabled(this));
        appWatch.setOnClickListener(v -> changeAppWatch(appWatch.isChecked()));
    }

    private void changeAppWatch(boolean enable) {
        if (!enable) {
            AppWatch.disable(this);
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
            appWatch.setChecked(false);
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS},
                    REQUEST_NOTIFICATIONS);
            return;
        }
        boolean scheduled = AppWatch.enable(this);
        appWatch.setChecked(scheduled);
        Toast.makeText(this, scheduled
                        ? "Vigia ativada."
                        : "O Android não permitiu ativar a vigia.",
                Toast.LENGTH_SHORT).show();
    }

    @Override public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(requestCode, permissions, results);
        if (requestCode != REQUEST_NOTIFICATIONS) return;
        if (results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            changeAppWatch(true);
        } else {
            Toast.makeText(this, "Sem permitir notificações, a vigia não consegue avisar você.",
                    Toast.LENGTH_LONG).show();
        }
    }

    @Override protected void onDestroy() {
        progressHandler.removeCallbacks(phaseTicker);
        exec.shutdownNow();
        super.onDestroy();
    }

    private void startScan() {
        cancelRequested = false;
        lastScanReport = null;
        lastReport = "";
        resultSection.setVisibility(View.GONE);
        cancelScan.setText("Cancelar verificação");
        cancelScan.setEnabled(true);
        cancelScan.setVisibility(View.VISIBLE);
        scan.setEnabled(false);
        scan.setText("Verificando…");
        score.setText("Verificando…");
        score.setTextColor(getColor(R.color.text_primary));
        scanProgress.setPercent(0);
        enterPhase("Preparando inventário…");
        progressHandler.removeCallbacks(phaseTicker);
        progressHandler.post(phaseTicker);

        final long startedAt = System.nanoTime();
        final ScanTimingTracker timings = new ScanTimingTracker();
        scanTask = exec.submit(() -> {
            try {
                List<ScanFinding> findings =
                        new SecurityScanner(this).scan(new UiProgressListener(timings));
                long durationMillis = elapsedMillis(startedAt);
                runOnUiThread(() -> finishScan(findings, timings, durationMillis));
            } catch (Exception | OutOfMemoryError e) {
                long durationMillis = elapsedMillis(startedAt);
                runOnUiThread(() -> finishScanError(e, durationMillis));
            }
        });
    }

    /** Forwards scanner events, which arrive on the worker thread, to the UI thread. */
    private final class UiProgressListener implements SecurityScanner.ProgressListener {
        private final ScanTimingTracker timings;

        UiProgressListener(ScanTimingTracker timings) {
            this.timings = timings;
        }

        @Override public void onProgress(int completed, int total, String packageName) {
            int percent = total <= 0 ? 5 : 5 + (int) ((completed * 80L) / total);
            updateUi(() -> advanceProgress(percent));
        }

        @Override public void onPackageStart(int completed, int total, String packageName) {
            updateUi(() -> enterPhase("Aplicativo " + (completed + 1) + " de " + total
                    + "\n" + (packageName == null ? "pacote desconhecido" : packageName)));
        }

        @Override public void onPackageComplete(
                int completed, int total, String packageName, long durationMillis,
                StaticApkAnalyzer.TimingSnapshot timing) {
            timings.record(packageName, durationMillis, timing);
        }

        @Override public void onStage(String stage) {
            updateUi(() -> {
                enterPhase(stage);
                advanceProgress(UiText.progressForStage(stage));
            });
        }

        private void updateUi(Runnable update) {
            runOnUiThread(() -> {
                if (!isFinishing() && !isDestroyed() && !cancelRequested) update.run();
            });
        }
    }

    private void enterPhase(String phase) {
        phaseStartedAt = System.nanoTime();
        summary.setText(phase);
    }

    private void advanceProgress(int percent) {
        if (percent > scanProgress.getPercent()) scanProgress.setPercent(percent);
    }

    private static long elapsedMillis(long startedAt) {
        return Math.max(0L, (System.nanoTime() - startedAt) / 1_000_000L);
    }

    private void cancelActiveScan() {
        if (scanTask == null || scanTask.isDone()) return;
        cancelRequested = true;
        cancelScan.setEnabled(false);
        cancelScan.setText("Cancelando…");
        scanTask.cancel(true);
    }

    /** Returns the controls to rest, whatever the outcome of the scan was. */
    private void leaveScanningState(String scanLabel) {
        progressHandler.removeCallbacks(phaseTicker);
        cancelScan.setVisibility(View.GONE);
        scan.setText(scanLabel);
        scan.setEnabled(true);
    }

    private void finishScan(
            List<ScanFinding> findings, ScanTimingTracker timings, long durationMillis) {
        // Cancellation can race with the worker finishing. Never publish a completed report
        // after the user has already requested cancellation.
        if (cancelRequested) {
            finishScanError(new InterruptedException(), durationMillis);
            return;
        }
        if (isFinishing() || isDestroyed()) return;
        leaveScanningState("Verificar novamente");

        ScanReport scanReport = new ScanReport(findings);
        lastScanReport = scanReport;
        ScanFinding.Level highest = scanReport.highestLevel();
        int risk = scanReport.getScore();
        int review = scanReport.countRequiringReview();
        String status = scanReport.getStatus();

        // The colour follows the same severity as the status text. A single severe
        // finding has a low score and must not be painted as safe.
        int color = ResultsPresenter.colorFor(highest);
        scanProgress.showScore(risk, color);
        score.setText(UiText.sentenceCase(status));
        score.setTextColor(getColor(color));
        int packages = scanReport.packageSummaries().size();
        summary.setText(review == 0
                ? "Nenhum indicador que exija revisão foi encontrado."
                : UiText.quantity(review, "item para revisar", "itens para revisar")
                        + " • " + UiText.quantity(packages, "aplicativo com sinais", "aplicativos com sinais"));

        long completedAt = System.currentTimeMillis();
        saveLastScanTimestamp(completedAt);
        lastScan.setText(formatTimestamp(completedAt)
                + " • duração " + formatDuration(durationMillis));
        nextAction.setText(nextStep(highest));
        remediation.setVisibility(
                RemediationPlanner.plan(findings).isEmpty() ? View.GONE : View.VISIBLE);

        String details = scanReport.details();
        String informational = scanReport.informationalDetails();
        lastReport = UiText.limitForSharing(
                buildShareReport(scanReport, status, risk, details, informational),
                buildShareReport(scanReport, status, risk, details, ""));
        report.setText(technicalText(scanReport, timings, informational));
        showTechnicalDetails(false);
        results.show(scanReport);
        resultSection.setVisibility(View.VISIBLE);
        coverageHint.setText("A pontuação é heurística: um achado não prova invasão ou malware.");
    }

    private static String nextStep(ScanFinding.Level highest) {
        switch (highest) {
            case CRITICAL:
            case HIGH:
                return "Revise primeiro os itens críticos e altos da lista abaixo.";
            case MEDIUM:
                return "Confira se você reconhece os aplicativos abaixo e se eles precisam dos acessos listados.";
            default:
                return "Mantenha o Android e seus aplicativos atualizados e repita a verificação de tempos em tempos.";
        }
    }

    private void showTechnicalDetails(boolean visible) {
        report.setVisibility(visible ? View.VISIBLE : View.GONE);
        toggleTechnical.setText(visible
                ? "Ocultar informações técnicas" : "Mostrar informações técnicas");
    }

    private String technicalText(
            ScanReport scanReport, ScanTimingTracker timings, String informational) {
        StringBuilder text = new StringBuilder();
        text.append("Registros: ").append(scanReport.getFindings().size())
                .append("\nPontos brutos: ").append(scanReport.getRawPoints());
        ScanTimingTracker.Entry slowest = timings.slowest();
        if (slowest != null) {
            text.append("\nAnálise mais demorada: ").append(slowest.packageName)
                    .append(", ").append(formatDuration(slowest.durationMillis))
                    .append(formatStaticTiming(slowest.staticApkTiming));
        }
        if (!informational.isEmpty()) text.append("\n\n").append(informational);
        return text.toString();
    }

    private void showRemediationCenter() {
        if (lastScanReport == null) {
            Toast.makeText(this, "Execute uma verificação primeiro.", Toast.LENGTH_SHORT).show();
            return;
        }

        List<RemediationPlanner.Action> actions =
                RemediationPlanner.plan(lastScanReport.getFindings());
        if (actions.isEmpty()) {
            Toast.makeText(this, "Nenhuma correção segura foi identificada.", Toast.LENGTH_SHORT).show();
            return;
        }

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        container.setPadding(pad, dp(8), pad, dp(8));
        container.addView(text(
                "Cada botão abre a tela oficial do Android. Nada muda sem a sua confirmação.",
                14, R.color.text_secondary, 0));

        // Actions arrive ordered by severity; keep the ones of an app together.
        Map<String, List<RemediationPlanner.Action>> byPackage = new LinkedHashMap<>();
        for (RemediationPlanner.Action action : actions) {
            byPackage.computeIfAbsent(action.packageName, key -> new ArrayList<>()).add(action);
        }
        for (Map.Entry<String, List<RemediationPlanner.Action>> entry : byPackage.entrySet()) {
            container.addView(remediationCard(entry.getKey(), entry.getValue()));
        }

        ScrollView dialogScroll = new ScrollView(this);
        dialogScroll.addView(container);

        android.app.AlertDialog dialog = new android.app.AlertDialog.Builder(this)
                .setTitle("Central de correções")
                .setView(dialogScroll)
                .setPositiveButton("Fechar", null)
                .create();
        setOverlayProtection(true);
        dialog.setOnDismissListener(ignored -> setOverlayProtection(false));
        dialog.show();
        protectSensitiveAction(dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE));
    }

    private View remediationCard(String packageName, List<RemediationPlanner.Action> actions) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(0, dp(20), 0, 0);

        String label = results.appLabel(packageName);
        card.addView(text(label, 16, R.color.text_primary, 0));
        if (!label.equals(packageName)) {
            card.addView(text(packageName, 12, R.color.text_muted, 0));
        }

        boolean uninstallCandidate = false;
        for (RemediationPlanner.Action action : actions) {
            uninstallCandidate |= action.uninstallCandidate;
            card.addView(text(action.reason, 13, R.color.text_secondary, 10));
            card.addView(remediationButton(action.shortTitle(), v -> openRemediation(action)));
        }
        // Android refuses to uninstall system apps, so do not offer it for them.
        if (uninstallCandidate && !results.isSystemApp(packageName)) {
            Button uninstall = remediationButton("Desinstalar aplicativo",
                    v -> requestPackageUninstall(packageName));
            uninstall.setTextColor(getColor(R.color.severity_critical));
            card.addView(uninstall);
        }
        return card;
    }

    private Button remediationButton(String label, View.OnClickListener listener) {
        Button button = new Button(this, null, 0, R.style.Button_Secondary);
        button.setText(label);
        protectSensitiveAction(button);
        button.setOnClickListener(listener);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(8);
        button.setLayoutParams(params);
        return button;
    }

    private TextView text(String value, int sizeSp, int colorResource, int topPaddingDp) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(sizeSp);
        view.setTextColor(getColor(colorResource));
        view.setPadding(0, dp(topPaddingDp), 0, 0);
        return view;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void protectSensitiveAction(View view) {
        if (view == null) return;
        view.setFilterTouchesWhenObscured(true);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            view.setOnTouchListener((v, event) -> {
                if ((event.getFlags() & MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0) {
                    if (event.getActionMasked() == MotionEvent.ACTION_DOWN) {
                        Toast.makeText(this,
                                "Ação bloqueada porque outra janela está cobrindo parte da tela.",
                                Toast.LENGTH_SHORT).show();
                    }
                    return true;
                }
                return false;
            });
        }
    }

    private void setOverlayProtection(boolean enabled) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return;
        try {
            getWindow().setHideOverlayWindows(enabled);
        } catch (Exception ignored) {
            // A proteção de toque por View continua ativa mesmo se o OEM não aceitar esta chamada.
        }
    }

    private void requestPackageUninstall(String packageName) {
        if (packageName == null || packageName.trim().isEmpty()
                || getPackageName().equals(packageName)) {
            Toast.makeText(this,
                    "Não é possível iniciar a remoção deste pacote.",
                    Toast.LENGTH_SHORT).show();
            return;
        }

        try {
            Intent uninstall = new Intent(
                    Intent.ACTION_UNINSTALL_PACKAGE, Uri.parse("package:" + packageName));
            startActivity(uninstall);
        } catch (Exception first) {
            try {
                startActivity(new Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:" + packageName)));
            } catch (Exception second) {
                Toast.makeText(this,
                        "O Android não disponibilizou a tela de desinstalação.",
                        Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void openRemediation(RemediationPlanner.Action action) {
        Intent intent;
        Uri packageUri = Uri.parse("package:" + action.packageName);
        switch (action.kind) {
            case ACCESSIBILITY:
                intent = new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS);
                break;
            case NOTIFICATIONS:
                intent = new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS);
                break;
            case OVERLAY:
                intent = new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, packageUri);
                break;
            case WRITE_SETTINGS:
                intent = new Intent(Settings.ACTION_MANAGE_WRITE_SETTINGS, packageUri);
                break;
            case UNKNOWN_SOURCES:
                intent = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, packageUri);
                break;
            case USAGE_ACCESS:
                intent = new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS);
                break;
            case BATTERY_OPTIMIZATION:
                intent = new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS);
                break;
            case SECURITY:
                intent = new Intent(Settings.ACTION_SECURITY_SETTINGS);
                break;
            default:
                intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri);
                break;
        }

        try {
            startActivity(intent);
        } catch (Exception first) {
            try {
                startActivity(new Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri));
            } catch (Exception second) {
                Toast.makeText(this,
                        "O Android não disponibilizou a tela de correção para este item.",
                        Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void saveLastScanTimestamp(long timestamp) {
        try {
            getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit()
                    .putLong(KEY_LAST_SCAN_MILLIS, timestamp)
                    .apply();
        } catch (Exception ignored) {
            // A interface continua funcionando mesmo se a persistência local falhar.
        }
    }

    private void restoreLastScanTimestamp() {
        try {
            long timestamp = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .getLong(KEY_LAST_SCAN_MILLIS, 0L);
            if (timestamp <= 0L) return;
            lastScan.setText("Última verificação: " + formatTimestamp(timestamp));
        } catch (Exception ignored) {
            // Não bloquear a tela inicial por falha de leitura das preferências.
        }
    }

    private static String formatTimestamp(long timestamp) {
        return new SimpleDateFormat("dd/MM/yyyy 'às' HH:mm", Locale.getDefault())
                .format(new Date(timestamp));
    }

    private String formatDuration(long durationMillis) {
        if (durationMillis < 1000L) return durationMillis + " ms";
        return String.format(Locale.getDefault(), "%.1f s", durationMillis / 1000.0);
    }

    private String formatStaticTiming(StaticApkAnalyzer.TimingSnapshot timing) {
        if (timing == null) return "";
        if (timing.cacheHit) return " (cache reutilizado)";
        return " (ZIP: " + formatDuration(timing.zipMillis)
                + "; SHA-256: " + formatDuration(timing.hashMillis)
                + "; amostra: " + timing.contentBytesScanned + " B)";
    }

    private void finishScanError(Throwable error, long durationMillis) {
        if (isFinishing() || isDestroyed()) return;
        leaveScanningState(cancelRequested ? "Verificar novamente" : "Tentar novamente");
        scanProgress.showIdle();
        lastScan.setText("Interrompida após " + formatDuration(durationMillis));
        if (cancelRequested) {
            cancelRequested = false;
            score.setText("Verificação cancelada");
            summary.setText("Nenhum resultado parcial foi mantido.");
            return;
        }
        android.util.Log.e("DarkShield", "Falha na verificação", error);
        score.setText("Verificação não concluída");
        String message = error.getMessage();
        summary.setText("Tente novamente. O erro, por si só, não indica comprometimento."
                + (message == null || message.trim().isEmpty() ? "" : "\n" + message));
    }

    private String renderReportDetails(String details, String informational) {
        if (details.isEmpty() && informational.isEmpty()) {
            return "Nenhum indicador que exija revisão imediata foi encontrado.";
        }
        StringBuilder out = new StringBuilder();
        if (!details.isEmpty()) out.append(details);
        if (!informational.isEmpty()) {
            if (out.length() > 0) out.append("\n\n");
            out.append("INFORMAÇÕES TÉCNICAS\n\n").append(informational);
        }
        return out.toString();
    }

    private String buildShareReport(
            ScanReport report, String status, int risk, String details, String informational) {
        StringBuilder b = new StringBuilder();
        b.append("DarkShield — Relatório de segurança\n");
        b.append("Status: ").append(status).append("\n");
        b.append("Score heurístico: ").append(risk).append("/100\n");
        b.append("Pontos heurísticos brutos: ").append(report.getRawPoints()).append("\n");
        b.append("Crítico: ").append(report.count(ScanFinding.Level.CRITICAL))
                .append(" | Alto: ").append(report.count(ScanFinding.Level.HIGH))
                .append(" | Médio: ").append(report.count(ScanFinding.Level.MEDIUM))
                .append(" | Baixo: ").append(report.count(ScanFinding.Level.LOW)).append("\n");
        b.append("Itens para revisão: ").append(report.countRequiringReview()).append("\n");
        b.append("Registros totais: ").append(report.getFindings().size()).append("\n");
        String packageSummary = report.packageSummary();
        if (!packageSummary.isEmpty()) {
            b.append("\nPacotes com sinais para revisão:\n").append(packageSummary).append("\n");
        }
        b.append("\n").append(renderReportDetails(details, informational)).append("\n");
        b.append(
                "Nota: indicadores heurísticos não constituem prova automática "
                        + "de malware ou invasão.\n"
        );
        return b.toString();
    }

    private void shareReport() {
        if (lastReport.isEmpty()) {
            Toast.makeText(this, "Execute uma verificação primeiro.", Toast.LENGTH_SHORT).show();
            return;
        }

        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_SUBJECT, "DarkShield — Relatório de segurança");
        send.putExtra(Intent.EXTRA_TEXT, lastReport);
        try {
            startActivity(Intent.createChooser(send, "Compartilhar relatório"));
        } catch (Exception e) {
            Toast.makeText(this,
                    "Não foi possível abrir um aplicativo para compartilhar o relatório.",
                    Toast.LENGTH_SHORT).show();
        }
    }

    private void copyReport() {
        if (lastReport.isEmpty()) {
            Toast.makeText(this, "Execute uma verificação primeiro.", Toast.LENGTH_SHORT).show();
            return;
        }

        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            Toast.makeText(this, "Não foi possível acessar a área de transferência.", Toast.LENGTH_SHORT).show();
            return;
        }

        ClipData clipData = ClipData.newPlainText(
                "DarkShield — Relatório de segurança", lastReport);
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
        clipData.getDescription().setExtras(extras);
        try {
            clipboard.setPrimaryClip(clipData);
        } catch (RuntimeException e) {
            Toast.makeText(this, "Não foi possível copiar o relatório.", Toast.LENGTH_SHORT).show();
            return;
        }
        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.S_V2) {
            Toast.makeText(this, "Relatório copiado.", Toast.LENGTH_SHORT).show();
        }
    }

    private void openSecuritySettings() {
        try {
            startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
        } catch (Exception e) {
            Toast.makeText(this,
                    "Não foi possível abrir as configurações de segurança.",
                    Toast.LENGTH_SHORT).show();
        }
    }
}
