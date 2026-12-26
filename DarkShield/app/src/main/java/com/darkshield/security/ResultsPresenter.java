package com.darkshield.security;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.net.Uri;
import android.provider.Settings;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.text.style.RelativeSizeSpan;
import android.text.style.StyleSpan;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** Shows the findings as expandable cards, one per app, with a severity filter. */
final class ResultsPresenter {
    /** Cards added at a time; a phone can have more than a hundred apps with findings. */
    private static final int PAGE_SIZE = 20;

    private final Activity activity;
    private final PackageManager packageManager;
    private final LinearLayout container;
    private final TextView title;
    private final Button showMore;
    private final Map<ScanFinding.Level, TextView> tiles =
            new EnumMap<>(ScanFinding.Level.class);

    private ScanReport report;
    private ScanFinding.Level filter;
    private List<ScanReport.Group> groups;
    private int shown;

    ResultsPresenter(Activity activity) {
        this.activity = activity;
        packageManager = activity.getPackageManager();
        container = activity.findViewById(R.id.results);
        title = activity.findViewById(R.id.results_title);
        showMore = activity.findViewById(R.id.show_more);
        showMore.setOnClickListener(v -> showNextPage());
        tiles.put(ScanFinding.Level.CRITICAL, activity.findViewById(R.id.count_critical));
        tiles.put(ScanFinding.Level.HIGH, activity.findViewById(R.id.count_high));
        tiles.put(ScanFinding.Level.MEDIUM, activity.findViewById(R.id.count_medium));
        tiles.put(ScanFinding.Level.LOW, activity.findViewById(R.id.count_low));
    }

    static int colorFor(ScanFinding.Level level) {
        switch (level) {
            case CRITICAL: return R.color.severity_critical;
            case HIGH: return R.color.severity_high;
            case MEDIUM: return R.color.severity_medium;
            case LOW: return R.color.severity_low;
            default: return R.color.severity_none;
        }
    }

    void show(ScanReport newReport) {
        report = newReport;
        for (Map.Entry<ScanFinding.Level, TextView> entry : tiles.entrySet()) {
            ScanFinding.Level level = entry.getKey();
            TextView tile = entry.getValue();
            int count = report.count(level);
            tile.setText(tileText(level, count));
            tile.setContentDescription("Severidade " + level.label + ": "
                    + UiText.quantity(count, "achado", "achados"));
            tile.setOnClickListener(count == 0
                    ? null : v -> applyFilter(filter == level ? null : level));
            tile.setClickable(count > 0);
        }
        applyFilter(null);
    }

    private CharSequence tileText(ScanFinding.Level level, int count) {
        String number = String.valueOf(count);
        SpannableString text = new SpannableString(number + "\n" + level.label);
        int color = count == 0 ? R.color.text_muted : colorFor(level);
        text.setSpan(new RelativeSizeSpan(1.8f), 0, number.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        text.setSpan(new StyleSpan(Typeface.BOLD), 0, number.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        text.setSpan(new ForegroundColorSpan(activity.getColor(color)), 0, number.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return text;
    }

    private void applyFilter(ScanFinding.Level level) {
        filter = level;
        for (Map.Entry<ScanFinding.Level, TextView> entry : tiles.entrySet()) {
            entry.getValue().setSelected(entry.getKey() == level);
        }
        title.setText(level == null
                ? "O que encontramos" : "Severidade: " + level.label.toLowerCase(java.util.Locale.ROOT));
        groups = report.groups(level);
        container.removeAllViews();
        shown = 0;
        if (groups.isEmpty()) {
            TextView empty = text("Nada para revisar no momento.", 15, R.color.text_secondary);
            empty.setPadding(0, dp(16), 0, 0);
            container.addView(empty);
        }
        showNextPage();
    }

    private void showNextPage() {
        int end = Math.min(groups.size(), shown + PAGE_SIZE);
        for (; shown < end; shown++) container.addView(card(groups.get(shown)));
        int remaining = groups.size() - shown;
        showMore.setVisibility(remaining > 0 ? View.VISIBLE : View.GONE);
        showMore.setText("Mostrar mais (" + remaining + ")");
    }

    private View card(ScanReport.Group group) {
        LinearLayout card = column();
        card.setBackgroundResource(R.drawable.bg_card_clickable);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams cardParams = matchWidth();
        cardParams.topMargin = dp(10);
        card.setLayoutParams(cardParams);

        LinearLayout header = new LinearLayout(activity);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ImageView icon = new ImageView(activity);
        icon.setImageDrawable(icon(group.packageName));
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        header.addView(icon, new LinearLayout.LayoutParams(dp(40), dp(40)));

        LinearLayout names = column();
        String label = group.packageName == null
                ? "Este aparelho" : appLabel(group.packageName);
        names.addView(singleLine(text(label, 16, R.color.text_primary)));
        ScanFinding.Level level = group.level();
        String count = UiText.quantity(group.findings.size(), "achado", "achados");
        SpannableString status = new SpannableString(level.label + " • " + count);
        status.setSpan(new ForegroundColorSpan(activity.getColor(colorFor(level))),
                0, level.label.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        status.setSpan(new StyleSpan(Typeface.BOLD),
                0, level.label.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        names.addView(singleLine(text(status, 13, R.color.text_muted)));
        LinearLayout.LayoutParams namesParams = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        namesParams.setMarginStart(dp(12));
        namesParams.setMarginEnd(dp(8));
        header.addView(names, namesParams);

        ImageView chevron = new ImageView(activity);
        chevron.setImageResource(R.drawable.ic_chevron);
        chevron.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        header.addView(chevron, new LinearLayout.LayoutParams(dp(24), dp(24)));
        card.addView(header, matchWidth());

        LinearLayout details = column();
        details.setVisibility(View.GONE);
        card.addView(details, matchWidth());
        card.setOnClickListener(v -> {
            // The details are only built when the card is opened for the first time.
            if (details.getChildCount() == 0) fillDetails(details, group);
            boolean open = details.getVisibility() != View.VISIBLE;
            details.setVisibility(open ? View.VISIBLE : View.GONE);
            chevron.setRotation(open ? 180f : 0f);
        });
        return card;
    }

    private void fillDetails(LinearLayout details, ScanReport.Group group) {
        if (group.packageName != null) {
            TextView packageName = text(group.packageName
                    + "\n" + report.classificationForPackage(group.packageName).label,
                    12, R.color.text_muted);
            packageName.setPadding(0, dp(10), 0, 0);
            details.addView(packageName);
        }
        for (ScanFinding finding : group.findings) {
            SpannableString heading = new SpannableString("●  " + finding.title);
            heading.setSpan(new ForegroundColorSpan(activity.getColor(colorFor(finding.level))),
                    0, 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            TextView findingTitle = text(heading, 15, R.color.text_primary);
            findingTitle.setContentDescription(
                    "Severidade " + finding.level.label + ": " + finding.title);
            findingTitle.setPadding(0, dp(16), 0, 0);
            details.addView(findingTitle);
            if (!TextUtils.isEmpty(finding.detail)) {
                TextView detail = text(finding.detail, 14, R.color.text_secondary);
                detail.setPadding(0, dp(4), 0, 0);
                details.addView(detail);
            }
            if (!TextUtils.isEmpty(finding.action)) {
                TextView action = text(finding.action, 14, R.color.accent_text);
                action.setPadding(0, dp(4), 0, 0);
                details.addView(action);
            }
        }
        if (group.packageName != null) {
            Button open = new Button(activity, null, 0, R.style.Button_Secondary);
            open.setText("Abrir detalhes do aplicativo");
            open.setOnClickListener(v -> openAppDetails(group.packageName));
            LinearLayout.LayoutParams params = matchWidth();
            params.topMargin = dp(16);
            details.addView(open, params);
        }
    }

    private void openAppDetails(String packageName) {
        try {
            activity.startActivity(new Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + packageName)));
        } catch (Exception e) {
            Toast.makeText(activity,
                    "Não foi possível abrir os detalhes deste aplicativo.",
                    Toast.LENGTH_SHORT).show();
        }
    }

    String appLabel(String packageName) {
        try {
            return String.valueOf(packageManager.getApplicationLabel(
                    packageManager.getApplicationInfo(packageName, 0)));
        } catch (Exception e) {
            return packageName;
        }
    }

    boolean isSystemApp(String packageName) {
        try {
            int flags = packageManager.getApplicationInfo(packageName, 0).flags;
            return (flags & (ApplicationInfo.FLAG_SYSTEM
                    | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
        } catch (Exception e) {
            return false;
        }
    }

    private Drawable icon(String packageName) {
        if (packageName != null) {
            try {
                return packageManager.getApplicationIcon(packageName);
            } catch (Exception ignored) {
                // The app may have been removed after the scan; use the shield below.
            }
        }
        return activity.getDrawable(R.drawable.ic_shield);
    }

    private TextView text(CharSequence value, int sizeSp, int colorResource) {
        TextView view = new TextView(activity);
        view.setText(value);
        view.setTextSize(sizeSp);
        view.setTextColor(activity.getColor(colorResource));
        return view;
    }

    private static TextView singleLine(TextView view) {
        view.setSingleLine(true);
        view.setEllipsize(TextUtils.TruncateAt.END);
        return view;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private static LinearLayout.LayoutParams matchWidth() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
