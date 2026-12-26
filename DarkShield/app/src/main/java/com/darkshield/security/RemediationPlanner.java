package com.darkshield.security;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Converts findings into safe, user-confirmed remediation targets.
 * It never changes settings or removes an app by itself.
 */
public final class RemediationPlanner {
    public enum Kind {
        ACCESSIBILITY,
        NOTIFICATIONS,
        OVERLAY,
        WRITE_SETTINGS,
        UNKNOWN_SOURCES,
        USAGE_ACCESS,
        BATTERY_OPTIMIZATION,
        SECURITY,
        APP_DETAILS
    }

    public static final class Action {
        public final String packageName;
        public final String title;
        public final String reason;
        public final Kind kind;
        public final boolean uninstallCandidate;

        Action(String packageName, String title, String reason, Kind kind, boolean uninstallCandidate) {
            this.packageName = packageName;
            this.title = title;
            this.reason = reason;
            this.kind = kind;
            this.uninstallCandidate = uninstallCandidate;
        }

        /** Action name without the package, for screens that already show the app. */
        public String shortTitle() {
            return actionPrefix(kind);
        }
    }

    private static String actionTitle(Kind kind, String packageName) {
        return actionPrefix(kind) + " • " + packageName;
    }

    private static String actionPrefix(Kind kind) {
        switch (kind) {
            case ACCESSIBILITY: return "Revisar acessibilidade";
            case NOTIFICATIONS: return "Revisar notificações";
            case OVERLAY: return "Revisar sobreposição";
            case WRITE_SETTINGS: return "Revisar configurações do sistema";
            case UNKNOWN_SOURCES: return "Revisar instalação de APKs";
            case USAGE_ACCESS: return "Revisar dados de uso";
            case BATTERY_OPTIMIZATION: return "Revisar atividade em segundo plano";
            case SECURITY: return "Revisar administrador do dispositivo";
            default: return "Revisar aplicativo";
        }
    }

    private static final int MAX_ACTIONS = 12;

    private RemediationPlanner() {}

    public static List<Action> plan(List<ScanFinding> findings) {
        List<Action> result = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        if (findings == null) return result;

        List<ScanFinding> ordered = new ArrayList<>();
        for (ScanFinding f : findings) {
            if (f == null || f.level == null || f.level == ScanFinding.Level.INFO
                    || f.packageName == null || f.packageName.trim().isEmpty()) {
                continue;
            }
            ordered.add(f);
        }
        // Most severe first, so the limit below never hides a serious finding
        // and duplicates keep the strongest reason. The sort is stable.
        ordered.sort((left, right) ->
                Integer.compare(right.level.ordinal(), left.level.ordinal()));

        for (ScanFinding f : ordered) {
            String pkg = f.packageName.trim();
            String title = f.title == null ? "" : f.title.toLowerCase(Locale.ROOT);
            Kind kind;
            if (title.contains("acessibilidade")) {
                kind = Kind.ACCESSIBILITY;
            } else if (title.contains("notifica")) {
                kind = Kind.NOTIFICATIONS;
            } else if (title.contains("sobreposição")) {
                kind = Kind.OVERLAY;
            } else if (title.contains("write_settings")
                    || title.contains("modificar configurações")) {
                kind = Kind.WRITE_SETTINGS;
            } else if (title.contains("instalação de apk")) {
                kind = Kind.UNKNOWN_SOURCES;
            } else if (title.contains("dados de uso")) {
                kind = Kind.USAGE_ACCESS;
            } else if (title.contains("otimização de bateria")) {
                kind = Kind.BATTERY_OPTIMIZATION;
            } else if (title.contains("administrador")) {
                kind = Kind.SECURITY;
            } else {
                kind = Kind.APP_DETAILS;
            }

            String key = pkg + "|" + kind;
            if (!seen.add(key)) continue;

            boolean uninstallCandidate = (f.level == ScanFinding.Level.CRITICAL
                    || f.level == ScanFinding.Level.HIGH)
                    && kind != Kind.SECURITY;
            result.add(new Action(
                    pkg,
                    actionTitle(kind, pkg),
                    f.detail == null ? "Indicador que merece revisão." : f.detail,
                    kind,
                    uninstallCandidate));
            if (result.size() >= MAX_ACTIONS) break;
        }
        return result;
    }
}
