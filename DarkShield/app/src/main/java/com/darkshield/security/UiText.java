package com.darkshield.security;

import java.util.Locale;

/** Text and progress rules of the main screen, free of Android dependencies. */
final class UiText {
    /**
     * Intents and the clipboard travel through binder, which fails near 1 MB.
     * Strings use two bytes per character, so this keeps a wide margin.
     */
    static final int MAX_SHARED_CHARS = 150_000;

    private UiText() {}

    static int progressForStage(String stage) {
        if (stage == null || stage.contains("Preparando")) return 2;
        if (stage.contains("Analisando aplicativos")) return 5;
        if (stage.contains("serviços especiais")) return 88;
        if (stage.contains("Correlacionando")) return 92;
        if (stage.contains("integridade")) return 95;
        if (stage.contains("rede")) return 98;
        if (stage.contains("Finalizando")) return 99;
        return 0;
    }

    static String quantity(int count, String singular, String plural) {
        return count + " " + (count == 1 ? singular : plural);
    }

    static String sentenceCase(String text) {
        if (text == null || text.isEmpty()) return "";
        String lower = text.toLowerCase(Locale.ROOT);
        return Character.toUpperCase(lower.charAt(0)) + lower.substring(1);
    }

    /** Uses the full report when it fits, then drops technical records, then truncates. */
    static String limitForSharing(String full, String withoutTechnical) {
        if (full.length() <= MAX_SHARED_CHARS) return full;
        String note = "\nRelatório reduzido por causa do tamanho.\n";
        if (withoutTechnical.length() + note.length() <= MAX_SHARED_CHARS) {
            return withoutTechnical + note;
        }
        return withoutTechnical.substring(0, MAX_SHARED_CHARS - note.length()) + note;
    }
}
