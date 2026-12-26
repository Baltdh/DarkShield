package com.darkshield.security;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class UiTextTest {
    private static String repeat(int length) {
        return new String(new char[length]).replace('\0', 'x');
    }

    @Test public void sharedReportStaysWithinTheBinderLimit() {
        int max = UiText.MAX_SHARED_CHARS;
        assertEquals("curto", UiText.limitForSharing("curto", "c"));
        assertTrue(UiText.limitForSharing(repeat(max + 1), "resumo").startsWith("resumo\n"));
        assertEquals(max, UiText.limitForSharing(
                repeat(max * 2), repeat(max * 2)).length());
    }

    @Test public void stagesAfterTheAppsKeepMovingForward() {
        int services = UiText.progressForStage("Verificando serviços especiais…");
        int correlation = UiText.progressForStage("Correlacionando indicadores…");
        int integrity = UiText.progressForStage("Verificando integridade do sistema…");
        int network = UiText.progressForStage("Verificando rede…");
        assertTrue(85 < services && services < correlation
                && correlation < integrity && integrity < network && network < 100);
    }
}
