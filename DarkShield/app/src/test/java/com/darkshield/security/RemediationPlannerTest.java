package com.darkshield.security;

import java.util.Arrays;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

public class RemediationPlannerTest {
    @Test public void highFindingCreatesSafeReviewAction() {
        ScanFinding finding = new ScanFinding(
                ScanFinding.Level.HIGH,
                "Serviço de acessibilidade ativo",
                "Serviço desconhecido",
                "com.example.suspicious",
                8,
                "Revise");
        List<RemediationPlanner.Action> actions =
                RemediationPlanner.plan(Arrays.asList(finding));

        assertEquals(1, actions.size());
        assertEquals("com.example.suspicious", actions.get(0).packageName);
        assertEquals(RemediationPlanner.Kind.ACCESSIBILITY, actions.get(0).kind);
        assertTrue(actions.get(0).uninstallCandidate);
    }

    @Test public void infoFindingDoesNotCreateCorrection() {
        ScanFinding finding = new ScanFinding(
                ScanFinding.Level.INFO,
                "Acesso a contatos",
                "Uso normal",
                "com.example.normal",
                0,
                null);
        assertTrue(RemediationPlanner.plan(Arrays.asList(finding)).isEmpty());
    }
    @Test public void preservesDistinctActionsAtSameSeverityForSameApp() {
        ScanFinding accessibility = new ScanFinding(
                ScanFinding.Level.HIGH,
                "Serviço de acessibilidade ativo",
                "Acessibilidade ativa",
                "com.example.suspicious",
                8,
                "Revise");
        ScanFinding overlay = new ScanFinding(
                ScanFinding.Level.HIGH,
                "Permissão de sobreposição concedida",
                "Sobreposição ativa",
                "com.example.suspicious",
                7,
                "Revise");

        List<RemediationPlanner.Action> actions =
                RemediationPlanner.plan(Arrays.asList(accessibility, overlay));

        assertEquals(2, actions.size());
        assertEquals(RemediationPlanner.Kind.ACCESSIBILITY, actions.get(0).kind);
        assertEquals(RemediationPlanner.Kind.OVERLAY, actions.get(1).kind);
        assertTrue(actions.get(0).uninstallCandidate);
        assertTrue(actions.get(1).uninstallCandidate);
    }

    @Test public void batteryExemptionGetsDedicatedRemediation() {
        ScanFinding finding = new ScanFinding(
                ScanFinding.Level.MEDIUM,
                "Exceção de otimização de bateria ativa",
                "App fora das otimizações",
                "com.example.background",
                3,
                "Revise");

        List<RemediationPlanner.Action> actions =
                RemediationPlanner.plan(Arrays.asList(finding));

        assertEquals(1, actions.size());
        assertEquals(RemediationPlanner.Kind.BATTERY_OPTIMIZATION, actions.get(0).kind);
        assertTrue(actions.get(0).title.contains("segundo plano"));
        assertFalse(actions.get(0).uninstallCandidate);
    }

    @Test public void activeDeviceAdminRequiresPrivilegeReviewBeforeUninstall() {
        ScanFinding finding = new ScanFinding(
                ScanFinding.Level.HIGH,
                "Administrador do dispositivo ativo",
                "Administrador ativo",
                "com.example.admin",
                8,
                "Revise");

        List<RemediationPlanner.Action> actions =
                RemediationPlanner.plan(Arrays.asList(finding));

        assertEquals(1, actions.size());
        assertEquals(RemediationPlanner.Kind.SECURITY, actions.get(0).kind);
        assertFalse(actions.get(0).uninstallCandidate);
    }

    @Test public void severeFindingIsNotHiddenByEarlierMinorOnes() {
        List<ScanFinding> findings = new java.util.ArrayList<>();
        for (int i = 0; i < 40; i++) {
            findings.add(new ScanFinding(ScanFinding.Level.LOW,
                    "Inicialização automática declarada", "d", "com.example.app" + i, 1, null));
        }
        findings.add(new ScanFinding(ScanFinding.Level.HIGH,
                "Assinatura do aplicativo alterada", "Assinatura diferente",
                "com.example.app0", 8, null));

        RemediationPlanner.Action first = RemediationPlanner.plan(findings).get(0);

        assertEquals("com.example.app0", first.packageName);
        assertEquals("Assinatura diferente", first.reason);
        assertTrue(first.uninstallCandidate);
    }
}
