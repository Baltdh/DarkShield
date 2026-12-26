package com.darkshield.security;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class SecurityScannerTest {
    @Test public void unprotectedExportedProviderRequiresNoPermissions() {
        assertTrue(SecurityScanner.isUnprotectedExportedProvider(
                true, null, null));
    }

    @Test public void exportedProviderWithReadPermissionIsProtected() {
        assertFalse(SecurityScanner.isUnprotectedExportedProvider(
                true, "com.example.PROVIDER_ACCESS", null));
    }

    @Test public void exportedProviderWithReadOrWritePermissionIsProtected() {
        assertFalse(SecurityScanner.isUnprotectedExportedProvider(
                true, "com.example.READ", null));
        assertFalse(SecurityScanner.isUnprotectedExportedProvider(
                true, null, "com.example.WRITE"));
    }

    @Test public void providerWithWhitespacePermissionsIsUnprotected() {
        assertTrue(SecurityScanner.isUnprotectedExportedProvider(
                true, "  ", " 	 "));
    }

    @Test public void defaultInputMethodPackageParsesComponent() {
        assertEquals("com.example.keyboard",
                SecurityScanner.defaultInputMethodPackage(
                        "com.example.keyboard/.KeyboardService"));
    }

    @Test public void defaultInputMethodPackageTrimsComponent() {
        assertEquals("com.example.keyboard",
                SecurityScanner.defaultInputMethodPackage(
                        "  com.example.keyboard / .KeyboardService  "));
    }

    @Test public void invalidDefaultInputMethodReturnsNull() {
        assertNull(SecurityScanner.defaultInputMethodPackage("invalid"));
        assertNull(SecurityScanner.defaultInputMethodPackage(null));
        assertNull(SecurityScanner.defaultInputMethodPackage("/.KeyboardService"));
        assertNull(SecurityScanner.defaultInputMethodPackage("com.example.keyboard/"));
        assertNull(SecurityScanner.defaultInputMethodPackage("com.example.keyboard"));
        assertNull(SecurityScanner.defaultInputMethodPackage(" / "));
    }

    @Test public void nonExportedProviderIsNeverReportedAsUnprotected() {
        assertFalse(SecurityScanner.isUnprotectedExportedProvider(
                false, null, null));
    }
    @Test public void securityPatchAgeDaysCalculatesExactAge() {
        assertEquals(180,
                SecurityScanner.securityPatchAgeDays(
                        "2026-03-24",
                        java.time.LocalDate.of(2026, 9, 20)));
    }

    @Test public void securityPatchAgeDaysRejectsFutureAndMalformedDates() {
        assertEquals(-1,
                SecurityScanner.securityPatchAgeDays(
                        "2026-09-21",
                        java.time.LocalDate.of(2026, 9, 20)));
        assertEquals(-1,
                SecurityScanner.securityPatchAgeDays(
                        "not-a-date",
                        java.time.LocalDate.of(2026, 9, 20)));
        assertEquals(-1,
                SecurityScanner.securityPatchAgeDays(
                        null,
                        java.time.LocalDate.of(2026, 9, 20)));
    }

    @Test public void securityPatchAgeDaysHandlesMissingReferenceDate() {
        assertEquals(-1,
                SecurityScanner.securityPatchAgeDays(
                        "2026-03-24", null));
    }

    // AppOpsManager modes are inlined constants, so these run on a plain JVM.
    @Test public void undeclaredPermissionIsNeverAccessEvenWhenAppOpsAllowsIt() {
        assertFalse(SecurityScanner.isAccessEffective(
                false, false, android.app.AppOpsManager.MODE_ALLOWED, false));
        assertFalse(SecurityScanner.isAccessEffective(
                false, true, android.app.AppOpsManager.MODE_ALLOWED, true));
    }

    @Test public void deniedRuntimePermissionIsNotAccessWhenAppOpsAllowsIt() {
        assertFalse(SecurityScanner.isAccessEffective(
                true, false, android.app.AppOpsManager.MODE_ALLOWED, false));
    }

    @Test public void runtimePermissionNeedsGrantAndOperation() {
        assertTrue(SecurityScanner.isAccessEffective(
                true, true, android.app.AppOpsManager.MODE_ALLOWED, false));
        assertTrue(SecurityScanner.isAccessEffective(
                true, true, android.app.AppOpsManager.MODE_FOREGROUND, false));
        assertFalse(SecurityScanner.isAccessEffective(
                true, true, android.app.AppOpsManager.MODE_IGNORED, false));
        assertTrue(SecurityScanner.isAccessEffective(
                true, true, SecurityScanner.NO_APP_OP, false));
    }

    @Test public void specialAccessFollowsTheOperationMode() {
        assertTrue(SecurityScanner.isAccessEffective(
                true, false, android.app.AppOpsManager.MODE_ALLOWED, true));
        assertFalse(SecurityScanner.isAccessEffective(
                true, true, android.app.AppOpsManager.MODE_ERRORED, true));
        assertFalse(SecurityScanner.isAccessEffective(
                true, false, android.app.AppOpsManager.MODE_DEFAULT, true));
    }
}
