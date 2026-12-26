package com.darkshield.security.analysis;

import java.io.InputStreamReader;
import java.io.Reader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class ThreatDatabaseTest {
    @Test public void certificateWinsOverPackageName() throws Exception {
        ThreatDatabase database = ThreatDatabase.parse(new StringReader(
                "# comentário\nP\tcom.spy\tS\tPorNome\nC\tAB12\tS\tPorCertificado\nH\tFF\tS\tPorArquivo\n"));
        assertEquals("PorCertificado",
                database.matchIdentity("com.spy", Collections.singletonList("ab12")).name);
        assertEquals("PorNome",
                database.matchIdentity("com.spy", Collections.<String>emptyList()).name);
        assertEquals("PorArquivo", database.matchApk("ff").name);
        assertNull(database.matchIdentity("com.ok", Collections.singletonList("00")));
        assertNull(database.matchApk(null));
    }

    @Test public void bundledListIsReadable() throws Exception {
        try (Reader reader = new InputStreamReader(Files.newInputStream(
                Paths.get("src/main/assets/stalkerware.tsv")), StandardCharsets.UTF_8)) {
            assertTrue(ThreatDatabase.parse(reader).size() > 2000);
        }
    }
}
