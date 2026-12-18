/**
 * Copyright (C) 2013 Loophole, LLC
 * <p>
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.common.db;

import io.bastillion.common.util.AuthUtil;
import io.bastillion.manage.util.PasswordUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A fresh install has no fixed admin password: it takes the operator's adminInitialPassword,
 * else the AMI's instance id, else a random one written to a file only its owner can read.
 */
class DBInitServletTest {

    @Test
    void overrideWinsAndIsNotABootstrapPassword() {
        DBInitServlet.InitialPassword chosen = DBInitServlet.chooseInitialPassword("Operator-Chosen9", "i-0abc");
        assertEquals("Operator-Chosen9", chosen.password());
        assertEquals(DBInitServlet.InitialPassword.Source.OVERRIDE, chosen.source());
    }

    @Test
    void overrideMustMeetTheComplexityRule() {
        assertThrows(IllegalStateException.class, () -> DBInitServlet.chooseInitialPassword("weak", null));
    }

    @Test
    void overrideMayNotBeTheOldDefault() {
        // Fails complexity under the default rule anyway; this holds if an operator loosens it
        assertThrows(IllegalStateException.class,
                () -> DBInitServlet.chooseInitialPassword(AuthUtil.DEFAULT_PASSWORD, null));
    }

    @Test
    void instanceIdIsUsedOnTheAmiWithoutAnOverride() {
        DBInitServlet.InitialPassword chosen = DBInitServlet.chooseInitialPassword(null, "i-0abc123");
        assertEquals("i-0abc123", chosen.password());
        assertEquals(DBInitServlet.InitialPassword.Source.INSTANCE_ID, chosen.source());
    }

    @Test
    void otherwiseAPasswordIsGenerated() {
        DBInitServlet.InitialPassword chosen = DBInitServlet.chooseInitialPassword("", null);
        assertEquals(DBInitServlet.InitialPassword.Source.GENERATED, chosen.source());
        assertNotEquals(AuthUtil.DEFAULT_PASSWORD, chosen.password());
    }

    @Test
    void generatedPasswordsMeetTheRuleAndDiffer() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String password = DBInitServlet.generatePassword();
            assertEquals(DBInitServlet.GENERATED_PASSWORD_LENGTH, password.length());
            assertTrue(PasswordUtil.isValid(password), password);
            assertTrue(password.matches("[A-Za-z0-9!@#%^&*\\-_=+]+"), password);
            seen.add(password);
        }
        assertEquals(200, seen.size());
    }

    @Test
    void passwordFileIsOwnerOnlyAndReplacesAStaleOne(@TempDir Path dir) throws Exception {
        File file = dir.resolve(AuthUtil.INITIAL_PASSWORD_FILE).toFile();
        Files.writeString(file.toPath(), "stale");

        DBInitServlet.writeInitialPasswordFile(file, "Fresh-Password9");

        assertEquals("Fresh-Password9", Files.readString(file.toPath(), StandardCharsets.UTF_8).trim());
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.toPath())));
        }
    }
}
