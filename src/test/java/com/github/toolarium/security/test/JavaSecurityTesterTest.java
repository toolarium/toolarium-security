/*
 * JavaSecurityTesterTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.test;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


/**
 * Test the exit code of the {@link JavaSecurityTester}.
 *
 * @author patrick
 */
public class JavaSecurityTesterTest {

    /**
     * The exit code is 0 if all tests are successful.
     *
     * @param directory the temporary directory
     * @throws Exception in case of error
     */
    @Test
    public void testSuccessful(@TempDir Path directory) throws Exception {
        String output = JavaProcess.run(directory, "securerandom.strongAlgorithms=SHA1PRNG:SUN", JavaSecurityTester.class, 0);
        assertTrue(output.contains("Strong encryption is enabled"), output);
        assertTrue(output.contains("used the SHA1PRNG algorithm"), output);
    }


    /**
     * The exit code is 1 if a test fails.
     *
     * @param directory the temporary directory
     * @throws Exception in case of error
     */
    @Test
    public void testFailed(@TempDir Path directory) throws Exception {
        String output = JavaProcess.run(directory, "securerandom.strongAlgorithms=UNKNOWN", JavaSecurityTester.class, 1);
        assertTrue(output.contains("Secure random, could not get algorithm"), output);
    }
}
