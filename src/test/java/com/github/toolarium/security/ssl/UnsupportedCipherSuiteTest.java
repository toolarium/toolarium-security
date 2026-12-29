/*
 * UnsupportedCipherSuiteTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.ssl;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.keystore.impl.SecurityManagerProviderImpl;
import com.github.toolarium.security.test.JavaProcess;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


/**
 * Test the {@link SSLContextFactory} in a JVM which supports none of the recommended cipher suites.
 *
 * @author patrick
 */
public class UnsupportedCipherSuiteTest {
    private static final String UNKNOWN_SUITE = "UNKNOWN_SUITE";
    private static final String MESSAGE = "Neither the given nor the recommended cipher suites are supported";


    /**
     * Neither the given nor the recommended cipher suites are supported: it is rejected and the JVM defaults are not used.
     *
     * @param directory the temporary directory
     * @throws Exception in case of error
     */
    @Test
    public void testNoRecommendedCipherSuite(@TempDir Path directory) throws Exception {
        String output = JavaProcess.run(directory, "jdk.tls.disabledAlgorithms=GCM, ChaCha20-Poly1305", RestrictedJvm.class, 0);
        assertTrue(output.contains("Context: " + MESSAGE), output);
        assertTrue(output.contains("Engine: " + MESSAGE), output);
    }


    /**
     * The main class which runs in the JVM without the recommended cipher suites.
     */
    public static final class RestrictedJvm {

        /**
         * Constructor for RestrictedJvm
         */
        private RestrictedJvm() {
            // NOP
        }


        /**
         * The main method
         *
         * @param args the arguments
         * @throws Exception in case of error
         */
        public static void main(String[] args) throws Exception {
            SSLContextFactory factory = SSLContextFactory.getInstance();
            SSLEngine engine = SSLContext.getDefault().createSSLEngine();
            assertTrue(engine.getSupportedCipherSuites().length > 0);

            Exception e = assertThrows(GeneralSecurityException.class, () -> factory.createSslContext(new SecurityManagerProviderImpl(null, null, null), UNKNOWN_SUITE));
            System.out.println("Context: " + e.getMessage()); // CHECKSTYLE IGNORE THIS LINE

            e = assertThrows(IllegalArgumentException.class, () -> factory.applyCipherSuites(engine, UNKNOWN_SUITE));
            System.out.println("Engine: " + e.getMessage()); // CHECKSTYLE IGNORE THIS LINE
        }
    }
}
