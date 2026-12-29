/*
 * CryptionEdgeCaseTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.cryption;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.cryption.util.CryptionUtil;
import com.github.toolarium.security.keystore.impl.SecurityManagerProviderImpl;
import com.github.toolarium.security.pki.util.PKIUtil;
import com.github.toolarium.security.signature.ChallengeResponseUtil;
import com.github.toolarium.security.ssl.SSLContextFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.security.GeneralSecurityException;
import java.security.interfaces.ECPublicKey;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.Test;


/**
 * Test edge cases of the encryption and the key generation.
 *
 * @author patrick
 */
public class CryptionEdgeCaseTest {
    private static final byte[] DATA = new byte[] {1, 2, 3};
    private static final String BLANK = "  ";


    /**
     * A blank provider is the default provider.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testBlankProvider() throws Exception {
        CryptionSymmetric cryption = CryptionSymmetric.builder().provider(BLANK).build();
        assertNull(cryption.getProvider());
        assertArrayEquals(DATA, cryption.decrypt(createKey(), cryption.encrypt(createKey(), DATA)));
        assertNull(CryptionAsymmetric.builder().provider(BLANK).build().getProvider());
        assertEquals("AES/GCM/NoPadding", CryptionUtil.getInstance().getCipher(BLANK, "AES/GCM/NoPadding").getAlgorithm());
    }


    /**
     * A closed stream has no available content.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testAvailableAfterClose() throws Exception {
        CryptionSymmetric cryption = CryptionSymmetric.getInstance();
        CryptionInputStream in = cryption.createInputStream(new ByteArrayInputStream(cryption.encrypt(createKey(), DATA)), createKey());
        assertEquals(1, in.read());
        assertEquals(2, in.available());
        in.close();
        assertEquals(0, in.available());
    }


    /**
     * The default key size fits to the algorithm and an invalid size gives the documented exception.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testKeySize() throws Exception {
        ECPublicKey publicKey = (ECPublicKey) PKIUtil.getInstance().generateKeyPair("EC", 0).getPublic();
        assertEquals(256, publicKey.getParams().getCurve().getField().getFieldSize());

        GeneralSecurityException e = assertThrows(GeneralSecurityException.class, () -> PKIUtil.getInstance().generateKeyPair("EC", 2048));
        assertTrue(e.getMessage().contains("2048"), e.getMessage());
    }


    /**
     * Create a key.
     *
     * @return the key
     */
    private SecretKey createKey() {
        return new SecretKeySpec(new byte[32], "AES");
    }


    /**
     * The default number of iterations; data of older versions stays readable and a lower maximum is respected.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testDefaultIterations() throws Exception {
        assertEquals(600_000, CryptionSymmetric.getInstance().getIterations());
        assertEquals(600_000, CryptionSymmetric.builder().build().getIterations());
        assertEquals(300_000, CryptionSymmetric.builder().maxIterations(300_000).build().getIterations());

        char[] passphrase = "my-passphrase".toCharArray();
        byte[] oldData = CryptionSymmetric.builder().iterations(100_000).build().encrypt(passphrase, new byte[] {1, 2});
        assertArrayEquals(new byte[] {1, 2}, CryptionSymmetric.getInstance().decrypt(passphrase, oldData));
        assertArrayEquals(new byte[] {3}, CryptionSymmetric.getInstance().decrypt(passphrase, CryptionSymmetric.getInstance().encrypt(passphrase, new byte[] {3})));
    }


    /**
     * Weak settings are logged; warnings which would occur for every call or connection are logged only once.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testWarnings() throws Exception {
        PrintStream standardOutput = System.out; // CHECKSTYLE IGNORE THIS LINE
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        System.setOut(new PrintStream(output, true));
        try {
            CryptionUtil.getInstance().getCipher("TripleDES");
            CryptionUtil.getInstance().getCipher("TripleDES");

            SSLContext context = SSLContextFactory.getInstance().createSslContext(new SecurityManagerProviderImpl(null, null, null), "TLS_AES_128_GCM_SHA256", "UNKNOWN_SUITE");
            SSLContextFactory.getInstance().applyCipherSuites(context.createSSLEngine(), "TLS_AES_128_GCM_SHA256", "UNKNOWN_SUITE");

            PKIUtil.getInstance().generateKeyPair("RSA", 1024);
            PKIUtil.getInstance().generateKeyPair("EC", 256);
            CryptionSymmetric.builder().iterations(1).build();
            CryptionSymmetric.builder().maxIterations(1_000).build();
            ChallengeResponseUtil.getInstance().getChallenge(1);
        } finally {
            System.setOut(standardOutput);
        }

        String log = output.toString();
        assertEquals(2, log.split("'TripleDES' specified without mode", -1).length, log);
        assertEquals(2, log.split("skipping: UNKNOWN_SUITE", -1).length, log);
        assertTrue(log.contains("The RSA key with 1024 bits is weak"), log);
        assertFalse(log.contains("The EC key"), log);
        assertTrue(log.contains("Only 1 PBKDF2 iterations"), log);
        assertTrue(log.contains("Only 1000 PBKDF2 iterations"), log);
        assertTrue(log.contains("The challenge has only 1 bytes"), log);
    }
}
