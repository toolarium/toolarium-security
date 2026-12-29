/*
 * CryptionUtilTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.cryption.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.common.security.ISecuredSecretValue;
import com.github.toolarium.common.security.SecuredValueFactory;
import java.math.BigInteger;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Test the {@link CryptionUtil}.
 *
 * @author patrick
 */
public class CryptionUtilTest {
    private static final Logger LOG = LoggerFactory.getLogger(CryptionUtilTest.class);
    private static final String PASSPHRASE = "my-test-passphrase";

    // PBKDF2 with HMAC-SHA256, calculated with openssl kdf; a changed value means that existing data can not be decrypted anymore
    private static final String FIXED_SALT_KEY = "7bf77327e4320dd5043e481ec7213d2298623d9ab351011d3d91a01d9b35199c";
    private static final String OWN_SALT_KEY = "43689bc3760a575fbf423b347afb29f86cbb0df3e4405dbe6626cb4b2c50731c";


    /**
     * Constructor for CryptionUtilTest
     */
    public CryptionUtilTest() {
        // NOP
    }


    /**
     * Test strong encryption check
     */
    @Test
    public void testStrongEncryptionEnabled() {
        boolean enabled = CryptionUtil.getInstance().isStrongEncryptionEnabled();
        if (LOG.isDebugEnabled()) {
            LOG.debug("Strong encryption enabled: {}", enabled);
        }
        assertTrue(enabled);
    }


    /**
     * Test getCipher with mode/padding
     *
     * @throws Exception in case of error
     */
    @Test
    public void testGetCipher() throws Exception {
        Cipher cipher = CryptionUtil.getInstance().getCipher("AES/ECB/PKCS5Padding");
        assertNotNull(cipher);
    }


    /**
     * Test getCipher with provider
     *
     * @throws Exception in case of error
     */
    @Test
    public void testGetCipherWithProvider() throws Exception {
        Cipher cipher = CryptionUtil.getInstance().getCipher(null, "AES/ECB/PKCS5Padding");
        assertNotNull(cipher);
    }


    /**
     * Test createSecretKeySpec from passphrase (fixed-salt overload)
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCreateSecretKeySpecFromPassphrase() throws Exception {
        assertKey(FIXED_SALT_KEY, CryptionUtil.getInstance().createSecretKeySpec(PASSPHRASE.toCharArray()));
    }


    /**
     * Test createSecretKeySpec from passphrase with explicit salt and iterations
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCreateSecretKeySpecFromPassphraseWithSalt() throws Exception {
        byte[] salt = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        assertKey(OWN_SALT_KEY, CryptionUtil.getInstance().createSecretKeySpec(PASSPHRASE.toCharArray(), salt, 10_000));
    }


    /**
     * Test createSecretKeySpec from ISecuredSecretValue passphrase (fixed-salt overload)
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCreateSecretKeySpecFromSecuredValue() throws Exception {
        ISecuredSecretValue passphrase = SecuredValueFactory.getInstance().createSecret(PASSPHRASE.toCharArray(), "test");
        assertKey(FIXED_SALT_KEY, CryptionUtil.getInstance().createSecretKeySpec(passphrase));
    }


    /**
     * Test createSecretKeySpec from ISecuredSecretValue passphrase with explicit salt and iterations
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCreateSecretKeySpecFromSecuredValueWithSalt() throws Exception {
        ISecuredSecretValue passphrase = SecuredValueFactory.getInstance().createSecret(PASSPHRASE.toCharArray(), "test");
        byte[] salt = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        assertKey(OWN_SALT_KEY, CryptionUtil.getInstance().createSecretKeySpec(passphrase, salt, 10_000));
    }


    /**
     * Assert the value of an AES key.
     *
     * @param expected the expected key as hexadecimal text
     * @param key the key
     */
    private void assertKey(String expected, SecretKeySpec key) {
        assertEquals(CryptionUtil.ALGORITHM_AES, key.getAlgorithm());
        assertEquals(expected, String.format("%064x", new BigInteger(1, key.getEncoded())));
    }


    /**
     * Test createSecretKeySpec from bytes
     */
    @Test
    public void testCreateSecretKeySpecFromBytes() {
        byte[] keyBytes = new byte[16];
        SecretKeySpec key = CryptionUtil.getInstance().createSecretKeySpec(keyBytes, "AES");
        assertNotNull(key);
    }


    /**
     * Test getMaxAllowedKeyLength
     *
     * @throws Exception in case of error
     */
    @Test
    public void testGetMaxAllowedKeyLength() throws Exception {
        int maxLength = CryptionUtil.getInstance().getMaxAllowedKeyLength("AES");
        if (LOG.isDebugEnabled()) {
            LOG.debug("Max allowed AES key length: {}", maxLength);
        }
        assertTrue(maxLength > 0);
    }


    /**
     * Test getAlgorithmMessage
     */
    @Test
    public void testGetAlgorithmMessage() {
        String msg = CryptionUtil.getInstance().getAlgorithmMessage("SunJCE", "AES/GCM/NoPadding");
        assertTrue(msg.contains("SunJCE"));
        assertTrue(msg.contains("AES/GCM/NoPadding"));

        String msgNoProvider = CryptionUtil.getInstance().getAlgorithmMessage(null, "AES/GCM/NoPadding");
        assertTrue(msgNoProvider.equals("AES/GCM/NoPadding"));
    }
}
