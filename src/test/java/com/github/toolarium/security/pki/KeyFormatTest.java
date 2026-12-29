/*
 * KeyFormatTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.pki;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.configuration.PKIConfigurationUtil;
import com.github.toolarium.security.pki.impl.ECKeyConverter;
import com.github.toolarium.security.pki.impl.rsa.RSAPrivateKeyPKCS8;
import com.github.toolarium.security.pki.util.PKIUtil;
import com.github.toolarium.security.signature.SignatureUtil;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.Base64;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.junit.jupiter.api.Test;


/**
 * Test the formats of private keys.
 *
 * @author patrick
 */
public class KeyFormatTest {
    private static final String NL = "\n";


    /**
     * EC private keys in the SEC1 format (OpenSSL) can be read, with and without a block with the parameters.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testSec1() throws Exception {
        for (int keySize : new int[] {256, 384, 521}) {
            KeyPair keyPair = PKIUtil.getInstance().generateKeyPair("EC", keySize);
            ECPrivateKey expected = (ECPrivateKey) keyPair.getPrivate();
            ASN1Encodable curve = PrivateKeyInfo.getInstance(expected.getEncoded()).getPrivateKeyAlgorithm().getParameters();
            String pem = toPem(keySize, expected, curve);
            String parameters = "-----BEGIN EC PARAMETERS-----" + NL + Base64.getEncoder().encodeToString(curve.toASN1Primitive().getEncoded()) + NL
                                + "-----END EC PARAMETERS-----" + NL;
            for (String content : new String[] {pem, parameters + pem}) {
                ECPrivateKey privateKey = (ECPrivateKey) new ECKeyConverter().getPrivateKey(content);
                assertEquals(expected.getS(), privateKey.getS());
                assertEquals(expected.getS(), ((ECPrivateKey) PKIConfigurationUtil.getInstance().getPrivateKey(content)).getS());
                byte[] signature = SignatureUtil.getInstance().sign(null, "SHA256withECDSA", privateKey, pem.getBytes());
                assertTrue(SignatureUtil.getInstance().verify(null, "SHA256withECDSA", keyPair.getPublic(), pem.getBytes(), signature));
            }

            GeneralSecurityException e = assertThrows(GeneralSecurityException.class, () -> new ECKeyConverter().getPrivateKey(toPem(keySize, expected, null)));
            assertTrue(e.getMessage().contains("does not contain its curve"), e.getMessage());
        }
    }


    /**
     * The RSA private key provides the CRT values.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCrtKey() throws Exception {
        KeyPair keyPair = PKIUtil.getInstance().generateKeyPair("RSA", 2048);
        RSAPrivateCrtKey expected = (RSAPrivateCrtKey) keyPair.getPrivate();
        RSAPrivateCrtKey privateKey = new RSAPrivateKeyPKCS8(expected.getEncoded());
        assertEquals(expected.getPublicExponent(), privateKey.getPublicExponent());
        assertEquals(expected.getPrimeP(), privateKey.getPrimeP());
        assertEquals(expected.getPrimeQ(), privateKey.getPrimeQ());
        assertEquals(expected.getPrimeExponentP(), privateKey.getPrimeExponentP());
        assertEquals(expected.getPrimeExponentQ(), privateKey.getPrimeExponentQ());
        assertEquals(expected.getCrtCoefficient(), privateKey.getCrtCoefficient());

        byte[] data = {1, 2, 3};
        assertArrayEquals(SignatureUtil.getInstance().sign(null, "SHA256withRSA", expected, data), SignatureUtil.getInstance().sign(null, "SHA256withRSA", privateKey, data));
    }


    /**
     * Create a private key in the SEC1 format.
     *
     * @param keySize the key size
     * @param privateKey the private key
     * @param curve the curve or null
     * @return the private key
     * @throws Exception in case of error
     */
    private String toPem(int keySize, ECPrivateKey privateKey, ASN1Encodable curve) throws Exception {
        byte[] encoded = new org.bouncycastle.asn1.sec.ECPrivateKey(keySize, privateKey.getS(), curve).getEncoded();
        return PKIUtil.getInstance().formatBuffer(Base64.getEncoder().encodeToString(encoded), 64, ECKeyConverter.PRIVATE_EC_KEY_START, ECKeyConverter.PRIVATE_EC_KEY_END);
    }
}
