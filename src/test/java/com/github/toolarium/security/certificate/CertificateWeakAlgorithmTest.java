/*
 * CertificateWeakAlgorithmTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.certificate;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.certificate.impl.CertificateVerifier;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.PolicyConstraints;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;


/**
 * Test the check of weak signature algorithms and keys in the strict chain validation.
 *
 * @author patrick
 */
public class CertificateWeakAlgorithmTest {
    private static final String SHA256 = "SHA256withRSA";
    private static final String MD5 = "MD5withRSA";
    private static final String ROOT = "CN=Weak Root";
    private static final String INTERMEDIATE = "CN=Weak Intermediate";
    private static final String LEAF = "CN=Weak Leaf";
    private static final String WEAK_KEY = "RSA 512 bits";
    private static final int KEY_SIZE = 2048;
    private static final int WEAK_KEY_SIZE = 512;
    private static final long ONE_DAY = 24L * 60L * 60L * 1000L;


    /**
     * Constructor for CertificateWeakAlgorithmTest
     */
    public CertificateWeakAlgorithmTest() {
        // NOP
    }


    /**
     * All weak certificates are in the exception and sent to the consumer, with and without revocation check.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testAllWeakCertificatesAreReported() throws Exception {
        KeyPair rootKey = createKeyPair(KEY_SIZE);
        KeyPair intermediateKey = createKeyPair(KEY_SIZE);
        X509Certificate root = createCertificate(ROOT, ROOT, rootKey, rootKey, SHA256, true);
        X509Certificate intermediate = createCertificate(INTERMEDIATE, ROOT, intermediateKey, rootKey, MD5, true);
        X509Certificate leaf = createCertificate(LEAF, INTERMEDIATE, createKeyPair(WEAK_KEY_SIZE), intermediateKey, SHA256, false);
        X509Certificate[] chain = new X509Certificate[] {leaf, intermediate, root};

        CertificateVerifier verifier = new CertificateVerifier();
        for (boolean revocationEnabled : new boolean[] {false, true}) {
            verifier.setRevocationEnabled(revocationEnabled);
            List<String> output = new ArrayList<>();
            CertificateException e = assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(output::add, chain));
            assertTrue(e.getMessage().contains("'" + INTERMEDIATE + "' (signature " + MD5), e.getMessage());
            assertTrue(e.getMessage().contains("'" + LEAF + "' (signature " + SHA256 + ", key " + WEAK_KEY), e.getMessage());
            assertFalse(e.getMessage().contains("'" + ROOT + "'"), e.getMessage());
            assertEquals(2, output.stream().filter(line -> line.startsWith("Weak signature algorithm or key")).count());
        }

        verifier.setRevocationEnabled(false);
        verifier.setStrictChainValidation(false);
        assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, chain));
    }


    /**
     * The own signature of a root with an issued certificate is not relevant, but its key is.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testRootCertificate() throws Exception {
        KeyPair rootKey = createKeyPair(KEY_SIZE);
        X509Certificate md5Root = createCertificate(ROOT, ROOT, rootKey, rootKey, MD5, true);
        X509Certificate leaf = createCertificate(LEAF, ROOT, createKeyPair(KEY_SIZE), rootKey, SHA256, false);
        CertificateVerifier verifier = new CertificateVerifier();
        assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, new X509Certificate[] {leaf, md5Root}));

        KeyPair weakRootKey = createKeyPair(WEAK_KEY_SIZE);
        X509Certificate weakRoot = createCertificate(ROOT, ROOT, weakRootKey, weakRootKey, SHA256, true);
        X509Certificate weakIssuedLeaf = createCertificate(LEAF, ROOT, createKeyPair(KEY_SIZE), weakRootKey, SHA256, false);
        CertificateException e = assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {weakIssuedLeaf, weakRoot}));
        assertTrue(e.getMessage().contains("issuer key " + WEAK_KEY), e.getMessage());
    }


    /**
     * A weak certificate is also found if its authority key identifier does not match the issuer or if BouncyCastle is
     * the preferred provider.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testKeyIdentifierAndProvider() throws Exception {
        KeyPair rootKey = createKeyPair(KEY_SIZE);
        KeyPair leafKey = createKeyPair(KEY_SIZE);
        X509Certificate root = createCertificate(ROOT, ROOT, rootKey, rootKey, SHA256, true, new byte[] {1, 2, 3});
        X509Certificate weakLeaf = createCertificate(LEAF, ROOT, leafKey, rootKey, MD5, false, new byte[] {4, 5, 6});
        X509Certificate validLeaf = createCertificate(LEAF, ROOT, leafKey, rootKey, SHA256, false, new byte[] {4, 5, 6});
        CertificateVerifier verifier = new CertificateVerifier();
        CertificateException e = assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {weakLeaf, root}));
        assertTrue(e.getMessage().contains(MD5), e.getMessage());
        assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, new X509Certificate[] {validLeaf, root}));

        Provider registered = Security.getProvider("BC");
        Security.removeProvider("BC");
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
        try {
            assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {weakLeaf, root}));
            assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, new X509Certificate[] {validLeaf, root}));
        } finally {
            Security.removeProvider("BC");
            if (registered != null) {
                Security.addProvider(registered);
            }
        }
    }


    /**
     * If the algorithms can not be checked, the certificate is accepted and the consumer is informed.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testAlgorithmsNotChecked() throws Exception {
        KeyPair rootKey = createKeyPair(KEY_SIZE);
        X509Certificate root = createCertificate(ROOT, ROOT, rootKey, rootKey, SHA256, true);
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(ROOT), BigInteger.valueOf(now), new Date(now - ONE_DAY),
                new Date(now + ONE_DAY), new X500Name(LEAF), createKeyPair(KEY_SIZE).getPublic());
        // a certificate policy is required, but the certificate has none
        builder.addExtension(Extension.policyConstraints, false, new PolicyConstraints(BigInteger.ZERO, null));
        X509Certificate leaf = new JcaX509CertificateConverter().getCertificate(builder.build(new JcaContentSignerBuilder(SHA256).build(rootKey.getPrivate())));

        List<String> output = new ArrayList<>();
        assertDoesNotThrow(() -> new CertificateVerifier().verifyCertificateChain(output::add, new X509Certificate[] {leaf, root}));
        assertEquals(1, output.stream().filter(line -> line.startsWith("Could not check the algorithms of the certificate '" + LEAF)).count());
        assertDoesNotThrow(() -> new CertificateVerifier().verifyCertificateChain(null, new X509Certificate[] {leaf, root}));
    }


    /**
     * A single self-signed certificate is checked on its own.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testSingleCertificate() throws Exception {
        KeyPair weakKey = createKeyPair(WEAK_KEY_SIZE);
        X509Certificate weak = createCertificate(ROOT, ROOT, weakKey, weakKey, SHA256, true);
        CertificateVerifier verifier = new CertificateVerifier();
        assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {weak}));

        KeyPair key = createKeyPair(KEY_SIZE);
        X509Certificate md5 = createCertificate(ROOT, ROOT, key, key, MD5, false);
        assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {md5}));

        X509Certificate valid = createCertificate(ROOT, ROOT, key, key, SHA256, false);
        assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, new X509Certificate[] {valid}));
    }


    /**
     * Create a certificate.
     *
     * @param subject the subject name
     * @param issuer the issuer name
     * @param subjectKey the key pair of the subject
     * @param issuerKey the key pair of the issuer
     * @param signatureAlgorithm the signature algorithm
     * @param isCa true for a CA certificate
     * @return the certificate
     * @throws Exception in case of error
     */
    private X509Certificate createCertificate(String subject, String issuer, KeyPair subjectKey, KeyPair issuerKey, String signatureAlgorithm, boolean isCa) throws Exception {
        return createCertificate(subject, issuer, subjectKey, issuerKey, signatureAlgorithm, isCa, null);
    }


    /**
     * Create a certificate.
     *
     * @param subject the subject name
     * @param issuer the issuer name
     * @param subjectKey the key pair of the subject
     * @param issuerKey the key pair of the issuer
     * @param signatureAlgorithm the signature algorithm
     * @param isCa true for a CA certificate
     * @param keyId the subject key identifier of a CA or the authority key identifier of another certificate, or null
     * @return the certificate
     * @throws Exception in case of error
     */
    private X509Certificate createCertificate(String subject, String issuer, KeyPair subjectKey, KeyPair issuerKey, String signatureAlgorithm, boolean isCa, byte[] keyId) throws Exception {
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(issuer), BigInteger.valueOf(now), new Date(now - ONE_DAY),
                new Date(now + ONE_DAY), new X500Name(subject), subjectKey.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        if (keyId != null && isCa) {
            builder.addExtension(Extension.subjectKeyIdentifier, false, new SubjectKeyIdentifier(keyId));
        } else if (keyId != null) {
            builder.addExtension(Extension.authorityKeyIdentifier, false, new AuthorityKeyIdentifier(keyId));
        }
        return new JcaX509CertificateConverter().getCertificate(builder.build(new JcaContentSignerBuilder(signatureAlgorithm).build(issuerKey.getPrivate())));
    }


    /**
     * Create a RSA key pair.
     *
     * @param keySize the key size
     * @return the key pair
     * @throws Exception in case of error
     */
    private KeyPair createKeyPair(int keySize) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(keySize);
        return generator.generateKeyPair();
    }
}
