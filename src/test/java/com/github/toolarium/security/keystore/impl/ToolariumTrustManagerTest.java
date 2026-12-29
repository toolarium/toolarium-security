/*
 * ToolariumTrustManagerTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.keystore.impl;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.certificate.CertificateUtilFactory;
import com.github.toolarium.security.certificate.ICertificateGenerator;
import com.github.toolarium.security.certificate.dto.CertificateStore;
import com.github.toolarium.security.certificate.impl.CertificateVerifier;
import com.github.toolarium.security.pki.util.PKIUtil;
import java.security.KeyPair;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import org.junit.jupiter.api.Test;


/**
 * Test the {@link ToolariumTrustManager}.
 *
 * @author patrick
 */
public class ToolariumTrustManagerTest {
    private static final String HOST = "myhost.example.com";
    private static final String RSA = "RSA";
    private static final String WWW_HOST = "www.example.com";
    private static final String WILDCARD_HOST = "*.example.com";


    /**
     * Constructor for ToolariumTrustManagerTest
     */
    public ToolariumTrustManagerTest() {
        // NOP
    }


    /**
     * The server certificate matches the configured host name (subject alternative name) (S17).
     *
     * @throws Exception in case of error
     */
    @Test
    public void testHostnameMatches() throws Exception {
        X509Certificate cert = createCertificate(HOST);
        ToolariumTrustManager trustManager = new ToolariumTrustManager(HOST);
        trustManager.addTrustedCertificate(cert);
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {cert}, RSA));

        // case-insensitive and the additional SAN localhost
        trustManager.setHostname("MyHost.Example.COM");
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {cert}, RSA));
        trustManager.setHostname("localhost");
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {cert}, RSA));
    }


    /**
     * The server certificate does not match the configured host name (S17).
     *
     * @throws Exception in case of error
     */
    @Test
    public void testHostnameMismatch() throws Exception {
        X509Certificate cert = createCertificate(HOST);
        ToolariumTrustManager trustManager = new ToolariumTrustManager("other.example.com");
        trustManager.addTrustedCertificate(cert);
        assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(new X509Certificate[] {cert}, RSA));
    }


    /**
     * Without host name the verification is skipped (backward compatible).
     *
     * @throws Exception in case of error
     */
    @Test
    public void testNoHostname() throws Exception {
        X509Certificate cert = createCertificate(HOST);
        ToolariumTrustManager trustManager = new ToolariumTrustManager();
        trustManager.addTrustedCertificate(cert);
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {cert}, RSA));
    }


    /**
     * A server may omit the root and the intermediate certificate: missing issuers are taken from the trusted certificates.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testServerOmitsTrustedIssuers() throws Exception {
        ICertificateGenerator generator = CertificateUtilFactory.getInstance().getGenerator();
        CertificateStore root = generator.createCACertificate("Trust Root CA", 10);
        CertificateStore intermediate = generator.createCACertificate(PKIUtil.getInstance().generateKeyPair(RSA, 2048), root, "Trust Intermediate CA", new Date(), 5);
        X509Certificate[] chain = generator.createCreateCertificate(PKIUtil.getInstance().generateKeyPair(RSA, 2048), intermediate, HOST, HOST, new Date(), 2).getCertificates();
        assertEquals(3, chain.length);

        ToolariumTrustManager trustManager = new ToolariumTrustManager(HOST);
        for (X509Certificate certificate : chain) {
            trustManager.addTrustedCertificate(certificate);
        }
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(chain, RSA));
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {chain[0], chain[1]}, RSA));
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {chain[0]}, RSA));

        // the server sends an intermediate certificate which is not trusted itself, but its root is
        ToolariumTrustManager withoutIntermediate = new ToolariumTrustManager(HOST);
        withoutIntermediate.addTrustedCertificate(chain[0]);
        withoutIntermediate.addTrustedCertificate(chain[2]);
        assertDoesNotThrow(() -> withoutIntermediate.checkServerTrusted(new X509Certificate[] {chain[0], chain[1]}, RSA));
        assertDoesNotThrow(() -> withoutIntermediate.checkServerTrusted(chain, RSA));
        // the intermediate certificate did not become trusted
        assertThrows(CertificateException.class, () -> withoutIntermediate.checkServerTrusted(new X509Certificate[] {chain[0]}, RSA));

        // the root is not trusted
        ToolariumTrustManager withoutRoot = new ToolariumTrustManager(HOST);
        withoutRoot.addTrustedCertificate(chain[0]);
        withoutRoot.addTrustedCertificate(chain[1]);
        assertThrows(CertificateException.class, () -> withoutRoot.checkServerTrusted(new X509Certificate[] {chain[0], chain[1]}, RSA));

        // the server certificate is not trusted
        ToolariumTrustManager onlyIssuers = new ToolariumTrustManager(HOST);
        onlyIssuers.addTrustedCertificate(chain[1]);
        onlyIssuers.addTrustedCertificate(chain[2]);
        assertThrows(CertificateException.class, () -> onlyIssuers.checkServerTrusted(new X509Certificate[] {chain[0]}, RSA));
    }


    /**
     * If several certificates of a renewed CA are trusted, the valid one is used for a missing issuer.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testRenewedTrustedIssuer() throws Exception {
        ICertificateGenerator generator = CertificateUtilFactory.getInstance().getGenerator();
        KeyPair rootKeyPair = PKIUtil.getInstance().generateKeyPair(RSA, 2048);
        CertificateStore root = generator.createCACertificate(rootKeyPair, null, "Renewed Root CA", new Date(), 10);
        X509Certificate server = generator.createCreateCertificate(PKIUtil.getInstance().generateKeyPair(RSA, 2048), root, HOST, HOST, new Date(), 2).getCertificates()[0];

        ToolariumTrustManager trustManager = new ToolariumTrustManager(HOST);
        trustManager.addTrustedCertificate(server);
        trustManager.addTrustedCertificate(root.getCertificates()[0]);
        // several expired certificates, so the test does not depend on the order of the trusted certificates
        for (int i = 0; i < 8; i++) {
            Date startDate = new Date(System.currentTimeMillis() - 100L * 24 * 60 * 60 * 1000);
            trustManager.addTrustedCertificate(generator.createCACertificate(rootKeyPair, null, "Renewed Root CA", startDate, 1 + i).getCertificates()[0]);
        }
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {server}, RSA));
    }


    /**
     * Test the DNS name matching including wildcards (S17).
     */
    @Test
    public void testMatchesDnsName() {
        ToolariumTrustManager trustManager = new ToolariumTrustManager();
        assertTrue(trustManager.matchesDnsName(WWW_HOST, "WWW.example.com"));
        assertTrue(trustManager.matchesDnsName(WWW_HOST + ".", WWW_HOST));
        assertTrue(trustManager.matchesDnsName(WILDCARD_HOST, WWW_HOST));
        assertFalse(trustManager.matchesDnsName(WILDCARD_HOST, "example.com"));
        assertFalse(trustManager.matchesDnsName(WILDCARD_HOST, "a.b.example.com"));
        assertFalse(trustManager.matchesDnsName("*.com", "example.com"));
        assertFalse(trustManager.matchesDnsName("w*.example.com", WWW_HOST));
        assertFalse(trustManager.matchesDnsName(WWW_HOST, "www.example.org"));
        assertFalse(trustManager.matchesDnsName(null, WWW_HOST));
        assertFalse(trustManager.matchesDnsName("", ""));
    }


    /**
     * Every caller gets an own verifier: a changed configuration does not affect other callers (N20).
     */
    @Test
    public void testOwnVerifierPerCaller() {
        CertificateVerifier first = (CertificateVerifier) CertificateUtilFactory.getInstance().getVerifier();
        CertificateVerifier second = (CertificateVerifier) CertificateUtilFactory.getInstance().getVerifier();
        assertNotSame(first, second);

        first.setRevocationEnabled(true);
        assertTrue(first.isRevocationEnabled());
        assertFalse(second.isRevocationEnabled());
        assertFalse(((CertificateVerifier) CertificateUtilFactory.getInstance().getVerifier()).isRevocationEnabled());
    }


    /**
     * Create a self-signed certificate
     *
     * @param dn the dn
     * @return the certificate
     * @throws Exception in case of error
     */
    private X509Certificate createCertificate(String dn) throws Exception {
        return CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(dn).getCertificates()[0];
    }
}
