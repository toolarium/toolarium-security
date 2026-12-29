/*
 * TrustManagerEdgeCaseTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.keystore.impl;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.certificate.CertificateUtilFactory;
import com.github.toolarium.security.certificate.ICertificateGenerator;
import com.github.toolarium.security.certificate.dto.CertificateStore;
import com.github.toolarium.security.pki.util.PKIUtil;
import com.github.toolarium.security.ssl.SSLContextFactory;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.security.AlgorithmConstraints;
import java.security.AlgorithmParameters;
import java.security.CryptoPrimitive;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;


/**
 * Test edge cases of the {@link ToolariumTrustManager}.
 *
 * @author patrick
 */
public class TrustManagerEdgeCaseTest {
    private static final String RSA = "RSA";
    private static final String ROOT = "Root";
    private static final String HOST = "server.example.com";
    private static final String SIGNATURE = "SHA256withRSA";


    /**
     * A CA changed its key: there is a certificate with the same subject and issuer and the new key, which is signed with
     * the old key. It is no root certificate, so the real root certificate must be used.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testChangedCaKey() throws Exception {
        CertificateStore oldRoot = generator().createCACertificate(ROOT, 10);
        CertificateStore newRoot = generator().createCACertificate(ROOT, 10);

        // the order of the trusted certificates is random: repeat it with new certificates
        for (int i = 0; i < 10; i++) {
            final X509Certificate rollover = generator().createCACertificate(newRoot.getKeyPair(), oldRoot, ROOT, new Date(), 5).getCertificates()[0];
            final X509Certificate leaf = createLeaf(newRoot);

            ToolariumTrustManager trustManager = createTrustManager(newRoot.getCertificates()[0], rollover, leaf);
            assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {leaf}, RSA));

            // the certificate of the change is completed with the old root certificate
            ToolariumTrustManager oldTrustManager = createTrustManager(oldRoot.getCertificates()[0], leaf);
            assertDoesNotThrow(() -> oldTrustManager.checkServerTrusted(new X509Certificate[] {leaf, rollover}, RSA));

            // a client which only trusts the new root certificate does not need the old one
            ToolariumTrustManager newTrustManager = createTrustManager(newRoot.getCertificates()[0], leaf);
            assertDoesNotThrow(() -> newTrustManager.checkServerTrusted(new X509Certificate[] {leaf, rollover}, RSA));

            // without one of the root certificates it is rejected
            ToolariumTrustManager noRootTrustManager = createTrustManager(leaf);
            assertThrows(CertificateException.class, () -> noRootTrustManager.checkServerTrusted(new X509Certificate[] {leaf, rollover}, RSA));
        }
    }


    /**
     * The certificates which are not needed because the root certificate of the CA is trusted do not have to be valid or
     * trusted.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testNotNeededCertificates() throws Exception {
        CertificateStore newRoot = generator().createCACertificate(ROOT, 10);
        final X509Certificate root = newRoot.getCertificates()[0];
        final X509Certificate leaf = createLeaf(newRoot);

        // the certificate of the key change is expired
        CertificateStore oldRoot = generator().createCACertificate(ROOT, 10);
        final X509Certificate expiredRollover = generator().createCACertificate(newRoot.getKeyPair(), oldRoot, ROOT, new Date(0), 5).getCertificates()[0];
        ToolariumTrustManager trustManager = createTrustManager(root, leaf);
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {leaf, expiredRollover}, RSA));

        // the old root certificate is trusted, but expired
        CertificateStore expiredRoot = generator().createCACertificate(PKIUtil.getInstance().generateKeyPair(null, RSA, 2048), null, ROOT, new Date(0), 5);
        final X509Certificate rollover = generator().createCACertificate(newRoot.getKeyPair(), expiredRoot, ROOT, new Date(), 5).getCertificates()[0];
        ToolariumTrustManager expiredTrustManager = createTrustManager(root, leaf, expiredRoot.getCertificates()[0]);
        assertDoesNotThrow(() -> expiredTrustManager.checkServerTrusted(new X509Certificate[] {leaf, rollover}, RSA));

        // the issuer must be trusted
        ToolariumTrustManager issuerTrustManager = createTrustManager(root, leaf);
        issuerTrustManager.setIssuerRequired(true);
        assertDoesNotThrow(() -> issuerTrustManager.checkServerTrusted(new X509Certificate[] {leaf, rollover}, RSA));

        // the server still sends the old root certificate, which was renewed with the same key
        final X509Certificate previousRoot = generator().createCACertificate(newRoot.getKeyPair(), null, ROOT, new Date(), 3).getCertificates()[0];
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {leaf, previousRoot}, RSA));

        // a root certificate with the same name and another key is not accepted
        final X509Certificate otherRoot = generator().createCACertificate(ROOT, 10).getCertificates()[0];
        assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(new X509Certificate[] {leaf, otherRoot}, RSA));
    }


    /**
     * A self-signed root certificate is preferred over a cross-signed certificate of the same CA.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testPreferSelfSigned() throws Exception {
        CertificateStore root = generator().createCACertificate("Own Root", 10);
        CertificateStore otherRoot = generator().createCACertificate("Other Root", 10);
        for (int i = 0; i < 10; i++) {
            final X509Certificate crossSigned = generator().createCACertificate(root.getKeyPair(), otherRoot, "Own Root", new Date(), 5).getCertificates()[0];
            final X509Certificate leaf = createLeaf(root);
            ToolariumTrustManager trustManager = createTrustManager(root.getCertificates()[0], crossSigned, leaf);
            assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[] {leaf}, RSA));
        }
    }


    /**
     * The algorithm constraints are also checked without verification, but not for the signature of a trusted root.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testAlgorithmConstraints() throws Exception {
        X509Certificate[] selfSigned = generator().createCreateCertificate(HOST).getCertificates();
        SSLEngine engine = createEngine(new RejectSignatureConstraints());

        ToolariumTrustManager trustManager = createTrustManager();
        trustManager.setVerifyCertificate(false);
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(selfSigned, RSA));
        assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(selfSigned, RSA, engine));

        // the certificate is its own trusted root
        ToolariumTrustManager trusting = createTrustManager(selfSigned[0]);
        assertDoesNotThrow(() -> trusting.checkServerTrusted(selfSigned, RSA, engine));
    }


    /**
     * The result is never the one of an earlier check, and the cause of a rejection is kept.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCheckResult() throws Exception {
        final X509Certificate certificate = generator().createCreateCertificate(HOST).getCertificates()[0];
        final boolean[] fail = new boolean[1];
        ToolariumTrustManager trustManager = new ToolariumTrustManager(HOST) {
            /**
             * @see ToolariumTrustManager#trustServerCertificate(java.security.cert.X509Certificate)
             */
            @Override
            protected boolean trustServerCertificate(X509Certificate cert) {
                if (fail[0]) {
                    throw new IllegalStateException("test");
                }
                return true;
            }
        };
        trustManager.addTrustedCertificate(certificate);
        trustManager.checkServerTrusted(new X509Certificate[] {certificate}, RSA);
        final int okResult = trustManager.getCheckResult();

        assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(new X509Certificate[0], RSA));
        assertNotEquals(okResult, trustManager.getCheckResult());

        trustManager.checkServerTrusted(new X509Certificate[] {certificate}, RSA);
        assertEquals(okResult, trustManager.getCheckResult());
        fail[0] = true;
        assertThrows(IllegalStateException.class, () -> trustManager.checkServerTrusted(new X509Certificate[] {certificate}, RSA));
        assertNotEquals(okResult, trustManager.getCheckResult());

        final X509Certificate expired = generator().createCreateCertificate(PKIUtil.getInstance().generateKeyPair(null, RSA, 2048), HOST, HOST, new Date(0), 1).getCertificates()[0];
        ToolariumTrustManager expiredTrustManager = createTrustManager(expired);
        CertificateException e = assertThrows(CertificateException.class, () -> expiredTrustManager.checkServerTrusted(new X509Certificate[] {expired}, RSA));
        assertNotNull(e.getCause());
    }


    /**
     * An internationalized host name matches its ASCII form in the certificate.
     */
    @Test
    public void testInternationalizedHostname() {
        assertTrue(new ToolariumTrustManager().matchesDnsName("xn--mller-kva.example", "m" + (char) 0xfc + "ller.example"));
    }


    /**
     * Get the generator.
     *
     * @return the generator
     */
    private ICertificateGenerator generator() {
        return CertificateUtilFactory.getInstance().getGenerator();
    }


    /**
     * Create a server certificate.
     *
     * @param ca the CA
     * @return the certificate
     * @throws GeneralSecurityException in case of error
     */
    private X509Certificate createLeaf(CertificateStore ca) throws GeneralSecurityException {
        return generator().createCreateCertificate(ca, HOST, null, new Date(), 2).getCertificates()[0];
    }


    /**
     * Create a trust manager.
     *
     * @param certificates the trusted certificates
     * @return the trust manager
     */
    private ToolariumTrustManager createTrustManager(X509Certificate... certificates) {
        ToolariumTrustManager trustManager = new ToolariumTrustManager(HOST);
        for (X509Certificate certificate : certificates) {
            trustManager.addTrustedCertificate(certificate);
        }
        return trustManager;
    }


    /**
     * Create an engine.
     *
     * @param constraints the algorithm constraints
     * @return the engine
     * @throws GeneralSecurityException in case of error
     */
    private SSLEngine createEngine(AlgorithmConstraints constraints) throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, null, null);
        SSLEngine engine = context.createSSLEngine(HOST, 443);
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setAlgorithmConstraints(constraints);
        engine.setSSLParameters(parameters);
        return engine;
    }


    /**
     * The most specific common name is used, also if it is in a part with several attributes.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testSeveralCommonNames() throws Exception {
        X509Certificate certificate = createCertificate("CN=a.example,CN=b.example");
        ToolariumTrustManager trustManager = new ToolariumTrustManager();
        assertTrue(trustManager.matchesHostname(certificate, "b.example"));
        assertFalse(trustManager.matchesHostname(certificate, "a.example"));

        certificate = createCertificate("CN=a.example,O=org.example+CN=c.example");
        assertTrue(trustManager.matchesHostname(certificate, "c.example"));
        assertFalse(trustManager.matchesHostname(certificate, "org.example"));
        assertFalse(trustManager.matchesHostname(createCertificate("O=org.example"), "org.example"));
    }


    /**
     * A wildcard directly below a well-known public suffix is not accepted.
     */
    @Test
    public void testWildcardBelowPublicSuffix() {
        ToolariumTrustManager trustManager = new ToolariumTrustManager();
        assertFalse(trustManager.matchesDnsName("*.co.uk", "shop.co.uk"));
        assertTrue(trustManager.matchesDnsName("*.shop.co.uk", "www.shop.co.uk"));
        assertTrue(trustManager.matchesDnsName("*.example.com", "www.example.com"));
    }


    /**
     * The host name of a socket is never determined with a reverse lookup of its address.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testNoReverseLookup() throws Exception {
        byte[] address = {127, 0, 0, 1};
        X509Certificate[] ipChain = generator().createCreateCertificate(HOST, "127.0.0.1", 2).getCertificates();
        X509Certificate[] nameChain = generator().createCreateCertificate("localhost", "localhost", 2).getCertificates();
        ToolariumTrustManager trustManager = new ToolariumTrustManager();
        trustManager.addTrustedCertificate(ipChain[0]);
        trustManager.addTrustedCertificate(nameChain[0]);

        // only the address is known
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(ipChain, RSA, createSocket(InetAddress.getByAddress(address))));
        assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(nameChain, RSA, createSocket(InetAddress.getByAddress(address))));
        assertEquals(ToolariumTrustManagerCheckResult.INVALID_COMMON_NAME, trustManager.getCertificateCheckResult());

        // the name which was used to connect is known
        assertDoesNotThrow(() -> trustManager.checkServerTrusted(nameChain, RSA, createSocket(InetAddress.getByAddress("localhost", address))));
        assertEquals(ToolariumTrustManagerCheckResult.OK, trustManager.getCertificateCheckResult());
        assertEquals(7, trustManager.getCheckResult());
    }


    /**
     * A client without an own certificate needs no key store.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testProviderWithoutKeyStore() throws Exception {
        SecurityManagerProviderImpl provider = new SecurityManagerProviderImpl(null, null, null);
        assertEquals(0, provider.getKeyManagers().length);
        assertNotNull(SSLContextFactory.getInstance().createSslContext(provider).createSSLEngine());
    }


    /**
     * Create a socket with a remote address, which is not connected.
     *
     * @param address the remote address
     * @return the socket
     */
    private Socket createSocket(InetAddress address) {
        return new Socket() {
            /**
             * @see java.net.Socket#getInetAddress()
             */
            @Override
            public InetAddress getInetAddress() {
                return address;
            }
        };
    }


    /**
     * Create a self-signed certificate without alternative names.
     *
     * @param subject the subject
     * @return the certificate
     * @throws Exception in case of error
     */
    private X509Certificate createCertificate(String subject) throws Exception {
        KeyPair keyPair = PKIUtil.getInstance().generateKeyPair(null, RSA, 2048);
        X500Name name = new X500Name(subject);
        Date now = new Date();
        ContentSigner signer = new JcaContentSignerBuilder(SIGNATURE).build(keyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(name, BigInteger.ONE, now, new Date(now.getTime() + 86400000L), name, keyPair.getPublic()).build(signer));
    }


    /**
     * Algorithm constraints which reject the signature algorithm of the test certificates, but no key.
     */
    private static final class RejectSignatureConstraints implements AlgorithmConstraints {
        /**
         * @see java.security.AlgorithmConstraints#permits(java.util.Set, java.lang.String, java.security.AlgorithmParameters)
         */
        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, AlgorithmParameters parameters) {
            return !SIGNATURE.equalsIgnoreCase(algorithm);
        }


        /**
         * @see java.security.AlgorithmConstraints#permits(java.util.Set, java.security.Key)
         */
        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, Key key) {
            return true;
        }


        /**
         * @see java.security.AlgorithmConstraints#permits(java.util.Set, java.lang.String, java.security.Key, java.security.AlgorithmParameters)
         */
        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, Key key, AlgorithmParameters parameters) {
            return permits(primitives, algorithm, parameters);
        }
    }
}
