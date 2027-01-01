/*
 * CertificateFindingsTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.certificate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.certificate.dto.CertificateStore;
import com.github.toolarium.security.certificate.impl.CertificateVerifier;
import com.github.toolarium.security.configuration.PKIConfigurationUtil;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


/**
 * Test the fixes of the certificate findings: empty chain, path length and name constraints, issuer and subject
 * names, symbolic links, parent certificate store, null input and exception messages.
 *
 * @author patrick
 */
public class CertificateFindingsTest {
    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final String ROOT_DN = "CN=Findings Root CA";
    private static final String INTERMEDIATE_DN = "CN=Findings Intermediate CA";
    private static final String SUB_CA_DN = "CN=Findings Sub CA";
    private static final String LEAF_DN = "CN=Findings Leaf";
    private static final String OTHER_LEAF_DN = "CN=Findings Other Leaf";
    private static final String OTHER_DN = "CN=Findings Other CA";
    private static final String HOST = "localhost";
    private static final String RSA = "RSA";
    private static final int KEY_SIZE = 2048;
    private static final int VALIDITY_DAYS = 365;
    private static final long ONE_HOUR = 60L * 60L * 1000L;
    private static final long ONE_DAY = 24L * ONE_HOUR;
    private KeyPair rootKeyPair;
    private KeyPair intermediateKeyPair;
    private KeyPair subCaKeyPair;
    private KeyPair leafKeyPair;
    private long serial;


    /**
     * Constructor for CertificateFindingsTest
     */
    public CertificateFindingsTest() {
        // NOP
    }


    /**
     * Create the key pairs.
     *
     * @throws Exception in case of error
     */
    @BeforeEach
    public void setUp() throws Exception {
        rootKeyPair = createKeyPair();
        intermediateKeyPair = createKeyPair();
        subCaKeyPair = createKeyPair();
        leafKeyPair = createKeyPair();
    }


    /**
     * The issuer and the new certificate can have different key types.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testMixedKeyTypes() throws Exception {
        String[] keyTypes = {"RSA", "EC"};
        int[] keySizes = {2048, 256};
        String[] signatureAlgorithms = {"SHA256withRSA", "SHA256withECDSA"};
        java.util.Date now = new java.util.Date();
        for (int i = 0; i < keyTypes.length; i++) {
            java.security.KeyPair caKey = com.github.toolarium.security.pki.util.PKIUtil.getInstance().generateKeyPair(null, keyTypes[i], keySizes[i]);
            CertificateStore ca = CertificateUtilFactory.getInstance().getGenerator().createCACertificate(caKey, null, "Mixed CA", now, 10);
            for (int j = 0; j < keyTypes.length; j++) {
                java.security.KeyPair key = com.github.toolarium.security.pki.util.PKIUtil.getInstance().generateKeyPair(null, keyTypes[j], keySizes[j]);
                X509Certificate[] chain = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(key, ca, "mixed.example.com", null, now, 5).getCertificates();
                assertEquals(keyTypes[j], chain[0].getPublicKey().getAlgorithm());
                assertTrue(signatureAlgorithms[i].equalsIgnoreCase(chain[0].getSigAlgName()), chain[0].getSigAlgName());
                CertificateUtilFactory.getInstance().getVerifier().verifyCertificateChain(null, chain);
            }
        }
    }


    /**
     * N36: an intermediate CA with path length 0 must not issue a sub CA, but it may issue a leaf.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testPathLengthConstraint() throws Exception {
        X509Certificate root = createCertificate(ROOT_DN, ROOT_DN, rootKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), false);
        X509Certificate intermediate = createCertificate(INTERMEDIATE_DN, ROOT_DN, intermediateKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(0), false);
        X509Certificate subCa = createCertificate(SUB_CA_DN, INTERMEDIATE_DN, subCaKeyPair.getPublic(), intermediateKeyPair.getPrivate(), new BasicConstraints(true), false);
        X509Certificate leaf = createCertificate(LEAF_DN, SUB_CA_DN, leafKeyPair.getPublic(), subCaKeyPair.getPrivate(), new BasicConstraints(false), false);
        CertificateVerifier verifier = new CertificateVerifier();
        assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {leaf, subCa, intermediate, root}));

        X509Certificate directLeaf = createCertificate(LEAF_DN, INTERMEDIATE_DN, leafKeyPair.getPublic(), intermediateKeyPair.getPrivate(), new BasicConstraints(false), false);
        assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, new X509Certificate[] {directLeaf, intermediate, root}));
    }


    /**
     * N36: an issuer with critical name constraints is rejected, because they are not enforced.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCriticalNameConstraintsAreRejected() throws Exception {
        X509Certificate root = createCertificate(ROOT_DN, ROOT_DN, rootKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), true);
        X509Certificate leaf = createCertificate(LEAF_DN, ROOT_DN, leafKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(false), false);
        assertThrows(CertificateException.class, () -> new CertificateVerifier().verifyCertificateChain(null, new X509Certificate[] {leaf, root}));
    }


    /**
     * An issuer with name constraints which are not critical is rejected too, because they are not enforced.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testNotCriticalNameConstraintsAreRejected() throws Exception {
        long now = System.currentTimeMillis();
        X500Name name = new X500Name(ROOT_DN);
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(now - ONE_HOUR), new Date(now + ONE_DAY), name, rootKeyPair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        GeneralSubtree[] permitted = new GeneralSubtree[] {new GeneralSubtree(new GeneralName(GeneralName.dNSName, "example.com"))};
        builder.addExtension(Extension.nameConstraints, false, new NameConstraints(permitted, null));
        X509Certificate root = new JcaX509CertificateConverter().getCertificate(builder.build(new JcaContentSignerBuilder(SIGNATURE_ALGORITHM).build(rootKeyPair.getPrivate())));
        X509Certificate leaf = createCertificate(LEAF_DN, ROOT_DN, leafKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(false), false);
        CertificateException e = assertThrows(CertificateException.class, () -> new CertificateVerifier().verifyCertificateChain(null, new X509Certificate[] {leaf, root}));
        assertTrue(e.getMessage().contains("name constraints"), e.getMessage());
    }


    /**
     * N37: a certificate whose issuer does not match the subject of the next certificate is rejected, also without strict validation.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testIssuerSubjectMismatchIsRejected() throws Exception {
        X509Certificate root = createCertificate(ROOT_DN, ROOT_DN, rootKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), false);
        // signed by the root key, but with an other issuer name
        X509Certificate leaf = createCertificate(LEAF_DN, OTHER_DN, leafKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(false), false);
        CertificateVerifier verifier = new CertificateVerifier();
        assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {leaf, root}));

        verifier.setStrictChainValidation(false);
        assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {leaf, root}));
    }


    /**
     * N59: writing to a symbolic link is refused and the link target is not changed.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testWriteRefusesSymbolicLink() throws Exception {
        Path dir = Files.createTempDirectory("certificate-findings");
        Path target = dir.resolve("target.txt");
        Path link = dir.resolve("link.crt");
        try {
            Files.write(target, "original".getBytes(StandardCharsets.UTF_8));
            boolean isLinkCreated;
            try {
                Files.createSymbolicLink(link, target);
                isLinkCreated = true;
            } catch (IOException | UnsupportedOperationException | SecurityException e) {
                // e.g. on Windows without the privilege to create symbolic links
                isLinkCreated = false;
            }
            Assumptions.assumeTrue(isLinkCreated, "Symbolic links can not be created on this system.");

            CertificateStore certificateStore = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(HOST);
            assertThrows(IOException.class, () -> certificateStore.writeCertificate(link.toString()));
            assertEquals("original", new String(Files.readAllBytes(target), StandardCharsets.UTF_8));
        } finally {
            Files.deleteIfExists(link);
            Files.deleteIfExists(target);
            Files.deleteIfExists(dir);
        }
    }


    /**
     * N60: the parent must be a CA certificate with a private key.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testParentMustBeCaWithPrivateKey() throws Exception {
        ICertificateGenerator generator = CertificateUtilFactory.getInstance().getGenerator();
        CertificateStore endEntityParent = generator.createCreateCertificate(HOST);
        assertThrows(GeneralSecurityException.class,
                     () -> generator.createCreateCertificate(leafKeyPair, endEntityParent, LEAF_DN, HOST, new Date(), VALIDITY_DAYS));

        CertificateStore ca = generator.createCACertificate(ROOT_DN, VALIDITY_DAYS);
        CertificateStore caWithoutKey = new CertificateStore((KeyPair) null, ca.getCertificates());
        assertThrows(GeneralSecurityException.class,
                     () -> generator.createCreateCertificate(leafKeyPair, caWithoutKey, LEAF_DN, HOST, new Date(), VALIDITY_DAYS));

        CertificateStore leaf = generator.createCreateCertificate(leafKeyPair, ca, LEAF_DN, HOST, new Date(), VALIDITY_DAYS);
        assertEquals(2, leaf.getCertificates().length);

        // a generator which allows a parent which is no CA
        ICertificateGenerator allowNonCaParentGenerator = CertificateUtilFactory.getInstance().getGenerator(true);
        CertificateStore leafOfEndEntity = allowNonCaParentGenerator.createCreateCertificate(leafKeyPair, endEntityParent, LEAF_DN, HOST, new Date(), VALIDITY_DAYS);
        assertEquals(2, leafOfEndEntity.getCertificates().length);
        assertThrows(GeneralSecurityException.class,
                     () -> allowNonCaParentGenerator.createCreateCertificate(leafKeyPair, caWithoutKey, LEAF_DN, HOST, new Date(), VALIDITY_DAYS));
        assertThrows(GeneralSecurityException.class,
                     () -> CertificateUtilFactory.getInstance().getGenerator(false).createCreateCertificate(leafKeyPair, endEntityParent, LEAF_DN, HOST, new Date(), VALIDITY_DAYS));
    }


    /**
     * A generator which allows a parent which is no CA creates self-signed certificates which can sign other certificates:
     * the chain passes the strict validation and the self-signed certificate is still usable as server certificate.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testSelfSignedCertificateCanSignWithLegacyGenerator() throws Exception {
        ICertificateGenerator legacyGenerator = CertificateUtilFactory.getInstance().getGenerator(true);
        CertificateStore selfSigned = legacyGenerator.createCreateCertificate(HOST);
        X509Certificate selfSignedCertificate = selfSigned.getCertificates()[0];
        assertTrue(selfSignedCertificate.getBasicConstraints() >= 0);
        assertTrue(selfSignedCertificate.getKeyUsage()[0]);
        assertTrue(selfSignedCertificate.getKeyUsage()[5]);
        assertTrue(selfSignedCertificate.getExtendedKeyUsage().contains("1.3.6.1.5.5.7.3.1"));
        assertEquals(HOST, selfSignedCertificate.getSubjectAlternativeNames().iterator().next().get(1));

        // the issued certificate is no CA, and the chain is valid with the default (strict) validation
        CertificateStore leaf = legacyGenerator.createCreateCertificate(leafKeyPair, selfSigned, LEAF_DN, HOST, new Date(), VALIDITY_DAYS);
        assertEquals(-1, leaf.getCertificates()[0].getBasicConstraints());
        assertFalse(leaf.getCertificates()[0].getKeyUsage()[5]);
        CertificateVerifier verifier = new CertificateVerifier();
        assertTrue(verifier.isStrictChainValidation());
        assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, leaf.getCertificates()));

        // such a certificate is a CA: the default generator accepts it as parent too
        CertificateStore defaultLeaf = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(leafKeyPair, selfSigned, LEAF_DN, HOST, new Date(), VALIDITY_DAYS);
        assertDoesNotThrow(() -> verifier.verifyCertificateChain(null, defaultLeaf.getCertificates()));

        // the default generator still creates self-signed certificates which are no CA
        assertEquals(-1, CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(HOST).getCertificates()[0].getBasicConstraints());
    }


    /**
     * N61: null input is rejected with a security exception instead of a NullPointerException.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testNullInput() throws Exception {
        ICertificateGenerator generator = CertificateUtilFactory.getInstance().getGenerator();
        assertThrows(GeneralSecurityException.class, () -> generator.createCreateCertificate((KeyPair) null, LEAF_DN, HOST, new Date(), VALIDITY_DAYS));
        assertThrows(GeneralSecurityException.class, () -> generator.createCreateCertificate(leafKeyPair, (String) null, HOST, new Date(), VALIDITY_DAYS));
        assertThrows(GeneralSecurityException.class, () -> generator.createCreateCertificate(leafKeyPair, LEAF_DN, HOST, null, VALIDITY_DAYS));

        X509Certificate root = createCertificate(ROOT_DN, ROOT_DN, rootKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), false);
        CertificateVerifier verifier = new CertificateVerifier();
        assertThrows(CertificateException.class, () -> verifier.verifyCertificateChain(null, new X509Certificate[] {null, root}));
        assertThrows(CertificateException.class, () -> verifier.verifyCertificate(null, null, root));
    }


    /**
     * N57: localhost is only added as subject alternative name if no alternative name (host name) is given.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testLocalhostOnlyWithoutAlternativeName() throws Exception {
        X509Certificate withHost = CertificateUtilFactory.getInstance().getGenerator()
                .createCreateCertificate(leafKeyPair, LEAF_DN, "api.example.com", new Date(), VALIDITY_DAYS).getCertificates()[0];
        assertEquals(1, withHost.getSubjectAlternativeNames().size());
        assertEquals("api.example.com", withHost.getSubjectAlternativeNames().iterator().next().get(1));

        X509Certificate withoutHost = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate("myname").getCertificates()[0];
        assertEquals(2, withoutHost.getSubjectAlternativeNames().size());
        boolean hasLocalhost = false;
        for (java.util.List<?> entry : withoutHost.getSubjectAlternativeNames()) {
            if ("localhost".equals(entry.get(1))) {
                hasLocalhost = true;
            }
        }
        assertTrue(hasLocalhost);
    }


    /**
     * An IP address is written as IP address and not as DNS name; a name which only looks similar stays a DNS name.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testIpAddressAsAlternativeName() throws Exception {
        final Integer dnsType = GeneralName.dNSName;
        final Integer ipType = GeneralName.iPAddress;
        ICertificateGenerator generator = CertificateUtilFactory.getInstance().getGenerator();

        for (String address : new String[] {"192.168.1.10", "::1", "2001:db8::a"}) {
            X509Certificate certificate = generator.createCreateCertificate(leafKeyPair, LEAF_DN, address, new Date(), VALIDITY_DAYS).getCertificates()[0];
            assertEquals(1, certificate.getSubjectAlternativeNames().size());
            java.util.List<?> entry = certificate.getSubjectAlternativeNames().iterator().next();
            assertEquals(ipType, entry.get(0), address);
            assertEquals(InetAddress.getByName(address), InetAddress.getByName((String) entry.get(1)));
        }

        for (String name : new String[] {"192.168.1.10.example.com", "192.168.1.256", "*.example.com"}) {
            X509Certificate certificate = generator.createCreateCertificate(leafKeyPair, LEAF_DN, name, new Date(), VALIDITY_DAYS).getCertificates()[0];
            java.util.List<?> entry = certificate.getSubjectAlternativeNames().iterator().next();
            assertEquals(dnsType, entry.get(0), name);
            assertEquals(name, entry.get(1));
        }

        // without alternative name the dn is used, together with localhost
        X509Certificate fromDn = generator.createCreateCertificate("127.0.0.1").getCertificates()[0];
        assertEquals(2, fromDn.getSubjectAlternativeNames().size());
        assertTrue(fromDn.getSubjectAlternativeNames().contains(Arrays.asList(ipType, "127.0.0.1")));
        assertTrue(fromDn.getSubjectAlternativeNames().contains(Arrays.asList(dnsType, HOST)));
    }


    /**
     * N67: the certificate chain of a certificate store can not be changed from outside.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCertificateStoreChainIsCopied() throws Exception {
        CertificateStore ca = CertificateUtilFactory.getInstance().getGenerator().createCACertificate(ROOT_DN, VALIDITY_DAYS);
        X509Certificate caCertificate = ca.getCertificates()[0];
        X509Certificate otherCertificate = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(HOST).getCertificates()[0];

        X509Certificate[] chain = new X509Certificate[] {caCertificate};
        CertificateStore store = new CertificateStore(ca.getKeyPair(), chain);
        chain[0] = otherCertificate;
        assertEquals(caCertificate, store.getCertificates()[0]);

        store.getCertificates()[0] = otherCertificate;
        assertEquals(caCertificate, store.getCertificates()[0]);
    }


    /**
     * N62: the exception message of an invalid chain contains only the subject names, not the certificate dump.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testChainExceptionMessage() throws Exception {
        X509Certificate leaf = createCertificate(LEAF_DN, ROOT_DN, leafKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(false), false);
        X509Certificate otherLeaf = createCertificate(OTHER_LEAF_DN, ROOT_DN, subCaKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(false), false);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                                                  () -> CertificateUtilFactory.getInstance().geChainAnalyzer().toRootFirst(Arrays.asList(leaf, otherLeaf)));
        assertTrue(e.getMessage().contains(LEAF_DN));
        assertTrue(e.getMessage().contains(OTHER_LEAF_DN));
        assertFalse(e.getMessage().contains("Signature Algorithm"));
    }


    /**
     * A chain is built independent of the order of the certificates, also if a cross-signed certificate of the CA, whose
     * issuer is missing, comes first. The root certificate is the first entry of the result.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testBuildChainWithCrossSignedIssuer() throws Exception {
        X509Certificate root = createCertificate(ROOT_DN, ROOT_DN, rootKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), false);
        X509Certificate crossSignedRoot = createCertificate(ROOT_DN, OTHER_DN, rootKeyPair.getPublic(), subCaKeyPair.getPrivate(), new BasicConstraints(true), false);
        X509Certificate intermediate = createCertificate(INTERMEDIATE_DN, ROOT_DN, intermediateKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), false);
        X509Certificate leaf = createCertificate(LEAF_DN, INTERMEDIATE_DN, leafKeyPair.getPublic(), intermediateKeyPair.getPrivate(), new BasicConstraints(false), false);
        ICertificateChainAnalyzer analyzer = CertificateUtilFactory.getInstance().geChainAnalyzer();
        assertEquals(Arrays.asList(root, intermediate, leaf), analyzer.buildChainFor(leafKeyPair, Arrays.asList(crossSignedRoot, root, intermediate, leaf)));
        assertEquals(Arrays.asList(root, intermediate, leaf), analyzer.buildChainFor(leafKeyPair, Arrays.asList(leaf, intermediate, root, crossSignedRoot)));
        assertThrows(IllegalArgumentException.class, () -> analyzer.buildChainFor(leafKeyPair, Arrays.asList(crossSignedRoot, intermediate, leaf)));

        // two CAs which only signed each other: no root and no endless loop
        X509Certificate otherCa = createCertificate(OTHER_DN, ROOT_DN, subCaKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), false);
        assertThrows(IllegalArgumentException.class, () -> analyzer.buildChainFor(leafKeyPair, Arrays.asList(crossSignedRoot, otherCa, intermediate, leaf)));
    }


    /**
     * Certificates are read from a PEM content with text around the blocks and from a PKCS#7 block.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testReadPemWithTextAndPkcs7() throws Exception {
        X509Certificate root = createCertificate(ROOT_DN, ROOT_DN, rootKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(true), false);
        X509Certificate leaf = createCertificate(LEAF_DN, ROOT_DN, leafKeyPair.getPublic(), rootKeyPair.getPrivate(), new BasicConstraints(false), false);
        ICertificateConverter converter = CertificateUtilFactory.getInstance().getConverter();
        String leafPem = converter.formatPKCS7(leaf);
        String rootPem = converter.formatPKCS7(root);
        String content = "Certificate chain\r\n 0 s:CN = leaf - test\r\n" + leafPem.replace("\n", "\r\n") + "\n# root\n" + rootPem + "\n---\nServer certificate\n";
        assertArrayEquals(new X509Certificate[] {leaf, root}, converter.getX509Certificates(content));
        assertArrayEquals(new X509Certificate[] {leaf, root}, PKIConfigurationUtil.getInstance().getCertificate(content));

        byte[] pkcs7 = CertificateFactory.getInstance("X.509").generateCertPath(Arrays.asList(leaf, root)).getEncoded("PKCS7");
        String pkcs7Pem = "-----BEGIN PKCS7-----\n" + Base64.getMimeEncoder().encodeToString(pkcs7) + "\n-----END PKCS7-----\n";
        X509Certificate[] certificates = PKIConfigurationUtil.getInstance().getCertificate(pkcs7Pem);
        assertEquals(new HashSet<>(Arrays.asList(leaf, root)), new HashSet<>(Arrays.asList(certificates)));
        assertEquals(2, certificates.length);

        String leafLines = leafPem + "\n";
        // a damaged or not supported block is not ignored, other blocks are
        assertThrows(CertificateException.class, () -> converter.getX509Certificates(leafLines + rootPem.replace("BEGIN CERTIFICATE-----", "BEGIN CERTIFICATE----")));
        assertThrows(CertificateException.class, () -> converter.getX509Certificates(leafLines + rootPem.replace("-----BEGIN CERTIFICATE", "BEGIN CERTIFICATE")));
        assertThrows(CertificateException.class, () -> converter.getX509Certificates(leafLines + rootPem.replace(" CERTIFICATE", " TRUSTED CERTIFICATE")));
        assertThrows(CertificateException.class, () -> converter.getX509Certificates(leafLines + pkcs7Pem.replace(" PKCS7", " PKCS #7 SIGNED DATA")));
        assertEquals(1, converter.getX509Certificates(leafLines + rootPem.replace(" CERTIFICATE", " CERTIFICATE REQUEST")).length);

        // an incomplete block is not ignored
        assertThrows(CertificateException.class, () -> converter.getX509Certificates(leafLines + rootPem.substring(0, rootPem.length() / 2)));
        assertThrows(CertificateException.class, () -> converter.getX509Certificates("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----"));
    }


    /**
     * Create a certificate.
     *
     * @param subjectDn the subject name
     * @param issuerDn the issuer name
     * @param subjectKey the public key of the subject
     * @param signerKey the private key of the signer
     * @param basicConstraints the basic constraints
     * @param addNameConstraints true to add critical name constraints
     * @return the certificate
     * @throws Exception in case of error
     */
    private X509Certificate createCertificate(String subjectDn, String issuerDn, PublicKey subjectKey, PrivateKey signerKey, BasicConstraints basicConstraints, boolean addNameConstraints) throws Exception {
        long now = System.currentTimeMillis();
        serial++;
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(issuerDn), BigInteger.valueOf(serial), new Date(now - ONE_HOUR),
                new Date(now + ONE_DAY), new X500Name(subjectDn), subjectKey);
        builder.addExtension(Extension.basicConstraints, true, basicConstraints);
        if (basicConstraints.isCA()) {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        }
        if (addNameConstraints) {
            GeneralSubtree[] permitted = new GeneralSubtree[] {new GeneralSubtree(new GeneralName(GeneralName.dNSName, "example.com"))};
            builder.addExtension(Extension.nameConstraints, true, new NameConstraints(permitted, null));
        }
        return new JcaX509CertificateConverter().getCertificate(builder.build(new JcaContentSignerBuilder(SIGNATURE_ALGORITHM).build(signerKey)));
    }


    /**
     * Create a RSA key pair.
     *
     * @return the key pair
     * @throws Exception in case of error
     */
    private KeyPair createKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA);
        generator.initialize(KEY_SIZE);
        return generator.generateKeyPair();
    }
}
