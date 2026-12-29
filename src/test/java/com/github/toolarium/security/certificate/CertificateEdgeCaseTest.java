/*
 * CertificateEdgeCaseTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.certificate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.certificate.dto.CertificateStore;
import com.github.toolarium.security.certificate.impl.CertificateGenerator;
import com.github.toolarium.security.pki.util.PKIUtil;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


/**
 * Test edge cases of the certificate classes.
 *
 * @author patrick
 */
public class CertificateEdgeCaseTest {
    private static final String RSA = "RSA";
    private static final int KEY_SIZE = 2048;
    private static final long ONE_DAY = 24L * 60L * 60L * 1000L;

    @TempDir
    private Path tempDir;


    /**
     * Constructor for CertificateEdgeCaseTest
     */
    public CertificateEdgeCaseTest() {
        // NOP
    }


    /**
     * The chain analyzer handles null, a renewed certificate and does not return a view of the given list.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testChainAnalyzer() throws Exception {
        ICertificateChainAnalyzer analyzer = CertificateUtilFactory.getInstance().geChainAnalyzer();
        KeyPair keyPair = createKeyPair();
        final X509Certificate expired = generator().createCreateCertificate(keyPair, "renewed", null, new Date(System.currentTimeMillis() - 10 * ONE_DAY), 1).getCertificates()[0];
        X509Certificate valid = generator().createCreateCertificate(keyPair, "renewed", null, new Date(), 5).getCertificates()[0];

        assertThrows(IllegalArgumentException.class, () -> analyzer.getPrincipals(null));
        assertThrows(IllegalArgumentException.class, () -> analyzer.getPrincipals(new ArrayList<>()));
        assertThrows(IllegalArgumentException.class, () -> analyzer.getPrincipals(Arrays.asList(valid, null)));
        // this list throws a NullPointerException for contains(null)
        assertEquals(1, analyzer.getPrincipals(List.of(valid)).length);

        assertEquals(valid, analyzer.getCertificateFor(keyPair.getPublic(), Arrays.asList(expired, valid)));
        assertEquals(expired, analyzer.getCertificateFor(keyPair.getPublic(), Collections.singletonList(expired)));
        assertNull(analyzer.getCertificateFor(createKeyPair().getPublic(), Arrays.asList(expired, valid)));

        List<X509Certificate> chain = new ArrayList<>(Collections.singletonList(valid));
        List<X509Certificate> rootFirst = analyzer.toRootFirst(chain);
        chain.clear();
        assertEquals(1, rootFirst.size());
    }


    /**
     * Null is formatted as null by every overload.
     *
     * @throws Exception in case of error
     */
    @Test
    @SuppressWarnings("deprecation")
    public void testFormatNull() throws Exception {
        ICertificateConverter converter = CertificateUtilFactory.getInstance().getConverter();
        assertNull(converter.formatPKCS7((String) null));
        assertNull(converter.formatPKCS7((X509Certificate) null));
        assertNull(converter.formatPKCS7((X509Certificate[]) null));
        assertNull(com.github.toolarium.security.certificate.util.PKIUtil.getInstance().formatPKCS7((X509Certificate) null));
    }


    /**
     * Special names, missing arguments, not supported keys and a certificate which outlives its CA.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testGenerator() throws Exception {
        X509Certificate certificate = generator().createCreateCertificate("#1 server").getCertificates()[0];
        assertTrue(certificate.getSubjectX500Principal().getName().contains("1 server"));

        certificate = generator().createCreateCertificate(createKeyPair(), "server", "m" + (char) 0xfc + "ller.example", new Date(), 1).getCertificates()[0];
        assertEquals("xn--mller-kva.example", certificate.getSubjectAlternativeNames().iterator().next().get(1));

        assertThrows(GeneralSecurityException.class, () -> generator().createCreateCertificate((CertificateStore) null, "server", null, new Date(), 1));
        KeyPair edKeyPair = java.security.KeyPairGenerator.getInstance("Ed25519", new BouncyCastleProvider()).generateKeyPair();
        GeneralSecurityException e = assertThrows(GeneralSecurityException.class, () -> generator().createCreateCertificate(edKeyPair, "server", null, new Date(), 1));
        assertTrue(e.getMessage().contains("Not supported key algorithm"), e.getMessage());

        // the CA signs the certificate: the key of the certificate itself can have another type
        CertificateStore rsaCa = generator().createCACertificate("RSA CA", 2);
        X509Certificate edCertificate = generator().createCreateCertificate(edKeyPair, rsaCa, "server", null, new Date(), 1).getCertificates()[0];
        edCertificate.verify(rsaCa.getCertificates()[0].getPublicKey());
        assertEquals(edKeyPair.getPublic(), edCertificate.getPublicKey());

        // a long name with special characters is no host name
        String longName = "Zertifizierungsstelle f" + (char) 0xfc + "r Testzwecke der Muster Aktiengesellschaft in der Stadt Bern";
        assertNull(generator().createCACertificate(longName, 2).getCertificates()[0].getSubjectAlternativeNames());
        assertEquals(1, generator().createCreateCertificate(longName).getCertificates()[0].getSubjectAlternativeNames().size());

        CertificateStore ca = generator().createCACertificate("Short CA", 2);
        PrintStream standardOutput = System.out; // CHECKSTYLE IGNORE THIS LINE
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        System.setOut(new PrintStream(output, true));
        try {
            generator().createCreateCertificate(ca, "server", null, new Date(), 10);
        } finally {
            System.setOut(standardOutput);
        }
        assertTrue(output.toString().contains("but its issuer"), output.toString());
    }


    /**
     * The main method needs a password.
     */
    @Test
    public void testMainWithoutPassword() {
        InputStream standardInput = System.in;
        System.setIn(new ByteArrayInputStream(new byte[0]));
        try {
            assertThrows(IllegalArgumentException.class, () -> CertificateGenerator.main(new String[] {"alias"}));
        } finally {
            System.setIn(standardInput);
        }
    }


    /**
     * Missing folders are created, a store without certificate is not written and the stores can be compared.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testCertificateStore() throws Exception {
        CertificateStore store = generator().createCreateCertificate("store");
        Path file = tempDir.resolve("a").resolve("b").resolve("store.crt");
        store.writeCertificate(file.toString());
        assertArrayEquals(store.getCertificates(), CertificateUtilFactory.getInstance().getConverter().getX509Certificates(file.toFile()));

        Path emptyFile = tempDir.resolve("empty.crt");
        assertThrows(GeneralSecurityException.class, () -> new CertificateStore(store.getKeyPair()).writeCertificate(emptyFile.toString()));
        assertFalse(Files.exists(emptyFile));

        CertificateStore same = new CertificateStore(store.getKeyPair(), store.getCertificates());
        assertEquals(store, same);
        assertEquals(store.hashCode(), same.hashCode());
        assertNotEquals(store, new CertificateStore(createKeyPair(), store.getCertificates()));
        assertNotEquals(store, new CertificateStore(null, store.getCertificates()));
        assertEquals("CertificateStore [certificates=[CN=store]]", store.toString());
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
     * Create a key pair.
     *
     * @return the key pair
     * @throws GeneralSecurityException in case of error
     */
    private KeyPair createKeyPair() throws GeneralSecurityException {
        return PKIUtil.getInstance().generateKeyPair(null, RSA, KEY_SIZE);
    }
}
