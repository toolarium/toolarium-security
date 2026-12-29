/*
 * CertificateStoreTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.certificate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.github.toolarium.security.certificate.dto.CertificateStore;
import com.github.toolarium.security.certificate.util.PKIUtilTest;
import com.github.toolarium.security.keystore.util.KeyStoreUtilTest;
import com.github.toolarium.security.pki.IKeyConverter;
import com.github.toolarium.security.pki.KeyConverterFactory;
import com.github.toolarium.security.pki.util.PKIUtil;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Test the {@link CertificateStore}.
 *  
 * @author patrick
 */
public class CertificateStoreTest {
    private static final Logger LOG = LoggerFactory.getLogger(CertificateStoreTest.class);

    @TempDir
    private File tempDir;


    
    /**
     * Constructor for CertificateStoreTest
     */
    public CertificateStoreTest() {
        // NOP
    }


    /**
     * Read pkcs12 file store
     *
     * @throws GeneralSecurityException In case of an error
     * @throws IOException In case of an error
     */
    @Test
    public void testRead() throws GeneralSecurityException, IOException {
        CertificateStore certificateStore = new CertificateStore(Paths.get(PKIUtilTest.TEST_RESOURCE_PATH, KeyStoreUtilTest.PKCS12_TESTFILE).toString(), KeyStoreUtilTest.PKCS12_ALIAS, KeyStoreUtilTest.PKCS12_KEYSTORE_PASSWORD);
        assertNotNull(certificateStore);
        assertNotNull(certificateStore.getCertificates());
        assertNotNull(certificateStore.getKeyPair());
        PKIUtil.getInstance().processCertificate(LOG::debug, null, certificateStore.getCertificates());
        PKIUtil.getInstance().processPublicKeyInfo(LOG::debug, null, certificateStore.getKeyPair().getPublic());
        PKIUtil.getInstance().processPrivateKeyInfo(LOG::debug, null, certificateStore.getKeyPair().getPrivate());
    }

    
    /**
     * Read pkcs12 file store
     *
     * @throws GeneralSecurityException In case of an error
     * @throws IOException In case of an error
     */
    @Test
    public void testWrite() throws GeneralSecurityException, IOException {
        
        // cretae new certificate
        CertificateStore certificateStore = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(PKIUtil.getInstance().generateKeyPair(null, "RSA", 2048), // new RSA 2048 
                                                                                                           "myTest",  // dn 
                                                                                                           "aaa",     //
                                                                                                           new Date(),// from now 
                                                                                                           2 * 365);  // 2 years
        
        assertNotNull(certificateStore);
        assertNotNull(certificateStore.getCertificates());
        assertNotNull(certificateStore.getKeyPair());

        final String fileName = new File(tempDir, "myfile").getPath();
        final String fileNameP12 = fileName + ".p12";
        certificateStore.write(fileNameP12, KeyStoreUtilTest.PKCS12_ALIAS, KeyStoreUtilTest.PKCS12_KEYSTORE_PASSWORD);
        certificateStore.writeCertificate(fileName);
        certificateStore.writePublicKey(fileName);
        certificateStore.writePrivateKey(fileName);

        CertificateStore certificateStore2 = new CertificateStore(fileNameP12, KeyStoreUtilTest.PKCS12_ALIAS, KeyStoreUtilTest.PKCS12_KEYSTORE_PASSWORD);
        assertSameContent(certificateStore, certificateStore2);
        assertPemFiles(certificateStore, fileName);

        // an existing file is not overwritten in place, otherwise an error while writing would destroy it: a hard link keeps the old content
        final Path oldPrivateKey = Files.createLink(tempDir.toPath().resolve("old.pem"), Paths.get(fileName + ".pem"));
        final byte[] oldContent = Files.readAllBytes(oldPrivateKey);

        // existing files are replaced and no temporary file is left
        CertificateStore otherStore = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate("myOther");
        otherStore.writeCertificate(fileName);
        otherStore.writePublicKey(fileName);
        otherStore.writePrivateKey(fileName);
        assertPemFiles(otherStore, fileName);
        assertArrayEquals(oldContent, Files.readAllBytes(oldPrivateKey));
        assertEquals(5, tempDir.listFiles().length);

        PKIUtil.getInstance().processCertificate(LOG::debug, null, certificateStore2.getCertificates());
        PKIUtil.getInstance().processPublicKeyInfo(LOG::debug, null, certificateStore2.getKeyPair().getPublic());
        PKIUtil.getInstance().processPrivateKeyInfo(LOG::debug, null, certificateStore2.getKeyPair().getPrivate());
    }


    /**
     * Read pkcs12 file store
     *
     * @throws GeneralSecurityException In case of an error
     * @throws IOException In case of an error
     */
    @Test
    public void testWriteFromParent() throws GeneralSecurityException, IOException {

        CertificateStore certificateStoreParent1 = 
                CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(PKIUtil.getInstance().generateKeyPair(null, "RSA", 2048), // new RSA 2048 
                                                                                            null, 
                                                                                            "myParent1",  // dn 
                                                                                            "aaa",     //
                                                                                            new Date(),// from now 
                                                                                            1);        // 1 day

        /*
        CertificateStore certificateStoreParent2 = 
            CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(PKIUtil.getInstance().generateKeyPair("RSA", 2048), // new RSA 2048 
                                                                                            certificateStoreParent1, 
                                                                                            "myParent2",  // dn 
                                                                                            "aaa",     //
                                                                                            new Date(),// from now 
                                                                                            1);        // 1 day
        */                                                                                                                 

        // load parent certificate
        //CertificateStore certificateStoreParent3 = new CertificateStore(Paths.get(PKIUtilTest.TEST_RESOURCE_PATH, PKIUtilTest.PKCS12_TESTFILE).toString(), PKIUtilTest.PKCS12_ALIAS, PKIUtilTest.PKCS12_KEYSTORE_PASSWORD);
        
        // cretae new certificate: the parent is no CA certificate, so it can not sign the new certificate
        assertThrows(GeneralSecurityException.class, () ->
                CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(PKIUtil.getInstance().generateKeyPair(null, "RSA", 2048), // new RSA 2048
                                                                                            certificateStoreParent1,
                                                                                            "myTest",  // dn
                                                                                            "aaa",     //
                                                                                            new Date(),// from now
                                                                                            1));       // 1 day
    }


    /**
     * Create a certificate signed by a CA parent and write it to a pkcs12 file store
     *
     * @throws GeneralSecurityException In case of an error
     * @throws IOException In case of an error
     */
    @Test
    public void testWriteFromCAParent() throws GeneralSecurityException, IOException {
        CertificateStore certificateStoreParent1 =
                CertificateUtilFactory.getInstance().getGenerator().createCACertificate(PKIUtil.getInstance().generateKeyPair(null, "RSA", 2048), // new RSA 2048
                                                                                        null,
                                                                                        "myParent1",  // dn
                                                                                        new Date(),// from now
                                                                                        1);        // 1 day

        // cretae new certificate
        CertificateStore certificateStore =
                CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(PKIUtil.getInstance().generateKeyPair(null, "RSA", 2048), // new RSA 2048
                                                                                            certificateStoreParent1,
                                                                                            "myTest",  // dn
                                                                                            "aaa",     //
                                                                                            new Date(),// from now
                                                                                            1);        // 1 day

        assertNotNull(certificateStore);
        assertNotNull(certificateStore.getCertificates());
        assertNotNull(certificateStore.getKeyPair());

        X509Certificate cert = CertificateUtilFactory.getInstance().geChainAnalyzer().getCertificateFor(certificateStore.getKeyPair().getPublic(), Arrays.asList(certificateStore.getCertificates()));
        assertEquals(certificateStore.getCertificates()[0], cert);

        // the chain is built root first
        List<X509Certificate> l = CertificateUtilFactory.getInstance().geChainAnalyzer().buildChainFor(certificateStore.getKeyPair().getPublic(), Arrays.asList(certificateStore.getCertificates()));
        assertEquals(Arrays.asList(certificateStoreParent1.getCertificates()[0], certificateStore.getCertificates()[0]), l);

        final String filename = new File(tempDir, "myfile.p12").getPath();
        certificateStore.write(filename, KeyStoreUtilTest.PKCS12_ALIAS, KeyStoreUtilTest.PKCS12_KEYSTORE_PASSWORD);

        CertificateStore certificateStore2 = new CertificateStore(filename, KeyStoreUtilTest.PKCS12_ALIAS, KeyStoreUtilTest.PKCS12_KEYSTORE_PASSWORD);
        assertEquals(2, certificateStore2.getCertificates().length);
        assertSameContent(certificateStore, certificateStore2);
        PKIUtil.getInstance().processCertificate(LOG::debug, null, certificateStore2.getCertificates());
        PKIUtil.getInstance().processPublicKeyInfo(LOG::debug, null, certificateStore2.getKeyPair().getPublic());
        PKIUtil.getInstance().processPrivateKeyInfo(LOG::debug, null, certificateStore2.getKeyPair().getPrivate());
    }
    
    
    /**
     * Read pkcs12 file store
     *
     * @throws GeneralSecurityException In case of an error
     * @throws IOException In case of an error
     */
    @Test
    public void testSelfSignedCertifcate() throws GeneralSecurityException, IOException {
        CertificateStore certificateStore = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate("myCertificate");
        assertNotNull(certificateStore);
        assertNotNull(certificateStore.getCertificates());
        assertNotNull(certificateStore.getKeyPair());
    }


    /**
     * Assert that both stores have the same certificate chain and key pair.
     *
     * @param expected the expected store
     * @param actual the store to check
     */
    private void assertSameContent(CertificateStore expected, CertificateStore actual) {
        assertArrayEquals(expected.getCertificates(), actual.getCertificates());
        assertArrayEquals(expected.getKeyPair().getPublic().getEncoded(), actual.getKeyPair().getPublic().getEncoded());
        assertArrayEquals(expected.getKeyPair().getPrivate().getEncoded(), actual.getKeyPair().getPrivate().getEncoded());
    }


    /**
     * Assert that the written certificate, public key and private key files have the content of the store.
     *
     * @param expected the expected store
     * @param fileName the file name without ending
     * @throws GeneralSecurityException In case of an error
     * @throws IOException In case of an error
     */
    private void assertPemFiles(CertificateStore expected, String fileName) throws GeneralSecurityException, IOException {
        assertArrayEquals(expected.getCertificates(), CertificateUtilFactory.getInstance().getConverter().getX509Certificates(new File(fileName + ".crt")));
        IKeyConverter converter = KeyConverterFactory.getInstance().getConverter(expected.getKeyPair().getPublic().getAlgorithm());
        assertArrayEquals(expected.getKeyPair().getPublic().getEncoded(), converter.getPublicKey(new File(fileName + ".pub")).getEncoded());
        assertArrayEquals(expected.getKeyPair().getPrivate().getEncoded(), converter.getPrivateKey(new File(fileName + ".pem")).getEncoded());
    }
}
