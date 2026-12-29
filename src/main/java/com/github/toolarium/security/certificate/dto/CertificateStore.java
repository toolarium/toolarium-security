/*
 * CertificateStore.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.certificate.dto;

import com.github.toolarium.common.security.ISecuredSecretValue;
import com.github.toolarium.common.security.SecuredValueFactory;
import com.github.toolarium.security.certificate.CertificateUtilFactory;
import com.github.toolarium.security.keystore.util.KeyStoreUtil;
import com.github.toolarium.security.pki.KeyConverterFactory;
import java.io.File;
import java.io.IOException;
import java.io.Serializable;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.Charset;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Defines the certificate store.
 *
 * <p><strong>Serialization warning:</strong> This class implements {@link java.io.Serializable}
 * and holds a {@link java.security.KeyPair} (including the private key). Java serialization
 * will write the raw private-key bytes to whatever {@link java.io.ObjectOutputStream} target
 * is used, typically a file or network stream, with no encryption.  Never serialize
 * instances of this class unless the destination is explicitly protected (e.g. an encrypted
 * key store).  Prefer {@link #write(String, String, char[])} or {@link #toKeyStore} for
 * persistent storage.</p>
 *
 * @author patrick
 */
public class CertificateStore implements Serializable {
    private static final long serialVersionUID = 1176088618605044855L;
    private static final Logger LOG = LoggerFactory.getLogger(CertificateStore.class);
    private final X509Certificate[] certificates; 
    private final KeyPair keypair;

    
    /**
     * Constructor for CertificateStore
     * 
     * @param fileName the filename to read
     * @param alias the alias
     * @param password the password the password
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public CertificateStore(String fileName, String alias, char[] password) throws GeneralSecurityException, IOException {
        this(fileName, alias, SecuredValueFactory.getInstance().createSecret(password, "..."));
    }


    /**
     * Constructor for CertificateStore
     *
     * @param fileName the filename to read
     * @param alias the alias
     * @param password the password the password
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public CertificateStore(String fileName, String alias, ISecuredSecretValue password) throws GeneralSecurityException, IOException {
        final CertificateStore s = KeyStoreUtil.getInstance().readPKCS12KeyPair(fileName, null, alias, password);
        this.certificates = s.getCertificates();
        this.keypair = s.getKeyPair();
    }

    
    /**
     * Constructor for CertificateStore
     *
     * @param certificates the certificate chain
     * @param keypair the key pair
     */
    public CertificateStore(KeyPair keypair, X509Certificate... certificates) {
        this.certificates = copy(certificates);
        this.keypair = keypair;
    }


    /**
     * Get the certificate chain
     *
     * @return a copy of the certificate chain
     */
    public X509Certificate[] getCertificates() {
        return copy(certificates);
    }
    
    
    /**
     * Get the keypair
     *
     * @return the keypair
     */
    public KeyPair getKeyPair() {
        return keypair;
    }

    
    /**
     * Create a PKCS12 key store
     *
     * @param alias the alias
     * @param password the password
     * @return the written key store
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public KeyStore toKeyStore(String alias, char[] password) throws GeneralSecurityException, IOException {
        return toKeyStore(alias, SecuredValueFactory.getInstance().createSecret(password, "..."));
    }


    /**
     * Create a PKCS12 key store
     *
     * @param alias the alias
     * @param password the password
     * @return the written key store
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public KeyStore toKeyStore(String alias, ISecuredSecretValue password) throws GeneralSecurityException, IOException {
        return KeyStoreUtil.getInstance().createPKCS12KeyStore(null, alias, keypair.getPrivate(), certificates, password);
    }

    
    /**
     * Write the PKCS12 key store
     *
     * @param fileName the filename
     * @param alias the alias
     * @param password the password
     * @return the written key store
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public KeyStore write(String fileName, String alias, char[] password) throws GeneralSecurityException, IOException {
        return KeyStoreUtil.getInstance().writePKCS12KeyStore(prepareFilename(fileName, ".p12"), alias, keypair.getPrivate(), certificates, SecuredValueFactory.getInstance().createSecret(password, "..."));
    }


    /**
     * Write the PKCS12 key store
     *
     * @param fileName the filename
     * @param alias the alias
     * @param password the password
     * @return the written key store
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public KeyStore write(String fileName, String alias, ISecuredSecretValue password) throws GeneralSecurityException, IOException {
        return KeyStoreUtil.getInstance().writePKCS12KeyStore(prepareFilename(fileName, ".p12"), alias, keypair.getPrivate(), certificates, password);
    }

    
    /**
     * Write the certificate file
     *
     * @param fileName the filename
     * @return a copy of the written certificates
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public X509Certificate[] writeCertificate(String fileName) throws GeneralSecurityException, IOException {
        if (certificates == null || certificates.length == 0) {
            throw new GeneralSecurityException("There is no certificate to write!");
        }

        write(prepareFilename(fileName, ".crt"), CertificateUtilFactory.getInstance().getConverter().formatPKCS7(certificates));
        return copy(certificates);
    }


    /**
     * Copy a certificate chain, so the internal array can not be changed from outside.
     *
     * @param certificateChain the certificate chain or null
     * @return the copy or null
     */
    private static X509Certificate[] copy(X509Certificate[] certificateChain) {
        if (certificateChain == null) {
            return null;
        }

        return certificateChain.clone();
    }


    /**
     * Write the public key file
     *
     * @param fileName the filename
     * @return the written public key
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public PublicKey writePublicKey(String fileName) throws GeneralSecurityException, IOException {
        PublicKey publicKey = keypair.getPublic();
        write(prepareFilename(fileName, ".pub"), KeyConverterFactory.getInstance().getConverter(publicKey).formatPublicKey(publicKey));
        return publicKey;
    }

    
    /**
     * Write the private key file.
     *
     * <p><b>WARNING: The private key is written unencrypted. Protect the output file appropriately.</b></p>
     *
     * @param fileName the filename
     * @return the written private key
     * @throws GeneralSecurityException In case if a export issue
     * @throws IOException In case of an I/O issue
     */
    public PrivateKey writePrivateKey(String fileName) throws GeneralSecurityException, IOException {
        PrivateKey privateKey = keypair.getPrivate();
        write(prepareFilename(fileName, ".pem"), KeyConverterFactory.getInstance().getConverter(privateKey).formatPrivateKey(privateKey));
        return privateKey;
    }

    
    /**
     * Write a file content
     *
     * @param inputFileName the filename
     * @param content the content
     * @throws IOException I/O exception in case of an error
     */
    private void write(String inputFileName, String content) throws IOException { // CHECKSTYLE IGNORE THIS LINE
        String fileName = inputFileName;
        Path path = new File(fileName).toPath();
        if (Files.isSymbolicLink(path)) {
            throw new IOException("Invalid file '" + fileName + "', a symbolic link is not allowed!");
        }

        // the content is written into a temporary file in the same directory, which replaces the target at the end:
        // an error while writing does not destroy an existing file. A temporary file is only accessible by the owner on
        // POSIX file systems, otherwise it is restricted before the content is written.
        Path target = path.toAbsolutePath();
        if (target.getParent() != null && !Files.isDirectory(target.getParent())) {
            Files.createDirectories(target.getParent());
        }
        Path tempFile = Files.createTempFile(target.getParent(), target.getFileName().toString(), ".tmp");
        boolean moved = false;
        try {
            if (!FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                restrictToOwner(tempFile);
            }

            try (FileChannel channel = FileChannel.open(tempFile, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(content.getBytes(Charset.defaultCharset()));
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
            }

            try {
                Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
        } finally {
            if (!moved) {
                Files.deleteIfExists(tempFile);
            }
        }
    }


    /**
     * Restrict the file permissions to owner-only on a non-POSIX file system (best effort). If an ACL file attribute view
     * is available (e.g. on Windows), the access control list is replaced by a single entry for the owner.
     *
     * @param path the file
     */
    private void restrictToOwner(Path path) {
        File file = path.toFile();
        file.setReadable(false, false);
        file.setReadable(true, true);
        file.setWritable(false, false);
        file.setWritable(true, true);

        AclFileAttributeView aclView = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (aclView == null) {
            return;
        }

        try {
            UserPrincipal owner = aclView.getOwner();
            AclEntry ownerEntry = AclEntry.newBuilder()
                                          .setType(AclEntryType.ALLOW)
                                          .setPrincipal(owner)
                                          .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                                          .build();
            aclView.setAcl(Collections.singletonList(ownerEntry));
        } catch (IOException | RuntimeException e) {
            // best effort: the file permissions are already restricted as far as possible
            LOG.warn("Could not restrict the access to the file [{}] to its owner: {}", path, e.getMessage());
        }
    }
    
    
    /**
     * @see java.lang.Object#hashCode()
     */
    @Override
    public int hashCode() {
        return 31 * Arrays.hashCode(certificates) + Objects.hash(getPublic(this), getPrivate(this));
    }


    /**
     * @see java.lang.Object#equals(java.lang.Object)
     */
    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }

        if (obj == null || getClass() != obj.getClass()) {
            return false;
        }

        CertificateStore other = (CertificateStore) obj;
        return Arrays.equals(certificates, other.certificates)
               && Objects.equals(getPublic(this), getPublic(other)) && Objects.equals(getPrivate(this), getPrivate(other));
    }


    /**
     * The text contains the names of the certificates, but no key.
     *
     * @see java.lang.Object#toString()
     */
    @Override
    public String toString() {
        StringBuilder result = new StringBuilder("CertificateStore [certificates=[");
        if (certificates != null) {
            for (int i = 0; i < certificates.length; i++) {
                if (i > 0) {
                    result.append(", ");
                }
                if (certificates[i] != null) {
                    result.append(certificates[i].getSubjectX500Principal().getName());
                }
            }
        }
        return result.append("]]").toString();
    }


    /**
     * Get the public key of a certificate store.
     *
     * @param store the certificate store
     * @return the public key or null
     */
    private static PublicKey getPublic(CertificateStore store) {
        if (store.keypair == null) {
            return null;
        }
        return store.keypair.getPublic();
    }


    /**
     * Get the private key of a certificate store.
     *
     * @param store the certificate store
     * @return the private key or null
     */
    private static PrivateKey getPrivate(CertificateStore store) {
        if (store.keypair == null) {
            return null;
        }
        return store.keypair.getPrivate();
    }


    /**
     * Prepare filename
     *
     * @param inputfileName the filename
     * @param ending the ending of the file
     * @return the prepared filename
     */
    private String prepareFilename(String inputfileName, String ending) {
        String fileName = inputfileName;

        if (!fileName.endsWith(ending)) {
            if (!fileName.endsWith(".") && !ending.startsWith(".")) {
                fileName += ".";
            }
            fileName += ending;
        }

        return fileName;
    }
}
