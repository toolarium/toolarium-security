/*
 * SecurityKeyAccessFactory.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.keystore;

import com.github.toolarium.common.security.ISecuredSecretValue;
import com.github.toolarium.common.security.SecureSecret;
import com.github.toolarium.common.security.SecuredValueFactory;
import com.github.toolarium.security.certificate.CertificateUtilFactory;
import com.github.toolarium.security.certificate.dto.CertificateStore;
import com.github.toolarium.security.keystore.dto.IKeyStoreConfiguration;
import com.github.toolarium.security.keystore.impl.SecurityManagerProviderImpl;
import com.github.toolarium.security.keystore.util.KeyStoreUtil;
import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import javax.net.ssl.KeyManager;
import javax.net.ssl.TrustManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Defines the security manager provider factory. The {@link ISecurityManagerProvider} contains the {@link KeyManager} and the {@link TrustManager}.
 *  
 * @author patrick
 */
public final class SecurityManagerProviderFactory {
    /** Default certificate store alias used by the no-arg convenience method. */
    public static final String DEFAULT_ALIAS = "toolarium";

    /** Default keystore password used by the no-arg convenience method (development/testing only). */
    public static final String DEFAULT_PASSWORD = "changit";

    private static final Logger LOG = LoggerFactory.getLogger(SecurityManagerProviderFactory.class);


    /**
     * Private class, the only instance of the singelton which will be created by accessing the holder class.
     *
     * @author patrick
     */
    private static final class HOLDER {
        static final SecurityManagerProviderFactory INSTANCE = new SecurityManagerProviderFactory();
    }
    
    
    /**
     * Constructor
     */
    private SecurityManagerProviderFactory() {
        // NOP
    }
    
    
    /**
     * Get the instance
     *
     * @return the instance
     */
    public static SecurityManagerProviderFactory getInstance() {
        return HOLDER.INSTANCE;
    }

    
    /**
     * Get the security manager provider with self-signed certificate and added to the trust store.
     *
     * <p><strong>WARNING: FOR DEVELOPMENT / TESTING ONLY.</strong>
     * This convenience overload uses the hardcoded alias {@code "toolarium"} and the well-known
     * default password {@code "changit"}. Do NOT use this in production; supply explicit credentials
     * via {@link #getSecurityManagerProvider(String, char[])} or another overload instead.</p>
     *
     * <p><strong>Note:</strong> every call creates a new RSA key pair (2048 bits) and a new self-signed
     * certificate, which takes some time. Create the provider once and reuse it.</p>
     *
     * @return the security manager provider
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider() throws GeneralSecurityException {
        return getSecurityManagerProvider(DEFAULT_ALIAS, DEFAULT_PASSWORD.toCharArray());
    }


    /**
     * Get the security manager provider with self-signed certificate and added to the trust store.
     *
     * @param certificateStoreAlias the certificate store alias
     * @param keyStorePassword the key store password; the array is zeroed, pass a copy if it is needed again
     * @return the security manager provider
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider(String certificateStoreAlias, char[] keyStorePassword)
            throws GeneralSecurityException {
        return getSecurityManagerProvider(null, null, keyStorePassword, certificateStoreAlias);
    }

    
    /**
     * Get the security manager provider with self-signed certificate and added to the trust store. If the key store file
     * already contains a key with the given alias, it is reused, also if its certificate is expired (a warning is logged,
     * and the expired certificate is not added to the trust store); delete the entry to get a new key. Otherwise a new key
     * and certificate are created and saved.
     *
     * @param keyStoreFile the key store file (PKCS12) or null. In case of null, a new key is created only in memory.
     * @param provider the provider or null
     * @param keyStorePassword the key store password; the array is zeroed, pass a copy if it is needed again
     * @param certificateStoreAlias the certificate store alias
     * @return the security manager provider
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider(String keyStoreFile, String provider, char[] keyStorePassword, String certificateStoreAlias)
            throws GeneralSecurityException {
        // wrap immediately so the char[] is zeroed and we use the ISecuredSecretValue for all subsequent operations
        return getSecurityManagerProvider(keyStoreFile, provider, createSecret(keyStorePassword), certificateStoreAlias);
    }


    /**
     * Get the security manager provider with self-signed certificate and added to the trust store.
     *
     * @param keyStoreFile the key store file or null
     * @param provider the provider or null
     * @param keyStorePassword the key store password
     * @param certificateStoreAlias the certificate store alias
     * @return the security manager provider
     * @throws GeneralSecurityException in case of error
     */
    private ISecurityManagerProvider getSecurityManagerProvider(String keyStoreFile, String provider, ISecuredSecretValue keyStorePassword, String certificateStoreAlias)
            throws GeneralSecurityException {
        try {
            KeyStore keyStore;
            if (keyStoreFile == null) {
                CertificateStore certificateStore = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(certificateStoreAlias);
                keyStore = certificateStore.toKeyStore(certificateStoreAlias, keyStorePassword);
            } else {
                keyStore = readOrCreateKeyStore(keyStoreFile, provider, keyStorePassword, certificateStoreAlias);
            }

            return getSecurityManagerProvider(keyStore, keyStorePassword, certificateStoreAlias);
        } catch (IOException e) {
            throw new GeneralSecurityException("Could not create certificate: " + e.getMessage(), e);
        }
    }


    /**
     * Get the key store file and added the certificate to the trust store. 
     * 
     * @param keyStoreFile the key store file
     * @param type the key store type
     * @param provider the provider or null
     * @param keyStorePassword the key store password; the array is zeroed, pass a copy if it is needed again
     * @param certificateStoreAlias the certificate store alias
     * @return the security manager provider
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider(String keyStoreFile, String type, String provider, char[] keyStorePassword, String certificateStoreAlias)
            throws GeneralSecurityException {
        // wrap immediately so the char[] is zeroed and the ISecuredSecretValue is used for all subsequent operations
        ISecuredSecretValue pwSecret = createSecret(keyStorePassword);
        try {
            final KeyStore keyStore = KeyStoreUtil.getInstance().readKeyStore(keyStoreFile, type, provider, pwSecret);
            return getSecurityManagerProvider(keyStore, pwSecret, certificateStoreAlias);
        } catch (IOException e) {
            throw new GeneralSecurityException("Could not read keystore: " + e.getMessage(), e);
        }
    }

    
    /**
     * Get the key store file and added the certificate to the trust store. 
     * 
     * @param keyStore the key store
     * @param keyStorePassword the key store password; the array is zeroed, pass a copy if it is needed again
     * @param certificateStoreAlias the certificate store alias
     * @return the security manager provider
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider(KeyStore keyStore, char[] keyStorePassword, String certificateStoreAlias)
            throws GeneralSecurityException {
        return getSecurityManagerProvider(keyStore, createSecret(keyStorePassword), certificateStoreAlias);
    }


    /**
     * Get the key store file and added the certificate to the trust store.
     *
     * @param keyStore the key store
     * @param keyStorePassword the key store password
     * @param certificateStoreAlias the certificate store alias
     * @return the security manager provider
     * @throws GeneralSecurityException in case of error
     */
    private ISecurityManagerProvider getSecurityManagerProvider(KeyStore keyStore, ISecuredSecretValue keyStorePassword, String certificateStoreAlias)
            throws GeneralSecurityException {
        try {
            if (keyStore == null) {
                throw new GeneralSecurityException("Invalid key store (null)!");
            }

            // get certificate
            Certificate certificate = null;
            if (certificateStoreAlias != null) {
                certificate = keyStore.getCertificate(certificateStoreAlias);
            }

            if (certificate == null) {
                throw new GeneralSecurityException("Could not find a certificate with the alias [" + certificateStoreAlias + "] in the key store!");
            }

            if (!(certificate instanceof X509Certificate)) {
                throw new GeneralSecurityException("The certificate with the alias [" + certificateStoreAlias + "] is not a X509 certificate (" + certificate.getType() + ")!");
            }

            X509Certificate selfSignedCertificate = (X509Certificate) certificate;

            // get trust manager and add the self-signed certificate
            final KeyStore trustKeyStore = KeyStoreUtil.getInstance().addCertificateToTrustKeystore(certificateStoreAlias, selfSignedCertificate);
            return new SecurityManagerProviderImpl(trustKeyStore, keyStore, keyStorePassword);
        } catch (IOException e) {
            throw new GeneralSecurityException("Could not create trust keystore: " + e.getMessage(), e);
        }
    }

    
    /**
     * Get the security manager provider
     *
     * @param trustKeyStore the trust key store
     * @param keyStore the key store
     * @param keyStorePassword the key store password
     * @return the security manager provider
     */
    public ISecurityManagerProvider getSecurityManagerProvider(KeyStore trustKeyStore, KeyStore keyStore, ISecuredSecretValue keyStorePassword) {
        return new SecurityManagerProviderImpl(trustKeyStore, keyStore, keyStorePassword);
    }

    
    /**
     * Get the security manager provider
     *
     * @param trustKeyStoreFile the trust key store file or null to use the default
     * @param keyStoreFile the key store file
     * @param keyStorePassword the password of both files; use {@link #getSecurityManagerProvider(IKeyStoreConfiguration, IKeyStoreConfiguration)} for different passwords.
     *        If the trust key store can not be read with it, it is used without integrity check and a warning is logged
     * @return the security manager provider
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider(File trustKeyStoreFile, File keyStoreFile, ISecuredSecretValue keyStorePassword)
            throws GeneralSecurityException, IOException {
        return getSecurityManagerProvider(trustKeyStoreFile, keyStoreFile, keyStorePassword, null); 
    }

    
    /**
     * Get the security manager provider
     *
     * @param trustKeyStoreFile the trust key store file or null to use the default
     * @param keyStoreFile the key store file
     * @param keyStorePassword the password of both files; use {@link #getSecurityManagerProvider(IKeyStoreConfiguration, IKeyStoreConfiguration)} for different passwords.
     *        If the trust key store can not be read with it, it is used without integrity check and a warning is logged
     * @param keyStoreType the key store type or null
     * @return the security manager provider
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider(File trustKeyStoreFile, File keyStoreFile, ISecuredSecretValue keyStorePassword, String keyStoreType)
            throws GeneralSecurityException, IOException {
        if (keyStoreFile == null) {
            throw new GeneralSecurityException("Invalid key store file (null)!");
        }

        KeyStore trustKeyStore = readTrustKeyStore(trustKeyStoreFile, keyStoreType, keyStorePassword);
        KeyStore keyStore = KeyStoreUtil.getInstance().readKeyStore(keyStoreFile.getPath(), keyStoreType, null, keyStorePassword);
        return new SecurityManagerProviderImpl(trustKeyStore, keyStore, keyStorePassword);
    }


    /**
     * Get the security manager provider
     *
     * @param trustKeyStoreConfiguration the trust key store configuration or null to use the default; its alias is not used, all its certificates are trusted
     * @param keyStoreConfiguration the key store configuration. If an alias is set, only its key is used; if there is no key with this alias, a warning is
     *        logged and all keys are used
     * @return the security manager provider
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     */
    public ISecurityManagerProvider getSecurityManagerProvider(IKeyStoreConfiguration trustKeyStoreConfiguration, IKeyStoreConfiguration keyStoreConfiguration)
            throws GeneralSecurityException, IOException {
        if (keyStoreConfiguration == null || keyStoreConfiguration.getKeyStoreFile() == null) {
            throw new GeneralSecurityException("Invalid key store configuration, the key store file is missing!");
        }

        KeyStore trustKeyStore = null; // default -> JAVA_HOME/jre/lib/security/cacerts
        if (trustKeyStoreConfiguration != null && trustKeyStoreConfiguration.getKeyStoreFile() != null) {
            trustKeyStore = KeyStoreUtil.getInstance().readKeyStore(trustKeyStoreConfiguration.getKeyStoreFile().getPath(),
                                                                    trustKeyStoreConfiguration.getKeyStoreType(), 
                                                                    trustKeyStoreConfiguration.getKeyStoreProvider(),
                                                                    trustKeyStoreConfiguration.getKeyStorePassword());  
        }
            
        KeyStore keyStore = KeyStoreUtil.getInstance().readKeyStore(keyStoreConfiguration.getKeyStoreFile().getPath(),
                                                                    keyStoreConfiguration.getKeyStoreType(),
                                                                    keyStoreConfiguration.getKeyStoreProvider(),
                                                                    keyStoreConfiguration.getKeyStorePassword());

        return new SecurityManagerProviderImpl(trustKeyStore, selectKey(keyStore, keyStoreConfiguration), keyStoreConfiguration.getKeyStorePassword());
    }


    /**
     * Get the key store with the key of the given alias: an existing key of the file is reused, otherwise a new key with
     * a self-signed certificate is created and saved. It is synchronized, so concurrent calls get the same key.
     *
     * @param keyStoreFile the key store file
     * @param provider the provider or null
     * @param keyStorePassword the key store password
     * @param certificateStoreAlias the certificate store alias
     * @return the key store
     * @throws IOException in case of a file read or write error
     * @throws GeneralSecurityException in case of error
     */
    private synchronized KeyStore readOrCreateKeyStore(String keyStoreFile, String provider, ISecuredSecretValue keyStorePassword, String certificateStoreAlias)
            throws GeneralSecurityException, IOException {
        if (certificateStoreAlias != null && new File(keyStoreFile).exists()) {
            KeyStore existingKeyStore;
            try {
                existingKeyStore = KeyStoreUtil.getInstance().readPKCS12KeyStore(keyStoreFile, provider, keyStorePassword);
            } catch (IOException e) {
                throw new IOException("Could not read existing keystore [" + keyStoreFile + "], it is not overwritten: " + e.getMessage(), e);
            }

            if (existingKeyStore.isKeyEntry(certificateStoreAlias)) {
                // only the requested key is used: the file can contain other keys, which must not be presented
                CertificateStore existing = KeyStoreUtil.getInstance().readPKCS12KeyPair(keyStoreFile, provider, certificateStoreAlias, keyStorePassword);
                checkExpiration(existing.getCertificates()[0], keyStoreFile, certificateStoreAlias);
                return existing.toKeyStore(certificateStoreAlias, keyStorePassword);
            }
        }

        CertificateStore certificateStore = CertificateUtilFactory.getInstance().getGenerator().createCreateCertificate(certificateStoreAlias);
        KeyStoreUtil.getInstance().writePKCS12KeyStore(keyStoreFile, provider, certificateStoreAlias, certificateStore.getKeyPair().getPrivate(), certificateStore.getCertificates(), keyStorePassword);
        return certificateStore.toKeyStore(certificateStoreAlias, keyStorePassword);
    }


    /**
     * Log a warning if the certificate of a reused key is expired.
     *
     * @param certificate the certificate
     * @param keyStoreFile the key store file
     * @param certificateStoreAlias the certificate store alias
     */
    private void checkExpiration(X509Certificate certificate, String keyStoreFile, String certificateStoreAlias) {
        Date notAfter = certificate.getNotAfter();
        if (notAfter.before(new Date())) {
            LOG.warn("The certificate with the alias [{}] in the key store [{}] is expired (not after {}). It is still used, but not added to the trust store, and clients can reject it; delete the entry to get a new key and certificate.",
                     certificateStoreAlias, keyStoreFile, notAfter);
        }
    }


    /**
     * Select the key of the configured alias. If the key store contains other private keys, a key store with only the
     * selected key is returned. If there is no private key with this alias, a warning is logged and all keys are used.
     *
     * @param keyStore the key store
     * @param configuration the key store configuration
     * @return the key store to use
     * @throws IOException in case of an I/O error
     * @throws GeneralSecurityException in case of error
     */
    private KeyStore selectKey(KeyStore keyStore, IKeyStoreConfiguration configuration) throws GeneralSecurityException, IOException {
        String alias = configuration.getKeyStoreAlias();
        if (alias == null) {
            return keyStore;
        }

        if (!keyStore.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
            LOG.warn("There is no private key with the alias [{}] in the key store [{}], all its keys are used.", alias, configuration.getKeyStoreFile());
            return keyStore;
        }

        int numberOfKeys = 0;
        for (String name : Collections.list(keyStore.aliases())) {
            if (keyStore.entryInstanceOf(name, KeyStore.PrivateKeyEntry.class)) {
                numberOfKeys++;
            }
        }

        if (numberOfKeys == 1) {
            return keyStore;
        }

        ISecuredSecretValue password = configuration.getKeyStorePassword();
        return KeyStoreUtil.getInstance().createPKCS12KeyStore(null, alias, getPrivateKey(keyStore, alias, password), keyStore.getCertificateChain(alias), password);
    }


    /**
     * Get a private key of a key store
     *
     * @param keyStore the key store
     * @param alias the alias
     * @param password the password or null
     * @return the private key
     * @throws GeneralSecurityException in case of error or if the password is destroyed
     */
    private PrivateKey getPrivateKey(KeyStore keyStore, String alias, ISecuredSecretValue password) throws GeneralSecurityException {
        if (password == null) {
            return (PrivateKey) keyStore.getKey(alias, null);
        }

        SecureSecret secret = password.getValue();
        if (secret == null || secret.isDestroyed()) {
            throw new GeneralSecurityException("The password is destroyed!");
        }

        try {
            return secret.useChars(chars -> {
                try {
                    return (PrivateKey) keyStore.getKey(alias, chars);
                } catch (GeneralSecurityException e) {
                    throw new IllegalArgumentException(e);
                }
            });
        } catch (IllegalArgumentException e) {
            if (e.getCause() instanceof GeneralSecurityException) {
                throw (GeneralSecurityException) e.getCause();
            }
            throw e;
        }
    }


    /**
     * Read the trust key store. If a password is given, it is used to read and verify the integrity of the trust key store.
     * If the trust key store can not be read with the password (it has another password or was changed), it is read without
     * integrity check and a warning is logged.
     *
     * @param trustKeyStoreFile the trust key store file or null to use the default
     * @param keyStoreType the key store type or null
     * @param password the password or null
     * @return the trust key store or null to use the default
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     */
    private KeyStore readTrustKeyStore(File trustKeyStoreFile, String keyStoreType, ISecuredSecretValue password) throws GeneralSecurityException, IOException {
        if (trustKeyStoreFile == null) {
            // default -> JAVA_HOME/jre/lib/security/cacerts
            return null;
        }

        String error = null;
        if (password != null) {
            try {
                return KeyStoreUtil.getInstance().readKeyStore(trustKeyStoreFile.getPath(), keyStoreType, null, password);
            } catch (IOException e) {
                error = e.getMessage();
            }
        }

        KeyStore trustKeyStore = KeyStoreUtil.getInstance().readKeyStore(trustKeyStoreFile.getPath(), keyStoreType, null, null);
        if (error != null) {
            LOG.warn("Could not read the trust key store [{}] with the password: it has another password or was changed. It is used without integrity check and contains {} readable certificate(s): {}",
                     trustKeyStoreFile, trustKeyStore.size(), error);
        }
        return trustKeyStore;
    }


    /**
     * Create a secret of a password. The given char array is zeroed.
     *
     * @param password the password or null
     * @return the secret or null if no password is given
     */
    private ISecuredSecretValue createSecret(char[] password) {
        if (password == null) {
            return null;
        }
        return SecuredValueFactory.getInstance().createSecret(password, "...");
    }
}
