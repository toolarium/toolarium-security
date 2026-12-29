/*
 * SSLContextFactory.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.ssl;

import com.github.toolarium.security.keystore.ISecurityManagerProvider;
import com.github.toolarium.security.ssl.impl.RestrictedSSLContext;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Defines the SSL context factory.
 *
 * <p>Use {@link #createSslContext(ISecurityManagerProvider, String...)} to restrict the
 * enabled cipher suites: the returned context applies them to every {@link SSLEngine} and socket
 * it creates. When no cipher suites are supplied the JVM defaults apply.</p>
 *
 * @author patrick
 */
public final class SSLContextFactory {
    /**
     * A curated allowlist of strong cipher suites for TLS 1.3 and TLS 1.2.
     *
     * <p>TLS 1.3 suites are listed first (preferred); the JVM negotiates 1.3 automatically
     * when both peers support it and falls back to 1.2 otherwise.
     * All TLS 1.2 suites provide forward secrecy (ECDHE/DHE) and authenticated encryption
     * (GCM). RC4, NULL, EXPORT, and CBC-based suites are intentionally excluded.</p>
     *
     * @deprecated the array can be modified by any code in the JVM, use {@link #getRecommendedCipherSuites()}
     *             which returns a copy
     */
    @Deprecated
    public static final String[] RECOMMENDED_CIPHER_SUITES = {
        // TLS 1.3
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        // TLS 1.2
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"
    };

    private static final String[] DEFAULT_RECOMMENDED_CIPHER_SUITES = RECOMMENDED_CIPHER_SUITES.clone();
    private static final Logger LOG = LoggerFactory.getLogger(SSLContextFactory.class);
    private static final String NO_SUPPORTED_CIPHER_SUITE = "Neither the given nor the recommended cipher suites are supported by the JVM: ";
    private static final Set<String> WARNED_CIPHER_SUITES = ConcurrentHashMap.newKeySet();
    private final SecureRandom secureRandom;

    /**
     * Private class, the only instance of the singelton which will be created by accessing the holder class.
     *
     * @author patrick
     */
    private static final class HOLDER {
        static final SSLContextFactory INSTANCE = new SSLContextFactory();
    }


    /**
     * Constructor
     */
    private SSLContextFactory() {
        secureRandom = new SecureRandom();
    }

    
    /**
     * Get the instance
     *
     * @return the instance
     */
    public static SSLContextFactory getInstance() {
        return HOLDER.INSTANCE;
    }


    /**
     * Get a curated allowlist of strong cipher suites for TLS 1.3 and TLS 1.2.
     *
     * <p>TLS 1.3 suites are listed first (preferred); the JVM negotiates 1.3 automatically
     * when both peers support it and falls back to 1.2 otherwise.
     * All TLS 1.2 suites provide forward secrecy (ECDHE/DHE) and authenticated encryption
     * (GCM). RC4, NULL, EXPORT, and CBC-based suites are intentionally excluded.</p>
     *
     * <p>Pass them to {@link #createSslContext(ISecurityManagerProvider, String...)}:</p>
     * <pre>
     *     SSLContextFactory factory = SSLContextFactory.getInstance();
     *     SSLContext ctx = factory.createSslContext(provider, factory.getRecommendedCipherSuites());
     * </pre>
     *
     * @return a copy of the recommended cipher suites
     */
    public String[] getRecommendedCipherSuites() {
        return DEFAULT_RECOMMENDED_CIPHER_SUITES.clone();
    }


    /**
     * Create an SSL context using the JVM default cipher suites.
     *
     * <p><strong>Note:</strong> JVM defaults may include weak cipher suites. For production
     * use, pass {@link #getRecommendedCipherSuites()} to
     * {@link #createSslContext(ISecurityManagerProvider, String...)}.</p>
     *
     * @param securityManagerProvider the security manager provider
     * @return the SSL context
     * @throws GeneralSecurityException if the security key access was not successful
     */
    public SSLContext createSslContext(ISecurityManagerProvider securityManagerProvider) throws GeneralSecurityException {
        return createSslContext(securityManagerProvider, (String[]) null);
    }


    /**
     * Create an SSL context.
     *
     * <p>When {@code allowedCipherSuites} is non-empty the supplied suites are validated
     * against those supported by the context. Unsupported suites are logged and ignored.
     * The returned context ({@link RestrictedSSLContext}) enables only the supported suites on every
     * {@link SSLEngine}, {@link javax.net.ssl.SSLSocket} and {@link javax.net.ssl.SSLServerSocket}
     * it creates and in its default {@link javax.net.ssl.SSLParameters}. If none of the suites is
     * supported, a warning is logged and the recommended suites ({@link #getRecommendedCipherSuites()}) are used.</p>
     *
     * @param securityManagerProvider the security manager provider
     * @param allowedCipherSuites the cipher suites to allow, or empty/null for JVM defaults
     * @return the SSL context
     * @throws GeneralSecurityException if the security key access was not successful or neither the given nor the recommended cipher suites are supported
     */
    public SSLContext createSslContext(ISecurityManagerProvider securityManagerProvider, String... allowedCipherSuites) throws GeneralSecurityException {
        if (securityManagerProvider == null) {
            throw new GeneralSecurityException("Invalid security manager provider (null)!");
        }

        // "TLS" lets the JVM negotiate TLS 1.3 (preferred) or TLS 1.2 as fallback.
        // TLS 1.0/1.1 are disabled by default in JDK 8u291+ and JDK 11+.
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(securityManagerProvider.getKeyManagers(), securityManagerProvider.getTrustManagers(), secureRandom);

        if (allowedCipherSuites != null && allowedCipherSuites.length > 0) {
            String[] cipherSuites = selectCipherSuites(sslContext.getSupportedSSLParameters().getCipherSuites(), allowedCipherSuites);
            if (cipherSuites.length == 0) {
                throw new GeneralSecurityException(NO_SUPPORTED_CIPHER_SUITE + Arrays.toString(allowedCipherSuites));
            }

            return new RestrictedSSLContext(sslContext, cipherSuites);
        }

        return sslContext;
    }


    /**
     * Apply the given cipher suites to an {@link SSLEngine}, restricting it to only those
     * suites that are both requested and supported. Unsupported suites are logged and skipped.
     * If {@code allowedCipherSuites} is empty the engine's enabled suites are left unchanged. If none of the suites
     * is supported, a warning is logged and the recommended suites ({@link #getRecommendedCipherSuites()}) are enabled.
     *
     * @param engine the SSL engine to configure
     * @param allowedCipherSuites the cipher suites to enable
     * @throws IllegalArgumentException if neither the given nor the recommended cipher suites are supported
     */
    public void applyCipherSuites(SSLEngine engine, String... allowedCipherSuites) {
        if (engine == null || allowedCipherSuites == null || allowedCipherSuites.length == 0) {
            return;
        }

        String[] enabled = selectCipherSuites(engine.getSupportedCipherSuites(), allowedCipherSuites);
        if (enabled.length == 0) {
            throw new IllegalArgumentException(NO_SUPPORTED_CIPHER_SUITE + Arrays.toString(allowedCipherSuites));
        }

        engine.setEnabledCipherSuites(enabled);
    }


    /**
     * Select the cipher suites to enable: the given ones which are supported. If there are none, the recommended ones are
     * used, because the JVM defaults would remove the restriction.
     *
     * @param supportedCipherSuites the supported cipher suites
     * @param allowedCipherSuites the given cipher suites
     * @return the cipher suites to enable or an empty array if the recommended ones are not supported either
     */
    private String[] selectCipherSuites(String[] supportedCipherSuites, String... allowedCipherSuites) {
        String[] result = filterSupportedCipherSuites(supportedCipherSuites, allowedCipherSuites);
        if (result.length == 0) {
            LOG.warn("None of the given cipher suites {} is supported by the JVM, the recommended cipher suites are used instead.", Arrays.toString(allowedCipherSuites));
            result = filterSupportedCipherSuites(supportedCipherSuites, getRecommendedCipherSuites());
        }
        return result;
    }


    /**
     * Filter the cipher suites which are supported. Unsupported suites are logged and skipped.
     *
     * @param supportedCipherSuites the supported cipher suites
     * @param allowedCipherSuites the cipher suites to filter
     * @return the supported cipher suites
     */
    private String[] filterSupportedCipherSuites(String[] supportedCipherSuites, String... allowedCipherSuites) {
        java.util.Set<String> supported = new java.util.HashSet<>(java.util.Arrays.asList(supportedCipherSuites));
        java.util.List<String> enabled = new java.util.ArrayList<>();
        for (String suite : allowedCipherSuites) {
            if (supported.contains(suite)) {
                enabled.add(suite);
            } else if (suite == null || WARNED_CIPHER_SUITES.add(suite)) {
                // only one warning per cipher suite and not for every connection
                LOG.warn("Cipher suite not supported by JVM, skipping: {}", suite);
            }
        }
        return enabled.toArray(new String[0]);
    }
}
