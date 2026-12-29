/*
 * CertificateVerifier.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.certificate.impl;

import com.github.toolarium.security.certificate.ICertificateVerifier;
import com.github.toolarium.security.pki.util.PKIUtil;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Implements the {@link ICertificateVerifier}
 *
 * <p><strong>WARNING:</strong> Certificate revocation checking (CRL/OCSP) is <em>disabled</em>
 * by default. A revoked certificate will pass validation unless revocation is explicitly
 * enabled via {@link #setRevocationEnabled(boolean)}. Enable it in production for any
 * certificate chain issued by a CA that publishes CRLs or supports OCSP.</p>
 *
 * @author patrick
 */
public class CertificateVerifier implements ICertificateVerifier {
    private static final Logger LOG = LoggerFactory.getLogger(CertificateVerifier.class);
    private static final int KEY_USAGE_KEY_CERT_SIGN = 5;
    private static final String NAME_CONSTRAINTS_OID = "2.5.29.30";
    private volatile boolean revocationEnabled;
    private volatile boolean revocationStrict;
    private volatile boolean strictChainValidation;
    private volatile Set<X509Certificate> trustedCertificates;
    private final AtomicBoolean missingTrustedCertificatesWarningLogged;


    /**
     * Constructor for CertificateVerifier.
     *
     * <p><strong>WARNING:</strong> Revocation checking is disabled by default.
     * Call {@link #setRevocationEnabled(boolean) setRevocationEnabled(true)} to enable
     * CRL/OCSP checking in production environments.</p>
     */
    public CertificateVerifier() {
        this.revocationEnabled = false;
        this.strictChainValidation = true;
        this.trustedCertificates = null;
        this.missingTrustedCertificatesWarningLogged = new AtomicBoolean(false);
    }


    /**
     * Set the trusted (root) certificates. If set, the root certificate of a verified chain (the last certificate)
     * must be one of them, otherwise the chain is rejected. If not set (default), the root certificate is only
     * verified with its own signature, which any self-signed certificate passes.
     *
     * @param trustedCertificates the trusted certificates, null to remove the trust list (an empty collection trusts nothing)
     */
    public void setTrustedCertificates(Collection<X509Certificate> trustedCertificates) {
        if (trustedCertificates == null) {
            this.trustedCertificates = null;
        } else {
            this.trustedCertificates = Collections.unmodifiableSet(new HashSet<>(trustedCertificates));
        }
    }


    /**
     * Set the trusted (root) certificates from all entries of the given key store: the trusted certificates and also the own
     * certificate of every private key entry (without its chain),
     * see {@link #setTrustedCertificates(Collection)}.
     *
     * @param trustKeyStore the key store with the trusted certificates, null to remove the trust list
     * @throws KeyStoreException if the key store can not be read
     */
    public void setTrustedCertificates(KeyStore trustKeyStore) throws KeyStoreException {
        if (trustKeyStore == null) {
            setTrustedCertificates((Collection<X509Certificate>) null);
            return;
        }

        List<X509Certificate> certificates = new ArrayList<>();
        for (String alias : Collections.list(trustKeyStore.aliases())) {
            Certificate certificate = trustKeyStore.getCertificate(alias);
            if (certificate instanceof X509Certificate) {
                certificates.add((X509Certificate) certificate);
            }
        }
        setTrustedCertificates(certificates);
    }


    /**
     * Get the trusted (root) certificates.
     *
     * @return the trusted certificates or null if no trust list is set
     */
    public Set<X509Certificate> getTrustedCertificates() {
        return trustedCertificates;
    }


    /**
     * Enable or disable certificate revocation checking (CRL/OCSP).
     * When enabled, the JDK's PKIX CertPathValidator is used to check revocation status
     * based on CRL Distribution Points and Authority Information Access extensions in the certificates.
     *
     * <p>Revocation checking is disabled by default for backward compatibility.
     * Self-signed certificates typically have no CRL endpoints, so enabling this
     * is only useful for certificates issued by a CA that publishes CRLs or supports OCSP.</p>
     *
     * <p>The check calls the servers of the CA and blocks the caller until they answer or the timeout is reached. The JDK
     * defines the timeouts with the system properties <code>com.sun.security.ocsp.timeout</code> and
     * <code>com.sun.security.crl.timeout</code>. It validates the chain with the PKIX rules, e.g. the validity dates, also
     * if the strict chain validation is disabled.</p>
     *
     * @param revocationEnabled true to enable revocation checking
     */
    public void setRevocationEnabled(boolean revocationEnabled) {
        this.revocationEnabled = revocationEnabled;
    }


    /**
     * Check if revocation checking is enabled.
     *
     * @return true if revocation checking is enabled
     */
    public boolean isRevocationEnabled() {
        return revocationEnabled;
    }


    /**
     * Enable or disable the strict revocation mode. It is only used if revocation checking is enabled.
     *
     * <p>A revoked certificate is always rejected. The strict mode decides what happens if the revocation status
     * can not be determined (no OCSP responder / CRL distribution point, or not reachable): by default (false) the
     * certificate is accepted and a warning is logged; in strict mode (true) the certificate is rejected. The status of a
     * root certificate, also of a single self-signed certificate, is not checked in both modes.</p>
     *
     * @param revocationStrict true to reject certificates with an unknown revocation status
     */
    public void setRevocationStrict(boolean revocationStrict) {
        this.revocationStrict = revocationStrict;
    }


    /**
     * Check if the strict revocation mode is enabled.
     *
     * @return true if certificates with an unknown revocation status are rejected
     */
    public boolean isRevocationStrict() {
        return revocationStrict;
    }


    /**
     * Enable or disable the strict chain validation, enabled by default. Besides the signatures it verifies the
     * validity dates of every certificate in the chain and that every issuer is a CA (basic constraints) which is
     * allowed to sign certificates (key usage <code>keyCertSign</code>, if the key usage extension is present).
     * At the end the signature algorithms and key lengths are checked with the rules of the java installation (security
     * property <code>jdk.certpath.disabledAlgorithms</code>); the exception contains all weak certificates.
     * Policy constraints are not enforced as long as the revocation checking is disabled.
     *
     * @param strictChainValidation false to verify the signatures only (behaviour of version 1.1.8 and older); if revocation
     *        checking is enabled, it still validates the chain with the PKIX rules
     */
    public void setStrictChainValidation(boolean strictChainValidation) {
        this.strictChainValidation = strictChainValidation;
    }


    /**
     * Check if the strict chain validation is enabled.
     *
     * @return true if the validity dates, basic constraints, key usage, signature algorithms and key lengths are verified
     */
    public boolean isStrictChainValidation() {
        return strictChainValidation;
    }


    /**
     * @see com.github.toolarium.security.certificate.ICertificateVerifier#verifyCertificateChain(java.util.function.Consumer, java.security.cert.X509Certificate[])
     */
    @Override
    public void verifyCertificateChain(Consumer<String> consumer, X509Certificate[] certs) throws GeneralSecurityException {
        // read the configuration once, so a concurrent change does not affect a running verification
        final boolean isStrictChainValidation = strictChainValidation;
        final boolean isRevocationEnabled = revocationEnabled;
        final boolean isRevocationStrict = revocationStrict;
        final Set<X509Certificate> trusted = trustedCertificates;

        // nothing can be verified: without an exception the caller would take it as a valid chain
        if (certs == null || certs.length == 0) {
            throw new CertificateException("Certificate chain is empty!");
        }

        for (int i = 0; i < certs.length; i++) {
            if (certs[i] == null) {
                throw new CertificateException("Certificate chain contains an invalid certificate (null) at position " + i + "!");
            }
        }

        int anz = certs.length;
        if (consumer != null) {
            PKIUtil.getInstance().processCertificate(consumer, "Verify certificate chain: " + anz + " certificate(s)...", certs);
        }

        verifyCertificate(consumer, certs[anz - 1], null);
        for (int i = anz - 1; i > 0; i--) {
            if (!certs[i - 1].getIssuerX500Principal().equals(certs[i].getSubjectX500Principal())) {
                throw new CertificateException("Issuer '" + certs[i - 1].getIssuerX500Principal().getName() + "' of certificate '" + certs[i - 1].getSubjectX500Principal().getName()
                                               + "' does not match the subject '" + certs[i].getSubjectX500Principal().getName() + "' of the next certificate in the chain!");
            }
            verifyCertificate(consumer, certs[i - 1], certs[i]);
        }

        verifyTrustedRoot(trusted, certs[anz - 1]);

        if (isStrictChainValidation) {
            verifyChainConstraints(certs);
            verifyAlgorithms(consumer, certs);
        }

        if (isRevocationEnabled) {
            // at the end: it can block, so a chain which is rejected by the local checks causes no network access
            verifyRevocation(consumer, certs, isRevocationStrict);
        }

        if (LOG.isDebugEnabled()) {
            LOG.debug("Certificate chain checked successful!");
        }
    }


    /**
     * @see com.github.toolarium.security.certificate.ICertificateVerifier#verifyCertificate(java.util.function.Consumer, java.security.cert.X509Certificate, java.security.cert.X509Certificate)
     */
    @Override
    public void verifyCertificate(Consumer<String> consumer, X509Certificate userCert, X509Certificate caCert) throws GeneralSecurityException {
        if (userCert == null) {
            throw new CertificateException("Invalid certificate (null)!");
        }

        if (caCert != null) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Verify certificate: '{}'", userCert.getSubjectX500Principal().getName());
            }
            userCert.verify(caCert.getPublicKey());

            if (LOG.isDebugEnabled()) {
                LOG.debug("Successfully verified CA certificate with public key.");
            }
            if (consumer != null) {
                PKIUtil.getInstance().processPublicKeyInfo(consumer, null, caCert.getPublicKey());
            }
        } else {
            // self-signed root: verify signature with own public key.
            // WARNING: this only proves the certificate is self-consistent; it does NOT verify
            // that the root is present in a trusted anchor store. Any arbitrary self-signed
            // certificate will pass this check. For full trust-anchor validation, callers must
            // perform an additional check against a trusted KeyStore.
            if (LOG.isDebugEnabled()) {
                LOG.debug("Verify self-signed root certificate: '{}'", userCert.getSubjectX500Principal().getName());
            }
            userCert.verify(userCert.getPublicKey());
        }
    }


    /**
     * @see com.github.toolarium.security.certificate.ICertificateVerifier#verifyCertificate(java.util.function.Consumer, java.security.cert.X509Certificate)
     */
    @Override
    public void verifyCertificate(Consumer<String> consumer, X509Certificate userCertificate) throws GeneralSecurityException {
        if (userCertificate == null) {
            throw new GeneralSecurityException("Invalid certificate (null)!");
        }

        if (LOG.isDebugEnabled()) {
            LOG.debug("Verify certificate: '{}'", userCertificate.getSubjectX500Principal().getName());
        }
        userCertificate.verify(userCertificate.getPublicKey());

        if (LOG.isDebugEnabled()) {
            LOG.debug("Successfully verified CA certificate with its own public key.");
        }
        if (consumer != null) {
            PKIUtil.getInstance().processPublicKeyInfo(consumer, null, userCertificate.getPublicKey());
        }
    }


    /**
     * Verify that the root certificate is one of the trusted certificates, if a trust list is set.
     *
     * @param trusted the trusted certificates or null if no trust list is set
     * @param rootCertificate the root certificate (the last certificate of the chain)
     * @throws CertificateException if a trust list is set and the root certificate is not part of it
     */
    private void verifyTrustedRoot(Set<X509Certificate> trusted, X509Certificate rootCertificate) throws CertificateException {
        if (trusted == null) {
            if (LOG.isDebugEnabled() && missingTrustedCertificatesWarningLogged.compareAndSet(false, true)) {
                LOG.debug("No trusted certificates configured, the root certificate is only verified with its own signature! Use setTrustedCertificates() to enable it.");
            }
            return;
        }

        if (!trusted.contains(rootCertificate)) {
            throw new CertificateException("Root certificate '" + rootCertificate.getSubjectX500Principal().getName() + "' is not trusted!");
        }
    }


    /**
     * Verify the validity dates of all certificates and that every issuer is a CA which is allowed to sign certificates.
     * The path length constraint of every issuer is verified, and certificates with an unsupported critical extension or
     * an issuer with name constraints (critical or not, they are not enforced here) are rejected. A self-signed root of version 1 (no extensions) is accepted as issuer, as the JDK PKIX validation does for trust anchors.
     *
     * @param certs the certificate chain, the leaf first and the root last
     * @throws CertificateExpiredException if a certificate is expired
     * @throws CertificateNotYetValidException if a certificate is not yet valid
     * @throws CertificateException if an issuer is not a CA or not allowed to sign certificates
     */
    private void verifyChainConstraints(X509Certificate[] certs) throws CertificateException {
        for (int i = 0; i < certs.length; i++) {
            X509Certificate cert = certs[i];
            String subject = cert.getSubjectX500Principal().getName();
            try {
                cert.checkValidity();
            } catch (CertificateExpiredException e) {
                throw new CertificateExpiredException("Certificate '" + subject + "' is expired (not after " + cert.getNotAfter() + ")!");
            } catch (CertificateNotYetValidException e) {
                throw new CertificateNotYetValidException("Certificate '" + subject + "' is not yet valid (not before " + cert.getNotBefore() + ")!");
            }

            if (cert.hasUnsupportedCriticalExtension()) {
                throw new CertificateException("Certificate '" + subject + "' contains an unsupported critical extension!");
            }

            if (i == 0) {
                // the leaf is no issuer
                continue;
            }

            boolean isV1Root = i == certs.length - 1 && cert.getVersion() == 1;
            int basicConstraints = cert.getBasicConstraints();
            if (!isV1Root && basicConstraints < 0) {
                throw new CertificateException("Issuer certificate '" + subject + "' is not a CA (basic constraints)!");
            }

            if (basicConstraints >= 0) {
                // the number of intermediate CA certificates below this issuer (without the leaf and self-issued certificates)
                int intermediateCount = countNonSelfIssuedIntermediates(certs, i);
                if (intermediateCount > basicConstraints) {
                    throw new CertificateException("Issuer certificate '" + subject + "' exceeds its path length constraint (" + basicConstraints + ")!");
                }
            }

            if (cert.getExtensionValue(NAME_CONSTRAINTS_OID) != null) {
                // name constraints (critical or not) are not enforced: fail closed
                throw new CertificateException("Issuer certificate '" + subject + "' contains name constraints, which are not supported!");
            }

            boolean[] keyUsage = cert.getKeyUsage();
            if (keyUsage != null && (keyUsage.length <= KEY_USAGE_KEY_CERT_SIGN || !keyUsage[KEY_USAGE_KEY_CERT_SIGN])) {
                throw new CertificateException("Issuer certificate '" + subject + "' is not allowed to sign certificates (key usage)!");
            }
        }

        if (LOG.isDebugEnabled()) {
            LOG.debug("Certificate chain validity dates, basic constraints and key usage checked successful.");
        }
    }


    /**
     * Count the intermediate CA certificates between the leaf and the issuer at the given position, which are not self-issued.
     *
     * @param certs the certificate chain, the leaf first and the root last
     * @param issuerIndex the position of the issuer in the chain
     * @return the number of not self-issued intermediate certificates below the issuer
     */
    private int countNonSelfIssuedIntermediates(X509Certificate[] certs, int issuerIndex) {
        int count = 0;
        for (int j = 1; j < issuerIndex; j++) {
            if (!certs[j].getSubjectX500Principal().equals(certs[j].getIssuerX500Principal())) {
                count++;
            }
        }
        return count;
    }


    /**
     * Verify the signature algorithms and keys of the chain with the rules of the java installation (security property
     * <code>jdk.certpath.disabledAlgorithms</code>). Every certificate is checked on its own against its issuer, so all
     * weak certificates are reported. The signature of the root in a chain with several certificates is not checked, because
     * it does not protect anything; its key is checked as issuer key.
     * If the algorithms of a certificate can not be checked for another reason, it is accepted and the consumer is informed.
     *
     * @param consumer the consumer or null
     * @param certs the certificate chain, the leaf first and the root last
     * @throws CertificateException if a signature algorithm or a key is not allowed
     * @throws GeneralSecurityException if the check could not be executed
     */
    private void verifyAlgorithms(Consumer<String> consumer, X509Certificate[] certs) throws GeneralSecurityException {
        CertPathValidator validator = createAlgorithmValidator();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<String> weakCertificates = new ArrayList<>();
        for (int i = 0; i < Math.max(1, certs.length - 1); i++) {
            X509Certificate issuer = certs[Math.min(i + 1, certs.length - 1)];
            // name and key instead of the certificate: otherwise the issuer is not found if the key identifiers do not match
            TrustAnchor trustAnchor = new TrustAnchor(issuer.getSubjectX500Principal(), issuer.getPublicKey(), null);
            try {
                validator.validate(cf.generateCertPath(Collections.singletonList(certs[i])), createRevocationParameters(trustAnchor, null));
            } catch (CertPathValidatorException e) {
                if (e.getReason() == CertPathValidatorException.BasicReason.ALGORITHM_CONSTRAINED) {
                    String info = "'" + certs[i].getSubjectX500Principal().getName() + "' (signature " + certs[i].getSigAlgName() + ", key " + getKeyInfo(certs[i].getPublicKey())
                                  + ", issuer key " + getKeyInfo(issuer.getPublicKey()) + ")";
                    weakCertificates.add(info);
                    if (consumer != null) {
                        consumer.accept("Weak signature algorithm or key: " + info);
                    }
                } else {
                    // everything else is not part of this check, the certificate is accepted
                    String message = "Could not check the algorithms of the certificate '" + certs[i].getSubjectX500Principal().getName() + "': " + e.getMessage();
                    if (LOG.isDebugEnabled()) {
                        LOG.debug(message);
                    }
                    if (consumer != null) {
                        consumer.accept(message);
                    }
                }
            }
        }

        if (!weakCertificates.isEmpty()) {
            throw new CertificateException("Certificate chain contains weak signature algorithms or keys: " + String.join(", ", weakCertificates) + "!");
        }
    }


    /**
     * Create the validator to check the algorithms. The validator of the java installation is preferred: other providers,
     * e.g. BouncyCastle, do not apply the security property <code>jdk.certpath.disabledAlgorithms</code>.
     *
     * @return the validator
     * @throws GeneralSecurityException in case of error
     */
    private CertPathValidator createAlgorithmValidator() throws GeneralSecurityException {
        Provider provider = Security.getProvider("SUN");
        if (provider != null && provider.getService("CertPathValidator", "PKIX") != null) {
            return CertPathValidator.getInstance("PKIX", provider);
        }
        return CertPathValidator.getInstance("PKIX");
    }


    /**
     * Get the algorithm and the length of a public key.
     *
     * @param publicKey the public key
     * @return the algorithm and, if known, the length in bits
     */
    private String getKeyInfo(PublicKey publicKey) {
        int length = 0;
        if (publicKey instanceof RSAKey) {
            length = ((RSAKey) publicKey).getModulus().bitLength();
        } else if (publicKey instanceof DSAKey && ((DSAKey) publicKey).getParams() != null) {
            length = ((DSAKey) publicKey).getParams().getP().bitLength();
        } else if (publicKey instanceof ECKey && ((ECKey) publicKey).getParams() != null) {
            length = ((ECKey) publicKey).getParams().getOrder().bitLength();
        }

        if (length > 0) {
            return publicKey.getAlgorithm() + " " + length + " bits";
        }
        return publicKey.getAlgorithm();
    }


    /**
     * Verify revocation status of the certificate chain using the JDK's PKIX CertPathValidator.
     * The root certificate (last in chain) is used as the trust anchor.
     *
     * @param consumer the consumer for log output
     * @param certs the certificate chain
     * @param isRevocationStrict true to reject certificates with an unknown revocation status
     * @throws GeneralSecurityException if revocation check fails
     */
    private void verifyRevocation(Consumer<String> consumer, X509Certificate[] certs, boolean isRevocationStrict) throws GeneralSecurityException {
        if (certs.length < 1) {
            return;
        }

        if (LOG.isDebugEnabled()) {
            LOG.debug("Checking certificate revocation status...");
        }

        // the root (last cert) is the trust anchor
        X509Certificate rootCert = certs[certs.length - 1];
        TrustAnchor trustAnchor = new TrustAnchor(rootCert, null);

        // build cert path from the chain (excluding the root)
        int pathLength = certs.length - 1;
        if (pathLength < 1) {
            // single self-signed cert: no revocation path to validate
            if (LOG.isDebugEnabled()) {
                LOG.debug("Single self-signed certificate, skipping revocation check.");
            }
            return;
        }

        CertPathValidator validator = CertPathValidator.getInstance("PKIX");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        CertPath certPath = cf.generateCertPath(Arrays.asList(Arrays.copyOf(certs, pathLength)));

        // PREFER_CRLS: check the CRL Distribution Points first, fallback to OCSP (Authority Information Access).
        // A revoked certificate always fails. If the status can not be determined (no OCSP / CRL endpoint or not
        // reachable), the certificate is accepted with a warning (soft fail), or rejected in strict mode.
        if (isRevocationStrict) {
            PKIXRevocationChecker revocationChecker = (PKIXRevocationChecker) validator.getRevocationChecker();
            revocationChecker.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS));
            validator.validate(certPath, createRevocationParameters(trustAnchor, revocationChecker));
        } else {
            // validate the path without revocation first: such errors must not be accepted as unknown revocation status
            validator.validate(certPath, createRevocationParameters(trustAnchor, null));

            // The validation of the whole path ends at the first certificate with an unknown status, so a revoked certificate
            // below it would not be detected. In this case every certificate is also checked on its own against its issuer.
            boolean isStatusKnown = verifySoftFailRevocation(validator, certPath, trustAnchor);
            if (!isStatusKnown && pathLength > 1) {
                isStatusKnown = true;
                for (int i = pathLength - 1; i >= 0; i--) {
                    CertPath singlePath = cf.generateCertPath(Collections.singletonList(certs[i]));
                    if (!verifySoftFailRevocation(validator, singlePath, new TrustAnchor(certs[i + 1], null))) {
                        isStatusKnown = false;
                    }
                }

                if (!isStatusKnown) {
                    // the CRL of the leaf can be signed by the root (indirect CRL): this is only verifiable with the whole path
                    verifySoftFailRevocation(validator, certPath, trustAnchor, PKIXRevocationChecker.Option.ONLY_END_ENTITY);
                }
            }

            if (!isStatusKnown) {
                if (consumer != null) {
                    consumer.accept("Certificate revocation status could not be determined.");
                }
                return;
            }
        }

        if (LOG.isDebugEnabled()) {
            LOG.debug("Certificate revocation check passed.");
        }
        if (consumer != null) {
            consumer.accept("Certificate revocation check passed.");
        }
    }


    /**
     * Verify the revocation status of a path in the default (not strict) mode: only a revoked certificate is rejected.
     *
     * @param validator the PKIX validator
     * @param certPath the path to check
     * @param trustAnchor the issuer of the path
     * @param additionalOptions the additional options of the revocation checker
     * @return true if the revocation status is known, false if it could not be determined
     * @throws GeneralSecurityException if the certificate is revoked
     */
    private boolean verifySoftFailRevocation(CertPathValidator validator, CertPath certPath, TrustAnchor trustAnchor, PKIXRevocationChecker.Option... additionalOptions) throws GeneralSecurityException {
        PKIXRevocationChecker revocationChecker = (PKIXRevocationChecker) validator.getRevocationChecker();
        EnumSet<PKIXRevocationChecker.Option> options = EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS, PKIXRevocationChecker.Option.SOFT_FAIL);
        options.addAll(Arrays.asList(additionalOptions));
        revocationChecker.setOptions(options);

        try {
            validator.validate(certPath, createRevocationParameters(trustAnchor, revocationChecker));
        } catch (CertPathValidatorException e) {
            // the JDK soft fail only covers network errors; a certificate without any OCSP / CRL endpoint fails with
            // an unspecific reason. In the default (not strict) mode only a revoked certificate is rejected.
            if (e.getReason() == CertPathValidatorException.BasicReason.REVOKED) {
                throw e;
            }

            LOG.warn("Certificate revocation status could not be determined, certificate accepted: {}", e.getMessage());
            return false;
        }

        List<CertPathValidatorException> softFailExceptions = revocationChecker.getSoftFailExceptions();
        if (softFailExceptions == null || softFailExceptions.isEmpty()) {
            return true;
        }

        for (CertPathValidatorException e : softFailExceptions) {
            LOG.warn("Certificate revocation status could not be determined, certificate accepted (soft fail): {}", e.getMessage());
        }
        return false;
    }


    /**
     * Create the parameters of a path validation.
     *
     * @param trustAnchor the trust anchor
     * @param revocationChecker the revocation checker or null to validate the path without revocation
     * @return the parameters
     * @throws GeneralSecurityException in case of invalid parameters
     */
    private PKIXParameters createRevocationParameters(TrustAnchor trustAnchor, PKIXRevocationChecker revocationChecker) throws GeneralSecurityException {
        PKIXParameters params = new PKIXParameters(Collections.singleton(trustAnchor));
        // disable the old built-in revocation mechanism (which requires a JVM-wide System.setProperty);
        // revocation is handled by the explicitly added PKIXRevocationChecker instead.
        params.setRevocationEnabled(false);
        if (revocationChecker != null) {
            params.addCertPathChecker(revocationChecker);
        }
        return params;
    }
}
