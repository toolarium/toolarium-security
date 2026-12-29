/*
 * CertificateConverter.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.certificate.impl;

import com.github.toolarium.common.util.FileUtil;
import com.github.toolarium.security.certificate.ICertificateConverter;
import com.github.toolarium.security.pki.util.PKIUtil;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;


/**
 * Implements the {@link ICertificateConverter}.
 * 
 * @author patrick
 */
public class CertificateConverter implements ICertificateConverter {
    
    /** the public key certificate start */
    public static final String PUBLIC_CERTIFICATE_START = "-----BEGIN CERTIFICATE-----";

    /** the public key certificate end */
    public static final String PUBLIC_CERTIFICATE_END = "-----END CERTIFICATE-----";
    private static final String NL = "\n";
    private static final Pattern SPACE_PATTERN = Pattern.compile(" ");
    private static final Pattern CERTIFICATE_PATTERN = Pattern.compile("\nCERTIFICATE");
    private static final Pattern WHITESPACE_PATTERN = Pattern.compile("\\s+");
    private static final String PKCS7 = "PKCS7";
    private static final Pattern PEM_HEADER_PATTERN = Pattern.compile("-----BEGIN\\s+(CERTIFICATE|" + PKCS7 + ")-----");
    private static final Pattern PEM_BLOCK_PATTERN = Pattern.compile(PEM_HEADER_PATTERN.pattern() + "([^-]*)-----END\\s+\\1-----");

    // also damaged or not supported markers, e.g. -----BEGIN TRUSTED CERTIFICATE----- (but no CERTIFICATE REQUEST)
    private static final String MARKER_LABEL = "\\s[A-Z0-9\\s]*(CERTIFICATE|" + PKCS7 + "|PKCS #7 SIGNED DATA|CMS)\\s?-";
    private static final Pattern BEGIN_MARKER_PATTERN = Pattern.compile("-BEGIN" + MARKER_LABEL, Pattern.CASE_INSENSITIVE);
    private static final Pattern END_MARKER_PATTERN = Pattern.compile("-END" + MARKER_LABEL, Pattern.CASE_INSENSITIVE);
    

    /**
     * Constructor for CertificateConverter
     */
    public CertificateConverter() {
        // NOP
    }


    /**
     * @see com.github.toolarium.security.certificate.ICertificateConverter#getX509Certificates(java.io.File)
     */
    @Override
    public X509Certificate[] getX509Certificates(File file) throws GeneralSecurityException, IOException {
        if (file == null) {
            return null;
        }
        
        return getX509Certificates(FileUtil.getInstance().readFileContent(file));
    }



    /**
     * @see com.github.toolarium.security.certificate.ICertificateConverter#getX509Certificates(java.lang.String)
     */
    @Override
    public X509Certificate[] getX509Certificates(String content) throws GeneralSecurityException {
        if (content == null || content.length() == 0) {
            return null;
        }

        if (PEM_HEADER_PATTERN.matcher(content).find()) {
            return readPemBlocks(content);
        }

        // replace all spaces with newline
        String data = CERTIFICATE_PATTERN.matcher(SPACE_PATTERN.matcher(content.trim()).replaceAll(NL)).replaceAll(" CERTIFICATE");
        String formatedCertificate = formatPKCS7(data);
        ArrayList<X509Certificate> certificates = new ArrayList<X509Certificate>();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        ByteArrayInputStream bais = new ByteArrayInputStream(formatedCertificate.getBytes());

        X509Certificate cert = null;
        while (bais.available() > 0) {
            cert = (X509Certificate) cf.generateCertificate(bais);
            certificates.add(cert);
            // logCertificate( Level.DEBUG, cert );
        }

        X509Certificate[] certs = new X509Certificate[certificates.size()];
        for (int i = 0; i < certs.length; i++) {
            certs[i] = certificates.get(i);
        }

        return certs;
    }


    /**
     * Read all certificate and PKCS#7 blocks of a PEM content. Text outside of the blocks and other blocks (e.g. keys) are ignored.
     *
     * @param content the PEM content
     * @return the certificates in the order of the content
     * @throws GeneralSecurityException in case of error
     * @throws CertificateException in case of an invalid or incomplete block
     */
    private X509Certificate[] readPemBlocks(String content) throws GeneralSecurityException {
        int numberOfExpectedBlocks = Math.max(count(BEGIN_MARKER_PATTERN, content), count(END_MARKER_PATTERN, content));

        int numberOfBlocks = 0;
        List<X509Certificate> certificates = new ArrayList<X509Certificate>();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Matcher blockMatcher = PEM_BLOCK_PATTERN.matcher(content);
        while (blockMatcher.find()) {
            numberOfBlocks++;
            ByteArrayInputStream in = new ByteArrayInputStream(decodeBase64(blockMatcher.group(2)));
            if (PKCS7.equals(blockMatcher.group(1))) {
                for (Certificate certificate : cf.generateCertificates(in)) {
                    certificates.add((X509Certificate) certificate);
                }
            } else {
                certificates.add((X509Certificate) cf.generateCertificate(in));
                if (in.available() > 0) {
                    throw new CertificateException("Unexpected data after the certificate!");
                }
            }
        }

        // an incomplete or not supported block must not be ignored, otherwise a certificate would be missing without notice
        if (numberOfBlocks != numberOfExpectedBlocks) {
            throw new CertificateException("Incomplete or not supported certificate: could read " + numberOfBlocks + " of " + numberOfExpectedBlocks + " certificate block(s)!");
        }

        if (certificates.isEmpty()) {
            throw new CertificateException("No certificate found!");
        }

        return certificates.toArray(new X509Certificate[0]);
    }


    /**
     * Count the matches of a pattern.
     *
     * @param pattern the pattern
     * @param content the content
     * @return the number of matches
     */
    private int count(Pattern pattern, String content) {
        int result = 0;
        Matcher matcher = pattern.matcher(content);
        while (matcher.find()) {
            result++;
        }
        return result;
    }


    /**
     * Decode the base64 content of a PEM block.
     *
     * @param base64 the base64 content, it can contain whitespaces
     * @return the decoded content
     * @throws CertificateException in case of an invalid encoding
     */
    private byte[] decodeBase64(String base64) throws CertificateException {
        try {
            return Base64.getDecoder().decode(WHITESPACE_PATTERN.matcher(base64).replaceAll(""));
        } catch (IllegalArgumentException e) {
            throw new CertificateException("Invalid base64 encoding: " + e.getMessage(), e);
        }
    }


    /**
     * @see com.github.toolarium.security.certificate.ICertificateConverter#combineCertificates(java.security.cert.X509Certificate[], java.security.cert.X509Certificate[])
     */
    @Override
    public X509Certificate[] combineCertificates(X509Certificate[] certs, X509Certificate[] caCerts) {
        X509Certificate[] combinedCerts = null;
        int len = 0;
        if (certs != null) {
            len += certs.length;
        }

        if (caCerts != null) {
            len += caCerts.length;
        }

        if (len > 0) {
            combinedCerts = new X509Certificate[len];
        } else {
            return null;
        }
        
        int offset = 0;
        if (certs != null) {
            for (int i = 0; i < certs.length; i++) {
                combinedCerts[offset++] = certs[i];
            }
        }

        if (caCerts != null) {
            for (int i = 0; i < caCerts.length; i++) {
                combinedCerts[offset++] = caCerts[i];
            }
        }

        return combinedCerts;
    }


    /**
     * @see com.github.toolarium.security.certificate.ICertificateConverter#formatPKCS7(java.lang.String)
     */
    @Override
    public String formatPKCS7(String rawCertificate) {
        if (rawCertificate == null) {
            return null;
        }

        return PKIUtil.getInstance().formatBuffer(rawCertificate, 64, PUBLIC_CERTIFICATE_START, PUBLIC_CERTIFICATE_END);
    }

    
    /**
     * @see com.github.toolarium.security.certificate.ICertificateConverter#formatPKCS7(java.security.cert.Certificate)
     */
    @Override
    public String formatPKCS7(Certificate certificate) throws CertificateEncodingException {
        if (certificate == null) {
            return null;
        }

        return formatPKCS7(new String(Base64.getEncoder().encode(certificate.getEncoded())));
    }


    /**
     * @see com.github.toolarium.security.certificate.ICertificateConverter#formatPKCS7(java.security.cert.X509Certificate[])
     */
    @Override
    public String formatPKCS7(X509Certificate[] certificateChain) throws CertificateEncodingException {
        if (certificateChain == null) {
            return null;
        }

        StringBuilder certificateChainContent = new StringBuilder();

        for (int i = 0; i < certificateChain.length; i++) {
            if (i > 0) {
                certificateChainContent.append(NL);
            }
            
            String cert = formatPKCS7(certificateChain[i]);
            if (cert != null) {
                certificateChainContent.append(cert);
            }
        }

        return certificateChainContent.toString();
    }
}
