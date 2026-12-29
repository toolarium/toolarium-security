/*
 * KeyConverterFactory.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.pki;

import com.github.toolarium.security.certificate.ICertificateConverter;
import com.github.toolarium.security.certificate.impl.CertificateConverter;
import com.github.toolarium.security.pki.impl.DSAKeyConverter;
import com.github.toolarium.security.pki.impl.ECKeyConverter;
import com.github.toolarium.security.pki.impl.RSAKeyConverter;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Locale;


/**
 * The key converter factory
 * 
 * @author patrick
 */
public final class KeyConverterFactory {

    /**
     * Private class, the only instance of the singelton which will be created by accessing the holder class.
     *
     * @author patrick
     */
    private static final class HOLDER {
        static final KeyConverterFactory INSTANCE = new KeyConverterFactory();
    }

    
    /**
     * Constructor
     */
    private KeyConverterFactory() {
        // NOP
    }

    
    /**
     * Get the instance
     *
     * @return the instance
     */
    public static KeyConverterFactory getInstance() {
        return HOLDER.INSTANCE;
    }

    
    /**
     * Get the converter
     *
     * @param privateKey the private key
     * @return the converter or null if the key is null
     * @throws IllegalArgumentException if the key algorithm is not supported
     */
    public IKeyConverter getConverter(PrivateKey privateKey) {
        if (privateKey == null) {
            return null;
        }

        return getConverter(privateKey.getAlgorithm());
    }


    /**
     * Get the converter
     *
     * @param publicKey the public key
     * @return the converter or null if the key is null
     * @throws IllegalArgumentException if the key algorithm is not supported
     */
    public IKeyConverter getConverter(PublicKey publicKey) {
        if (publicKey == null) {
            return null;
        }
        
        return getConverter(publicKey.getAlgorithm());
    }
    

    /**
     * Get the certificate converter
     *
     * @return the certificate converter
     */
    public ICertificateConverter getConverter() {
        return new CertificateConverter();
    }

    
    /**
     * Get the converter byased on type / algorithm
     *
     * @param type the type
     * @return the converter
     * @throws IllegalArgumentException if the type is null
     */
    public IKeyConverter getConverter(Types type) {
        if (type == null) {
            throw new IllegalArgumentException("Unsupported key algorithm: null");
        }

        return getConverter(type.name());
    }

    
    /**
     * Get the converter byased on type / algorithm. The type is case-insensitive; ECDSA (e.g. the algorithm of
     * BouncyCastle EC keys) is the same as EC.
     *
     * @param type the type
     * @return the converter
     * @throws IllegalArgumentException if the key algorithm is not supported
     */
    public IKeyConverter getConverter(String type) {
        String normalizedType = null;
        if (type != null) {
            normalizedType = type.trim().toUpperCase(Locale.ROOT);
        }

        if ("DSA".equals(normalizedType)) {
            return new DSAKeyConverter();
        } else if ("EC".equals(normalizedType) || "ECDSA".equals(normalizedType)) {
            return new ECKeyConverter();
        } else if ("RSA".equals(normalizedType)) {
            return new RSAKeyConverter();
        }

        throw new IllegalArgumentException("Unsupported key algorithm: " + type);
    }
    
    
    /**
     * The supported key types
     */
    public enum Types {
        /** the RSA key type */
        RSA,
        /** the DSA key type */
        DSA,
        /** the EC key type */
        EC;
    }
}
