/*
 * ECKeyConverter.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.pki.impl;

import com.github.toolarium.security.pki.IKeyConverter;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;


/**
 * Implements the EC {@link IKeyConverter}.
 * 
 * @author patrick
 */
public class ECKeyConverter extends AbstractKeyConverter {
    /** the public EC key start */
    public static final String PUBLIC_EC_KEY_START = "-----BEGIN EC PUBLIC KEY-----";

    /** the public EC key end */
    public static final String PUBLIC_EC_KEY_END = "-----END EC PUBLIC KEY-----";

    /** the private ECA key certificate start */
    public static final String PRIVATE_EC_KEY_START = "-----BEGIN EC PRIVATE KEY-----";

    /** the private EC key certificate end */
    public static final String PRIVATE_EC_KEY_END = "-----END EC PRIVATE KEY-----";

    /** the EC parameters start: OpenSSL writes this block with the name of the curve in front of the private key */
    public static final String EC_PARAMETERS_START = "-----BEGIN EC PARAMETERS-----";

    /** the EC parameters end */
    public static final String EC_PARAMETERS_END = "-----END EC PARAMETERS-----";

    
    /**
     * Constructor for ECConverter
     */
    public ECKeyConverter() {
        this(null);
    }
    
    
    /**
     * Constructor for ECConverter
     *
     * @param provider the provider or null to use default provider
     */
    public ECKeyConverter(String provider) {
        super(provider, "EC", 256);
    }
    
    
    /**
     * @see com.github.toolarium.security.pki.IKeyConverter#getPublicKey(byte[])
     */
    @Override
    public PublicKey getPublicKey(byte[] content) throws IOException, GeneralSecurityException {
        if (content == null || content.length == 0) {
            return null;
        }
        
        X509EncodedKeySpec spec;
        try {
            spec = new X509EncodedKeySpec(decodePublicKeyPem(content, PUBLIC_EC_KEY_START, PUBLIC_EC_KEY_END));
        } catch (IllegalArgumentException e) {
            throw new InvalidKeySpecException("Invalid " + getType() + " public key: " + e.getMessage(), e);
        }

        KeyFactory kf = getKeyFactory();
        return kf.generatePublic(spec);
    }


    /**
     * The private key can be in the PKCS#8 or in the SEC1 format (<code>openssl ecparam -genkey</code>), a preceding block
     * with the parameters is ignored.
     *
     * @see com.github.toolarium.security.pki.IKeyConverter#getPrivateKey(java.lang.String)
     */
    @Override
    public PrivateKey getPrivateKey(String content) throws GeneralSecurityException {
        if (content == null || content.length() == 0) {
            return null;
        }

        String data = content;
        int end = data.indexOf(EC_PARAMETERS_END);
        if (data.contains(EC_PARAMETERS_START) && end >= 0) {
            data = data.substring(end + EC_PARAMETERS_END.length());
        }

        String pkcs8 = convertSec1(data);
        if (pkcs8 != null) {
            data = pkcs8;
        }
        return super.getPrivateKey(data);
    }


    /**
     * Convert a private key in the SEC1 format to PKCS#8.
     *
     * @param content the private key
     * @return the base64 encoded PKCS#8 key or null if the content is not in the SEC1 format
     * @throws InvalidKeySpecException if the key does not contain its curve
     */
    private String convertSec1(String content) throws InvalidKeySpecException {
        byte[] decoded = null;
        byte[] encoded = null;
        try {
            decoded = Base64.getDecoder().decode(normalizePKCS8(content));
            ASN1Sequence sequence = ASN1Sequence.getInstance(decoded);
            if (sequence.size() < 2 || !(sequence.getObjectAt(1) instanceof ASN1OctetString)) {
                return null;
            }

            ECPrivateKey key = ECPrivateKey.getInstance(sequence);
            if (key.getParametersObject() == null) {
                throw new InvalidKeySpecException("Invalid EC private key: the key in the SEC1 format does not contain its curve!");
            }

            encoded = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, key.getParametersObject()), key).getEncoded();
            return Base64.getEncoder().encodeToString(encoded);
        } catch (IOException | RuntimeException e) {
            // no SEC1 key: the caller reads it as PKCS#8 and reports the error
            return null;
        } finally {
            if (decoded != null) {
                Arrays.fill(decoded, (byte) 0);
            }
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
    }


    /**
     * @see com.github.toolarium.security.pki.IPKIConverter#getPrivateKey(com.github.toolarium.common.ByteArray)
    @Override
    public PrivateKey getPrivateKey(ByteArray buffer) throws GeneralSecurityException {
        if (buffer == null || buffer.length() == 0) {
            return null;
        }
        
        ByteArray normalizedData = normalizePKCS8(buffer);

        PKCS8EncodedKeySpec privKeySpec = new PKCS8EncodedKeySpec(Base64.getDecoder().decode(normalizedData.toBytes()));
        if (LOG.isDebugEnabled()) {
            LOG.debug("File format of EC private key is: {}", privKeySpec.getFormat());
        }
        PrivateKey privateKey = KeyFactory.getInstance(getType()).generatePrivate(privKeySpec);
        if (LOG.isDebugEnabled()) {
            LOG.debug("File format of EC private key is: {}", privateKey.getFormat());
        }
        return privateKey;
    }
     */


    /**
     * @see com.github.toolarium.security.pki.IKeyConverter#formatPublicKey(java.security.PublicKey)
     */
    @Override
    public String formatPublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            return null;
        }
        
        return formatPublicKeyPem(publicKey, PUBLIC_EC_KEY_START, PUBLIC_EC_KEY_END);
    }


    /**
     * @see com.github.toolarium.security.pki.IKeyConverter#formatPKCS8(java.lang.String)
     */
    @Override
    public String formatPKCS8(String content) {
        return formatPrivateKeyPem(content, PRIVATE_EC_KEY_START, PRIVATE_EC_KEY_END);
    }


    /**
     * @see com.github.toolarium.security.pki.IKeyConverter#normalizePKCS8(java.lang.String)
     */
    @Override
    public String normalizePKCS8(String content) {
        return normalizePrivateKeyPem(content, PRIVATE_EC_KEY_START, PRIVATE_EC_KEY_END);
    }
}
