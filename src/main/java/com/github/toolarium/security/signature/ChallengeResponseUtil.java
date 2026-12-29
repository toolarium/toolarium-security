/*
 * ChallengeResponseUtil.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.signature;

import com.github.toolarium.common.util.RandomGenerator;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Base64.Decoder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * This class implements method which can be used for a challenge/response
 * protocol. The challenge is a base64 coded random number which can be created
 * by the method <code>getChallenge</code>.
 *
 * <p>The method <code>checkResponse</code> checks a given response which should
 * be signed with a <code>PrivateKey</code>.</p>
 *
 * <p><b>WARNING:</b> The challenge is chosen by the other side and is signed unchanged. Use a key pair which is only used
 * for challenge/response; otherwise the other side can send e.g. the content of a token (JWT) as challenge and gets a
 * valid signature for it. A challenge which is a readable text is rejected, but other data can not be detected.</p>
 * 
 * @author patrick
 */
public final class ChallengeResponseUtil {
    private static final Logger LOG = LoggerFactory.getLogger(ChallengeResponseUtil.class);
    private static final int MIN_TEXT_LENGTH = 16;
    private static final int MIN_CHALLENGE_SIZE = 16;
    

    /**
     * Private class, the only instance of the singelton which will be created by accessing the holder class.
     *
     * @author patrick
     */
    private static final class HOLDER {
        static final ChallengeResponseUtil INSTANCE = new ChallengeResponseUtil();
    }

    
    /**
     * Constructor
     */
    private ChallengeResponseUtil() {
        // NOP
    }

    
    /**
     * Get the instance
     *
     * @return the instance
     */
    public static ChallengeResponseUtil getInstance() {
        return HOLDER.INSTANCE;
    }

    
    /**
     * Returns a random number as base64 encoded string
     * 
     * @param size the size in byte; use at least 16 bytes, a short challenge can occur again and its response can be reused
     * @return a random number of the given size with base64 encoded
     * @throws GeneralSecurityException in case of error
     */
    public byte[] getChallenge(int size) throws GeneralSecurityException {
        if (size <= 0) {
            throw new GeneralSecurityException("Invalid size!");
        }
        
        if (LOG.isDebugEnabled()) {
            LOG.debug("Generating challenge ({} bytes)...", size);
        }

        if (size < MIN_CHALLENGE_SIZE) {
            LOG.warn("The challenge has only {} bytes, use at least {}: a short challenge can occur again and its response can be reused.", size, MIN_CHALLENGE_SIZE);
        }

        byte[] challange = RandomGenerator.getInstance().nextBytes(size);
        return Base64.getEncoder().encode(challange);
    }

    
    /**
     * Checks the response given against the challenge verified with the certificate's public key
     * 
     * @param algorithm the algorithm like: SHA256withRSA, SHA256withECDSA...
     * @param publicKey the public key
     * @param challenge the base64 encoded challenge
     * @param response the base64 encoded response
     * @return true if the verification of the response is identical.
     * @throws GeneralSecurityException in case of error
     */
    public boolean checkResponse(String algorithm, PublicKey publicKey, byte[] challenge, byte[] response) throws GeneralSecurityException {
        return checkResponse(null, algorithm, publicKey, challenge, response);
    }

    
    /**
     * Checks the response given against the challenge verified with the certificate's public key
     * 
     * @param provider the provider
     * @param algorithm the algorithm like: SHA256withRSA, SHA256withECDSA...
     * @param publicKey the public key
     * @param challenge the base64 encoded challenge
     * @param response the base64 encoded response
     * @return true if the verification of the response is identical.
     * @throws GeneralSecurityException in case of error
     */
    public boolean checkResponse(String provider, String algorithm, PublicKey publicKey, byte[] challenge, byte[] response) throws GeneralSecurityException {
        if (LOG.isDebugEnabled()) {
            LOG.debug("Checking response...");
        }

        // check parameters
        checkParameter(algorithm);
        checkParameter(publicKey);
        checkParameter(challenge);
        checkParameter(response);

        if (LOG.isDebugEnabled()) {
            LOG.debug("  Challenge: {} bytes", challenge.length);
        }

        return SignatureUtil.getInstance().verify(provider, algorithm, publicKey, decodeBase64(challenge, "challenge"), decodeBase64(response, "response"));
    }


    /**
     * Generates a response based on the given challenge and private key using the specified algorithm and provider
     * 
     * @param algorithm the algorithm like: SHA256withRSA, SHA256withECDSA...
     * @param challenge the base64 encoded challenge
     * @param privateKey the private key, only used for challenge/response
     * @return the signed response
     * @throws GeneralSecurityException in case of error or if the challenge is a readable text instead of random data
     */
    public byte[] generateResponse(String algorithm, PrivateKey privateKey, byte[] challenge) throws GeneralSecurityException {
        return generateResponse(null, algorithm, privateKey, challenge);
    }

    
    /**
     * Generates a response based on the given challenge and private key using the specified algorithm and provider
     * 
     * @param provider the provider
     * @param algorithm the algorithm like: SHA256withRSA, SHA256withECDSA...
     * @param privateKey the private key, only used for challenge/response
     * @param challenge the base64 encoded challenge
     * @return the signed response
     * @throws GeneralSecurityException in case of error or if the challenge is a readable text instead of random data
     */
    public byte[] generateResponse(String provider, String algorithm, PrivateKey privateKey, byte[] challenge) throws GeneralSecurityException {
        if (LOG.isDebugEnabled()) {
            LOG.debug("Generate response...");
        }

        // check parameters
        checkParameter(algorithm);
        checkParameter(privateKey);
        checkParameter(challenge);

        final byte[] data = decodeBase64(challenge, "challenge");
        if (isReadableText(data)) {
            throw new GeneralSecurityException("Invalid challenge, it is a readable text instead of random data and is not signed!");
        }

        final byte[] result = SignatureUtil.getInstance().sign(provider, algorithm, privateKey, data);
        return Base64.getEncoder().encode(result);
    }


    /**
     * Check if the data is a readable text: only printable ASCII characters and line breaks. Short data is never seen as
     * text, because short random data can consist of such characters by chance.
     *
     * @param data the data
     * @return true if it is a readable text
     */
    private static boolean isReadableText(byte[] data) {
        if (data.length < MIN_TEXT_LENGTH) {
            return false;
        }

        for (byte b : data) {
            boolean isPrintable = b >= ' ' && b <= '~';
            if (!isPrintable && b != '\r' && b != '\n') {
                return false;
            }
        }
        return true;
    }

    
    /**
     * Decode Base64 encoded data.
     *
     * @param data the Base64 encoded data
     * @param name the name of the data for the error message
     * @return the decoded data
     * @throws GeneralSecurityException if the data is not valid Base64
     */
    private byte[] decodeBase64(byte[] data, String name) throws GeneralSecurityException {
        Decoder decoder = Base64.getDecoder();
        try {
            return decoder.decode(data);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid Base64 encoded " + name + "!", e);
        }
    }


    /**
     * Checks a given object
     * 
     * @param obj the object to check
     * @throws GeneralSecurityException in case of error
     */
    private void checkParameter(Object obj) throws GeneralSecurityException {
        if (obj == null) {
            throw new GeneralSecurityException("Invalid parameter (null)!");
        }
    }

    
    /**
     * Checks a given string
     * 
     * @param d the object to check
     * @throws GeneralSecurityException in case of error
     */
    private void checkParameter(String d) throws GeneralSecurityException {
        if (d == null) {
            throw new GeneralSecurityException("Invalid parameter (null)!");
        }

        if (d.length() == 0) {
            throw new GeneralSecurityException("Invalid empty parameter!");
        }
    }
}
