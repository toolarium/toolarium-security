/*
 * CryptionUtil.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.cryption.util;

import com.github.toolarium.common.security.ISecuredSecretValue;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * This is a simple util class for initialisation or checks.
 * 
 * @author patrick
 */
public final class CryptionUtil {
    /** Represents the AES algorithm as string */
    public static final String ALGORITHM_AES = "AES";
    
    private static final Logger LOG = LoggerFactory.getLogger(CryptionUtil.class);
    private static volatile Boolean isStrongEncryptionIsEnabled = null;
    private static final String STRONG_CRYPTION_HELP =
            "=================================================================\n"
            + "To have access to strong cryption you have to download the \n"
            + "\"Unlimited Strength Jurisdiction Policy Files\" from the oracle \n"
            + "download page where you can download the J2SE. Install the jar \n"
            + "files in the lib/security directory of yout J2SE installation.\n"
            + "=================================================================";
    private static final byte[] PBKDF2_SALT = "toolarium-security-v1".getBytes(StandardCharsets.UTF_8);
    private static final int PBKDF2_ITERATIONS = 100_000;
    private static final int PBKDF2_KEY_LENGTH_BITS = 256;
    private static final int PBKDF2_MIN_SALT_LENGTH = 16;
    private static final SecureRandom SALT_RANDOM = new SecureRandom();
    private static final Set<String> WARNED_ALGORITHMS = ConcurrentHashMap.newKeySet();

    // block ciphers (and RSA) which use ECB if the mode is missing
    private static final Set<String> ECB_ALGORITHMS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            ALGORITHM_AES, "DES", "DESEDE", "TRIPLEDES", "BLOWFISH", "RC2", "RSA", "TWOFISH", "CAMELLIA", "SERPENT", "CAST5", "CAST6",
            "IDEA", "SEED", "ARIA", "SM4", "RC5", "RC6", "TEA", "XTEA", "SKIPJACK", "NOEKEON", "GOST28147")));


    /**
     * Private class, the only instance of the singelton which will be created by accessing the holder class.
     *
     * @author patrick
     */
    private static final class HOLDER {
        /** The singleton instance */
        static final CryptionUtil INSTANCE = new CryptionUtil();
    }

    
    /**
     * Constructor
     */
    private CryptionUtil() {
        // NOP
    }

    
    /**
     * Get the instance
     *
     * @return the instance
     */
    public static CryptionUtil getInstance() {
        return HOLDER.INSTANCE;
    }

    
    /**
     * Check if strong cryption is enabled or not 
     * 
     * @return true if strong cryption is enabled; otherwise false
     */
    public boolean isStrongEncryptionEnabled() {
        Boolean result = isStrongEncryptionIsEnabled;
        if (result == null) {
            synchronized (CryptionUtil.class) {
                result = isStrongEncryptionIsEnabled;
                if (result == null) {
                    // try to get access to strong encryption part
                    try {
                        final KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM_AES);
                        keyGen.init(256);
                        final SecretKey key = keyGen.generateKey();

                        final Cipher testCipher = getCipher(ALGORITHM_AES + "/ECB/PKCS5Padding");
                        testCipher.init(Cipher.ENCRYPT_MODE, key);
                        result = Boolean.TRUE;
                    } catch (Exception e) {
                        if (LOG.isDebugEnabled()) {
                            LOG.debug("Strong cryption is disabled: {}\n{}", e.getMessage(), STRONG_CRYPTION_HELP, e);
                        }
                        return false; // do not cache failure, allow retry
                    }

                    isStrongEncryptionIsEnabled = result;
                    if (LOG.isDebugEnabled()) {
                        LOG.debug("Strong cryption is enabled.");
                    }
                }
            }
        }

        return result.booleanValue();
    }

    
    /**
     * Get cipher
     * 
     * @param algorithm the algorithm
     * @return the cipher object
     * @throws GeneralSecurityException in case of error
     */
    public Cipher getCipher(String algorithm) throws GeneralSecurityException {
        return getCipher(null, algorithm);
    }

    
    /**
     * Get cipher
     * 
     * @param provider the provider
     * @param algorithm the algorithm
     * @return the cipher object
     * @throws GeneralSecurityException in case of error
     */
    public Cipher getCipher(String provider, String algorithm) throws GeneralSecurityException {
        // only one warning per algorithm: a cipher is often created for every request
        if (algorithm != null && ECB_ALGORITHMS.contains(algorithm.toUpperCase(Locale.ENGLISH)) && WARNED_ALGORITHMS.add(algorithm.toUpperCase(Locale.ENGLISH))) {
            LOG.warn("Cipher algorithm '{}' specified without mode/padding: defaults to ECB which is insecure for block ciphers. Use e.g. 'AES/GCM/NoPadding'.", algorithm);
        }

        if (LOG.isDebugEnabled()) {
            LOG.debug("Get cipher object ({})...", getAlgorithmMessage(provider, algorithm));
        }

        // Get a cipher object for encryption.
        Cipher cipher = null;
        String cipherProvider = normalizeProvider(provider);
        if (cipherProvider != null) {
            cipher = Cipher.getInstance(algorithm, cipherProvider);
        } else {
            cipher = Cipher.getInstance(algorithm);
        }
        
        return cipher;
    }
    

    /**
     * Normalize the name of a provider: a blank name means the default provider.
     *
     * @param provider the provider
     * @return the trimmed provider or null for the default provider
     */
    private String normalizeProvider(String provider) {
        if (provider == null || provider.trim().isEmpty()) {
            return null;
        }

        return provider.trim();
    }


    /**
     * Prepare algorithm message 
     * 
     * @param provider the provider
     * @param algorithm the algorithm
     * @return the prepared message
     */
    public String getAlgorithmMessage(String provider, String algorithm) {
        String algo = algorithm;
        if (provider != null && provider.trim().length() > 0) {
            algo = provider.trim() + "/" + algo;
        }
        return algo;
    }

    
    /**
     * Prepare algorithm max key length 
     * 
     * @param algorithm the algorithm
     * @return the prepared message
     */
    public int getMaxAllowedKeyLength(String algorithm) {
        try {
            return Cipher.getMaxAllowedKeyLength(algorithm);
        } catch (NoSuchAlgorithmException e) {
            // NOP
        }

        return -1;
    }

    
    /**
     * Generates a new random salt (16 bytes) for {@link #createSecretKeySpec(char[], byte[], int)}.
     * The salt is not secret and should be stored alongside the ciphertext.
     *
     * @return a new random salt
     */
    public byte[] generateSalt() {
        byte[] salt = new byte[PBKDF2_MIN_SALT_LENGTH];
        SALT_RANDOM.nextBytes(salt);
        return salt;
    }


    /**
     * Create a SecretKeySpec from a passphrase using PBKDF2WithHmacSHA256 (AES-256).
     *
     * <p><strong>Note:</strong> this overload uses a library-fixed internal salt for
     * backward-compatibility only: the same passphrase produces the same key in every
     * installation, which enables pre-computation attacks. Use
     * {@link #createSecretKeySpec(char[], byte[], int)} with a salt from {@link #generateSalt()}
     * stored alongside the ciphertext.</p>
     *
     * @param passphrase the passphrase as a char array (will be zeroed after use)
     * @return the SecretKeySpec (AES-256)
     * @throws GeneralSecurityException In case of a security error
     */
    public SecretKeySpec createSecretKeySpec(char[] passphrase) throws GeneralSecurityException {
        return createSecretKeySpec(passphrase, PBKDF2_SALT, PBKDF2_ITERATIONS);
    }


    /**
     * Create a SecretKeySpec from a passphrase using PBKDF2WithHmacSHA256 (AES-256).
     *
     * @param passphrase the passphrase as a char array (will be zeroed after use)
     * @param salt a caller-supplied salt (random and at least 16 bytes, see {@link #generateSalt()})
     * @param iterations the PBKDF2 iteration count (minimum 100 000 recommended)
     * @return the SecretKeySpec (AES-256)
     * @throws GeneralSecurityException In case of a security error or an invalid salt / iteration count
     */
    public SecretKeySpec createSecretKeySpec(char[] passphrase, byte[] salt, int iterations) throws GeneralSecurityException {
        try {
            if (passphrase == null) {
                throw new GeneralSecurityException("Passphrase must not be null.");
            }
            if (passphrase.length == 0) {
                LOG.warn("The key is created from an empty passphrase: data encrypted with it is not protected.");
            }
            if (salt == null || salt.length < PBKDF2_MIN_SALT_LENGTH) {
                throw new GeneralSecurityException("Salt must have at least " + PBKDF2_MIN_SALT_LENGTH + " bytes.");
            }
            if (iterations < 1) {
                throw new GeneralSecurityException("Invalid iteration count: " + iterations);
            }

            PBEKeySpec pbeSpec = new PBEKeySpec(passphrase, salt, iterations, PBKDF2_KEY_LENGTH_BITS);
            try {
                SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                byte[] key = factory.generateSecret(pbeSpec).getEncoded();
                try {
                    return createSecretKeySpec(key, "AES");
                } finally {
                    java.util.Arrays.fill(key, (byte) 0);
                }
            } finally {
                pbeSpec.clearPassword();
            }
        } finally {
            if (passphrase != null) {
                java.util.Arrays.fill(passphrase, '\0');
            }
        }
    }


    /**
     * Create a SecretKeySpec from an {@link ISecuredSecretValue} passphrase using PBKDF2WithHmacSHA256 (AES-256).
     *
     * <p><strong>Note:</strong> this overload uses a library-fixed internal salt for
     * backward-compatibility only: the same passphrase produces the same key in every
     * installation. Use {@link #createSecretKeySpec(ISecuredSecretValue, byte[], int)} with a
     * salt from {@link #generateSalt()}.</p>
     *
     * @param passphrase the passphrase
     * @return the SecretKeySpec (AES-256)
     * @throws GeneralSecurityException In case of a security error
     */
    public SecretKeySpec createSecretKeySpec(ISecuredSecretValue passphrase) throws GeneralSecurityException {
        return createSecretKeySpec(passphrase, PBKDF2_SALT, PBKDF2_ITERATIONS);
    }


    /**
     * Create a SecretKeySpec from an {@link ISecuredSecretValue} passphrase using PBKDF2WithHmacSHA256 (AES-256).
     *
     * @param passphrase the passphrase
     * @param salt a caller-supplied salt (random and at least 16 bytes, see {@link #generateSalt()})
     * @param iterations the PBKDF2 iteration count (minimum 100 000 recommended)
     * @return the SecretKeySpec (AES-256)
     * @throws GeneralSecurityException In case of a security error or an invalid salt / iteration count
     */
    public SecretKeySpec createSecretKeySpec(ISecuredSecretValue passphrase, byte[] salt, int iterations) throws GeneralSecurityException {
        if (passphrase == null || passphrase.getValue() == null) {
            throw new GeneralSecurityException("Passphrase must not be null.");
        }
        try {
            return passphrase.getValue().useChars(chars -> {
                try {
                    return createSecretKeySpec(chars, salt, iterations);
                } catch (GeneralSecurityException e) {
                    throw new RuntimeException(e);
                }
            });
        } catch (RuntimeException e) {
            Throwable cause = e.getCause();
            if (cause instanceof GeneralSecurityException) {
                throw (GeneralSecurityException) cause;
            }
            throw e;
        }
    }


    /**
     * Create a SecretKeySpec
     *
     * @param key the initial key
     * @param algorithm the algorithm
     * @return the SecretKeySpec
     */
    public SecretKeySpec createSecretKeySpec(byte[] key, String algorithm) {
        String algo = algorithm;
        if (algo != null) {
            int idx = algo.indexOf('/');
            if (idx > 0) {
                algo = algo.substring(0, idx);
            }
            algo = algo.trim();
        }

        return new SecretKeySpec(key, algo);
    }
}
