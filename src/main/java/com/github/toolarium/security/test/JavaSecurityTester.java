/*
 * JavaSecurityTester.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.test;

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;


/**
 * Test the egd
 * 
 * @author patrick
 */
public final class JavaSecurityTester {
    /** the number of nanoseconds per second */
    public static final double NANOSECS = 1000000000.0;
    /** Represents the AES algorithm as string */
    public static final String ALGORITHM_AES = "AES";

    
    /**
     * Constructor for JavaSecurityEgdTester
     */
    private JavaSecurityTester() {
        // NOP
    }

    
    /**
     * The main class. It ends with the exit code 1 if a test fails, otherwise 0.
     *
     * @param args the arguments
     */
    public static void main(String[] args) {
        print("Java Security Tester: " + Instant.now());
        boolean isStrongEncryption = testStrongEncryption();
        boolean isSecureRandom = testEdg();
        if (!isStrongEncryption || !isSecureRandom) {
            System.exit(1); // CHECKSTYLE IGNORE THIS LINE
        }
    }

    
    /**
     * Test strong encryption
     *
     * @return true if strong encryption is enabled
     */
    private static boolean testStrongEncryption() {
        // try to get access to strong encryption part
        try {
            final KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM_AES);
            keyGen.init(256);
            final SecretKey key = keyGen.generateKey();
            final Cipher testCipher = Cipher.getInstance(ALGORITHM_AES);
            testCipher.init(Cipher.ENCRYPT_MODE, key);
            print("> Strong encryption is enabled.");
            return true;
        } catch (Exception e) {
            print("> Strong encryption is disabled: " + e.getClass().getName() + ": " + e.getMessage());
            return false;
        }
    }

    
    /**
     * Test secure random (edg)
     *
     * @return true if a secure random is available
     */
    private static boolean testEdg() {
        print("> Secure random: read random data, this can take a while if the system has not enough entropy...");
        final long start = System.nanoTime();
        byte[] randomBytes = new byte[256];

        try {
            SecureRandom secureRandom = SecureRandom.getInstanceStrong();
            secureRandom.nextBytes(randomBytes);
            
            final double duration = (System.nanoTime() - start) / NANOSECS;
            print("> Secure random, java.security.egd = " + System.getProperty("java.security.egd") + " took " + duration + " seconds and used the " + secureRandom.getAlgorithm() + " algorithm.");
            return true;
        } catch (NoSuchAlgorithmException e) {
            print("> Secure random, could not get algorithm: " + e.getMessage());
            return false;
        }
    }

    
    /**
     * Print to standard out
     *
     * @param msg the message
     */
    private static void print(String msg) {
        System.out.println(msg); // CHECKSTYLE IGNORE THIS LINE
    }
}