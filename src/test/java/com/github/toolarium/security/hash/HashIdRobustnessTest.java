/*
 * HashIdRobustnessTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.hash;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Arrays;
import org.junit.jupiter.api.Test;


/**
 * Test the {@link HashId} with edge cases (N28).
 *
 * @author patrick
 */
public class HashIdRobustnessTest {

    /**
     * Constructor for HashIdRobustnessTest
     */
    public HashIdRobustnessTest() {
        // NOP
    }


    /**
     * Long.MIN_VALUE has no absolute value and must be rejected
     */
    @Test
    public void testMinValue() {
        assertThrows(IllegalArgumentException.class, () -> HashId.createHashId().encrypt(Long.MIN_VALUE));
        assertThrows(IllegalArgumentException.class, () -> HashId.createHashId().encrypt((long[]) null));
    }


    /**
     * Large numbers must be encoded and decoded without overflow or precision loss
     */
    @Test
    public void testLargeNumbers() {
        HashId hashId = HashId.createHashId("this is my salt");
        long[] numbers = new long[] {Long.MAX_VALUE, Long.MAX_VALUE - 1, 1L << 60};
        assertArrayEquals(numbers, hashId.decrypt(hashId.encrypt(numbers)));
        assertArrayEquals(new long[] {Long.MAX_VALUE}, hashId.decrypt(hashId.encrypt(Long.MAX_VALUE)));
    }


    /**
     * The minimum hash length must also be respected if the guard index sum overflows
     */
    @Test
    public void testMinHashLengthWithOverflow() {
        HashId hashId = HashId.createHashId("this is my salt", 20);
        long[] numbers = new long[] {2147483648L, 5L};
        String hash = hashId.encrypt(numbers);
        assertTrue(hash.length() >= 20, "Hash too short: " + hash);
        assertArrayEquals(numbers, hashId.decrypt(hash));
    }


    /**
     * A very long hash is rejected without decoding it, otherwise it would block the caller for minutes
     */
    @Test
    public void testTooLongHash() {
        HashId hashId = HashId.createHashId("this is my salt");

        // numbers which are divided by the separator S
        String part = hashId.getAlphabet().substring(0, 12) + "S";
        StringBuilder hash = new StringBuilder();
        while (hash.length() < 100000) {
            hash.append(part);
        }
        assertEquals(0, assertTimeoutPreemptively(Duration.ofSeconds(5), () -> hashId.decrypt(hash.toString())).length);

        // a long hash below the limit is still decoded, a longer one is not
        long[] numbers = new long[60];
        Arrays.fill(numbers, Long.MAX_VALUE);
        assertArrayEquals(numbers, hashId.decrypt(hashId.encrypt(numbers)));
        long[] tooManyNumbers = new long[200];
        Arrays.fill(tooManyNumbers, Long.MAX_VALUE);
        String longHash = hashId.encrypt(tooManyNumbers);
        assertEquals(0, hashId.decrypt(longHash).length);

        // with an own limit
        assertArrayEquals(tooManyNumbers, hashId.decrypt(longHash, longHash.length()));
        assertEquals(0, hashId.decrypt(longHash, longHash.length() - 1).length);
    }


    /**
     * A larger minimum hash length raises the length limit
     */
    @Test
    public void testLargeMinHashLength() {
        HashId hashId = HashId.createHashId("this is my salt", 1500);
        String hash = hashId.encrypt(5L);
        assertEquals(1500, hash.length());
        assertArrayEquals(new long[] {5L}, hashId.decrypt(hash));
    }


    /**
     * Invalid hashes are decoded to an empty array instead of throwing an exception
     */
    @Test
    public void testInvalidHash() {
        HashId hashId = HashId.createHashId("this is my salt");
        assertEquals(0, hashId.decrypt("!!!!").length);
        assertEquals(0, hashId.decrypt("").length);
        assertEquals(0, hashId.decrypt(null).length);
    }


    /**
     * An alphabet with a space is rejected: the space is the internal placeholder
     */
    @Test
    public void testAlphabetWithSpace() {
        assertThrows(IllegalArgumentException.class, () -> HashId.createHashId("", 0, "abc "));
        assertThrows(IllegalArgumentException.class, () -> HashId.createHashId("", 0, "ab cdefgh"));
        assertArrayEquals(new long[] {1, 2}, HashId.createHashId("", 0, "abcdefgh").decrypt(HashId.createHashId("", 0, "abcdefgh").encrypt(1, 2)));
    }
}
