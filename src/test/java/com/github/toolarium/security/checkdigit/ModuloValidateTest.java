/*
 * ModuloValidateTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.checkdigit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;


/**
 * Test the validation of check digits.
 *
 * @author patrick
 */
public class ModuloValidateTest {

    /**
     * The examples of the README are valid.
     */
    @Test
    public void testReadmeExamples() {
        assertTrue(Modulo10.getInstance().validate("123456782"));
        assertTrue(Modulo11.getInstance().validate("123456786"));
    }


    /**
     * Data without a number in front of the check digit is invalid.
     */
    @Test
    public void testWithoutNumber() {
        for (String data : new String[] {"5", "abc", "-1"}) {
            assertFalse(Modulo10.getInstance().validate(data), data);
            assertFalse(Modulo11.getInstance().validate(data), data);
        }
        assertThrows(IllegalArgumentException.class, () -> Modulo10.getInstance().validate(null));
        assertThrows(IllegalArgumentException.class, () -> Modulo10.getInstance().validate(" "));
    }


    /**
     * The check digit X is accepted in upper and lower case.
     */
    @Test
    public void testLowerCaseCheckDigit() {
        assertTrue(Modulo11.getInstance().validate("0-201-88951-X"));
        assertTrue(Modulo11.getInstance().validate("0-201-88951-x"));
        assertFalse(Modulo11.getInstance().validate("0201889544x"));
    }
}
