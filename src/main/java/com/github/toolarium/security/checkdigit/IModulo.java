/*
 * IModulo.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.checkdigit;

/**
 * Defines the modulo digest api.
 * 
 * @param <T> the type of the calculated check digit
 * 
 * @author patrick
 */
public interface IModulo<T> {
    
    /**
     * Validate a number if modulo is valid. The last character is the check digit; characters other than digits, e.g. spaces,
     * hyphens or letters, are ignored in front of it. Only the check digit is verified and not the format of the number: if the
     * number is used as it was entered, its format must be checked separately.
     *
     * @param data the number to be checked
     * @return true if it is valid; otherwise false, also if there is no digit in front of the check digit
     * @throws IllegalArgumentException if the data is null or empty
     */
    boolean validate(String data);
    
    /**
     * Calculate the modulo of the given string.
     * 
     * @param data the data to parse
     * @return the modulo result
     * @throws IllegalArgumentException if the data contains no digit
     */
    T createCheckDigit(String data);
    
}
