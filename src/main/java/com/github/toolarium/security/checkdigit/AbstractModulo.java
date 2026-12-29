/*
 * AbstractModulo.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.checkdigit;


import java.util.ArrayList;
import java.util.List;


/**
 * Implements the base class of modulo calculation
 *
 * @param <T> the type of the calculated check digit
 *  
 * @author patrick
 */
public abstract class AbstractModulo<T> implements IModulo<T> {

    /**
     * Constructor for AbstractModulo
     */
    protected AbstractModulo() {
        // NOP
    }


    /**
     * @see com.github.toolarium.security.checkdigit.IModulo#validate(java.lang.String)
     */
    @Override
    public boolean validate(String data) {
        if (data == null || data.trim().isEmpty()) {
            throw new IllegalArgumentException("Invalid number");
        }

        String orgData = data.trim();
        String dataToTest = orgData.substring(0, orgData.length() - 1);
        if (!containsDigit(dataToTest)) {
            return false;
        }

        // the check digit X of modulo 11 is also accepted in lower case
        String modulo = "" + createCheckDigit(dataToTest);
        return modulo.equalsIgnoreCase(orgData.substring(orgData.length() - 1));
    }


    /**
     * Check if the data contains at least one digit.
     *
     * @param data the data
     * @return true if it contains a digit
     */
    private boolean containsDigit(String data) {
        for (char c : data.toCharArray()) {
            if (Character.isDigit(c)) {
                return true;
            }
        }
        return false;
    }

    
    /**
     * Calculate the modulo sum
     * 
     * @param digits the integer digits
     * @return the sum
     */
    protected abstract long calculateSum(Integer[] digits);    
    
    
    /**
     * Calculate the modulo of the given string .
     * 
     * @param data the data to parse
     * @return the modulo result
     * @throws IllegalArgumentException In case of an invalid input
     */
    protected long calculateModulo(String data) {
        if (data == null || data.trim().isEmpty()) {
            throw new IllegalArgumentException("Invalid numbers!");
        }

        Integer[] digits = parseString(data);
        return calculateSum(digits);
    }
    
    
    /**
     * Parse the given string
     * 
     * @param inputData the data to parse
     * @return the parsed number
     * @throws IllegalArgumentException In case of an invalid input
     */
    protected Integer[] parseString(String inputData) {
        if (inputData == null || inputData.trim().isEmpty()) {
            throw new IllegalArgumentException("Invalid numbers!");
        }
        
        String data = inputData.trim();
        List<Integer> digitList = new ArrayList<Integer>();
        for (Character c : data.toCharArray()) {
            if (Character.isDigit(c)) {
                digitList.add(Character.getNumericValue(c));
            }
        }

        if (digitList == null || digitList.size() == 0) {
            throw new IllegalArgumentException("Invalid numbers: " + data);
        }
        
        Integer[] digits = new Integer[digitList.size()];
        digitList.toArray(digits);
        return digits;
    }
}
