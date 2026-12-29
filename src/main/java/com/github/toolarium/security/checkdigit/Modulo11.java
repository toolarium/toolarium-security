/*
 * Modulo11.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.checkdigit;

/**
 * Implements the modulo 11.
 *
 * <p><strong>Note:</strong> the check digit protects numbers with up to 10 digits. In longer numbers the digits at the
 * positions 11, 22, 33, ... (from the left) have the weight 0: an error in one of them is not detected.</p>
 *
 * @author patrick
 */
public final class Modulo11 extends AbstractModulo<String> {
    
    /**
     * Private class, the only instance of the singelton which will be created by accessing the holder class.
     *
     * @author patrick
     */
    private static final class HOLDER {
        static final Modulo11 INSTANCE = new Modulo11();
    }

    
    /**
     * Constructor
     */
    private Modulo11() {
        // NOP
    }

    /**
     * Get the instance
     *
     * @return the instance
     */
    public static Modulo11 getInstance() {
        return HOLDER.INSTANCE;
    }


    /**
     * Calculate the modulo 11 of the given string which contains numbers 
     * e.g. <code>4563 9601 2200 199</code> or <code>446-667-65</code>
     * 
     * @see com.github.toolarium.security.checkdigit.IModulo#createCheckDigit(java.lang.String)
     */
    @Override
    public String createCheckDigit(String data) {
        if (data == null || data.trim().isEmpty()) {
            throw new IllegalArgumentException("Invalid numbers!");
        }

        long number = calculateModulo(data);
        long result = Math.floorMod(number, 11L);
        if (result == 0) {
            return "0";
        }
        
        if (result == 1) {
            return "X";
        }

        return (Long.valueOf(11 - result)).toString();
    }


    /**
     * @see com.github.toolarium.security.checkdigit.AbstractModulo#calculateSum(java.lang.Integer[])
     */
    @Override
    protected long calculateSum(Integer[] digits) {
        if (digits == null || digits.length == 0) {
            throw new IllegalArgumentException("Invalid numbers!");
        }

        long sum = 0;
        int length = digits.length;

        for (int i = 1; i <= length; i++) {
            // get digits in reverse order
            int digit = digits[i - 1];

            // the weights 10..1 from the left, continued modulo 11 so they never become negative
            sum += Math.floorMod(11 - i, 11) * digit;
        }

        return sum;
    }
}
