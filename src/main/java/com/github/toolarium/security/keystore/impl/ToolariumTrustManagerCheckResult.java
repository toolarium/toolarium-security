/*
 * ToolariumTrustManagerCheckResult.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.keystore.impl;


/**
 * The result of a certificate check of the {@link ToolariumTrustManager}.
 *
 * @author patrick
 */
public enum ToolariumTrustManagerCheckResult {
    /** Check result: nothing was checked, e.g. because the verification is disabled */
    NOT_CHECKED(0),

    /** Check result: the check failed for another reason */
    CHECK_FAILED(1),

    /** Check result: the signature of a certificate is invalid */
    INVALID_SIGNATURE(2),

    /** Check result: the certificate is expired or not yet valid */
    CERTIFICATE_EXPIRED(3),

    /** Check result: a CA certificate is expired or not yet valid */
    CA_EXPIRED(4),

    /** Check result: the certificate or its CA is not trusted */
    UNKNOWN_CA(5),

    /** Check result: the certificate does not match the host name */
    INVALID_COMMON_NAME(6),

    /** Check result: the certificate is accepted */
    OK(7);

    private final int code;


    /**
     * Constructor for ToolariumTrustManagerCheckResult
     *
     * @param code the code
     */
    ToolariumTrustManagerCheckResult(int code) {
        this.code = code;
    }


    /**
     * Get the code, as it is returned by {@link ToolariumTrustManager#getCheckResult()}.
     *
     * @return the code
     */
    public int getCode() {
        return code;
    }
}
