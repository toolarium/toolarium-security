/*
 * RestrictionSupport.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.ssl.impl;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Package internal support for the restricted SSL classes: validates the cipher suites and selects the
 * protocols to enable.
 *
 * @author patrick
 */
final class RestrictionSupport {
    private static final Logger LOG = LoggerFactory.getLogger(RestrictionSupport.class);
    private static final String[] ALLOWED_PROTOCOLS = {"TLSv1.2", "TLSv1.3"};
    private static final AtomicBoolean NO_PROTOCOL_WARNING_LOGGED = new AtomicBoolean(false);


    /**
     * Constructor for RestrictionSupport
     */
    private RestrictionSupport() {
        // NOP
    }


    /**
     * Validate the cipher suites and return a copy of them.
     *
     * @param cipherSuites the cipher suites
     * @return a copy of the cipher suites
     * @throws IllegalArgumentException in case the cipher suites are null, empty or contain a null element
     */
    static String[] validateCipherSuites(String[] cipherSuites) {
        if (cipherSuites == null || cipherSuites.length == 0) {
            throw new IllegalArgumentException("The cipher suites must not be null or empty!");
        }

        String[] result = cipherSuites.clone();
        for (String cipherSuite : result) {
            if (cipherSuite == null) {
                throw new IllegalArgumentException("The cipher suites must not contain a null element!");
            }
        }
        return result;
    }


    /**
     * Select the allowed protocols (TLSv1.2 and TLSv1.3) which are enabled, so a setting of the administrator (e.g.
     * jdk.tls.client.protocols=TLSv1.3) is respected. In case none of them is enabled, the supported ones are selected.
     * In case none of them is supported an empty array is returned and a warning is logged once.
     *
     * @param enabledProtocols the enabled protocols
     * @param supportedProtocols the supported protocols
     * @return the protocols to enable or an empty array to keep the defaults
     */
    static String[] selectProtocols(String[] enabledProtocols, String[] supportedProtocols) {
        List<String> result = filterAllowedProtocols(enabledProtocols);
        if (result.isEmpty()) {
            result = filterAllowedProtocols(supportedProtocols);
        }

        if (result.isEmpty() && NO_PROTOCOL_WARNING_LOGGED.compareAndSet(false, true)) {
            LOG.warn("None of the protocols {} is supported, the default protocols are kept.", Arrays.toString(ALLOWED_PROTOCOLS));
        }
        return result.toArray(new String[result.size()]);
    }


    /**
     * Select the allowed protocols which are enabled for clients and servers.
     *
     * @param clientProtocols the protocols which are enabled for clients
     * @param serverProtocols the protocols which are enabled for servers
     * @return the common allowed protocols or, if there are none, the client protocols
     */
    static String[] selectCommonProtocols(String[] clientProtocols, String[] serverProtocols) {
        List<String> result = filterAllowedProtocols(clientProtocols);
        result.retainAll(filterAllowedProtocols(serverProtocols));
        if (result.isEmpty()) {
            return clientProtocols;
        }
        return result.toArray(new String[result.size()]);
    }


    /**
     * Check if there is at least one protocol and all of them are allowed (TLSv1.2 and TLSv1.3).
     *
     * @param protocols the protocols
     * @return true if only allowed protocols are contained
     */
    static boolean hasOnlyAllowedProtocols(String[] protocols) {
        return protocols != null && protocols.length > 0 && Arrays.asList(ALLOWED_PROTOCOLS).containsAll(Arrays.asList(protocols));
    }


    /**
     * Filter the allowed protocols.
     *
     * @param protocols the protocols or null
     * @return the allowed protocols which are contained in the given protocols
     */
    private static List<String> filterAllowedProtocols(String[] protocols) {
        List<String> result = new ArrayList<>();
        if (protocols != null) {
            List<String> list = Arrays.asList(protocols);
            for (String protocol : ALLOWED_PROTOCOLS) {
                if (list.contains(protocol)) {
                    result.add(protocol);
                }
            }
        }
        return result;
    }
}
