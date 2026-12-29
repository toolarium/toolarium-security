/*
 * SSLEchoService.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.ssl;

import com.github.toolarium.security.keystore.ISecurityManagerProvider;
import java.io.IOException;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.util.List;


/**
 * SSL echo servier
 *  
 * @author patrick
 */
public class SSLEchoService extends AbstractHttpsService implements Runnable {
    
    
    /**
     * Constructor for SSLEchoService
     * 
     * @throws GeneralSecurityException General security exception
     * @throws IOException In case the port can not be bound
     */
    public SSLEchoService() throws GeneralSecurityException, IOException {
        super(null, 8888, null);
    }

    
    /**
     * Constructor for SSLEchoService
     * 
     * @param securityManagerProvider the certificate manager provider
     * @param port the port or 0 to use a free port
     * @throws GeneralSecurityException General security exception
     * @throws IOException In case the port can not be bound
     */
    public SSLEchoService(ISecurityManagerProvider securityManagerProvider, int port) throws GeneralSecurityException, IOException {
        super(securityManagerProvider, port, null);
    }

    
    /**
     * Constructor for SSLEchoService
     * 
     * @param securityManagerProvider the certificate manager provider
     * @param port the port or 0 to use a free port
     * @param encoding the encoding
     * @throws GeneralSecurityException General security exception
     * @throws IOException In case the port can not be bound
     */
    public SSLEchoService(ISecurityManagerProvider securityManagerProvider, int port, Charset encoding) throws GeneralSecurityException, IOException {
        super(securityManagerProvider, port, encoding);
    }
    

    /**
     * @see com.github.toolarium.security.ssl.AbstractHttpsService#createResponse(java.util.List, java.lang.String)
     */
    @Override
    protected String createResponse(List<String> headerLines, String requestContent) {
        boolean reverse = false;
        if (requestContent != null && !requestContent.isBlank() && reverse) {
            char[] a = requestContent.toCharArray();
            int n = a.length;
            for (int i = 0; i < n / 2; i++) {
                char t = a[i];
                a[i] = a[n - 1 - i];
                a[n - i - 1] = t;
            }
            
            return new String(a, 0, n);
        }
        
        return requestContent;
    }
}
