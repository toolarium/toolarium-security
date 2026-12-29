/*
 * AbstractHttpsService.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.ssl;

import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.github.toolarium.security.keystore.ISecurityManagerProvider;
import com.github.toolarium.security.keystore.SecurityManagerProviderFactory;
import com.github.toolarium.security.ssl.util.SSLUtil;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Simple https service. The port is bound in the constructor, so a client can connect as soon as the service is created.
 *
 * @author patrick
 */
public abstract class AbstractHttpsService implements Runnable {
    private static final Logger LOG = LoggerFactory.getLogger(AbstractHttpsService.class);

    private final CountDownLatch ended = new CountDownLatch(1);
    private ISecurityManagerProvider securityManagerProvider;
    private SSLContext sslContext;
    private SSLServerSocket serverSocket;
    private Charset encoding;
    private volatile boolean run;
    private volatile Exception failure;


    /**
     * Constructor for AbstractHttpsService
     *
     * @param securityManagerProvider the security manager provider
     * @param port the port or 0 to use a free port
     * @param encoding the encoding
     * @throws GeneralSecurityException The general security exception
     * @throws IOException In case the port can not be bound
     */
    public AbstractHttpsService(ISecurityManagerProvider securityManagerProvider, int port, Charset encoding) throws GeneralSecurityException, IOException {
        this.securityManagerProvider = securityManagerProvider;

        if (encoding != null) {
            this.encoding = encoding;
        } else {
            this.encoding = Charset.forName("UTF-8");
        }

        if (this.securityManagerProvider == null) {
            this.securityManagerProvider = SecurityManagerProviderFactory.getInstance().getSecurityManagerProvider();
        }

        sslContext = SSLContextFactory.getInstance().createSslContext(this.securityManagerProvider);
        assertNotNull(sslContext);
        serverSocket = SSLUtil.getInstance().getSSLServerSocket(sslContext, port, true, LOG::debug);
        run = true;
    }


    /**
     * Verify if the service is running
     *
     * @return true if it is running
     */
    public boolean isRunning() {
        return run;
    }


    /**
     * Get the port
     *
     * @return the bound port
     */
    public int getPort() {
        return serverSocket.getLocalPort();
    }


    /**
     * Get the first failure of the service
     *
     * @return the failure or null
     */
    public Exception getFailure() {
        return failure;
    }


    /**
     * Wait until the service ended
     *
     * @param seconds the max time to wait in seconds
     * @return true if the service ended
     * @throws InterruptedException In case of an interrupt
     */
    public boolean awaitEnd(long seconds) throws InterruptedException {
        return ended.await(seconds, TimeUnit.SECONDS);
    }


    /**
     * Stop the service
     *
     * @throws IOException In case of an I/O error
     */
    public void stop() throws IOException {
        run = false;
        serverSocket.close();
    }


    /**
     * @see java.lang.Runnable#run()
     */
    @Override
    public void run() {
        try {
            //String[] ciphersuites = {"TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "TLS_AES_256_GCM_SHA384","TLS_AES_128_GCM_SHA256","TLS_CHACHA20_POLY1305_SHA256"};
            //s.setEnabledCipherSuites(ciphersuites);
            //s.setEnabledCipherSuites(s.getEnabledCipherSuites());
            //s.setEnabledProtocols(new String[] {"TLSv1.2" });

            /*String curlCiphers = "TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256 TLS_AES_128_CCM_8_SHA256 TLS_AES_128_CCM_SHA256";
            List<String> l = Arrays.asList(s.getEnabledCipherSuites());
            for (String cipher : curlCiphers.split(" ")) {
                if (l.contains(cipher)) {
                    LOG.info("FOUND: " + cipher);
                } else {
                    LOG.info("No FOUND: " + cipher);

                }
            }
            */

            while (isRunning()) {
                SSLSocket c = (SSLSocket) serverSocket.accept();
                // TODO: c.getSession();
                try {
                    if ("exit".equals(processRequest(c))) {
                        run = false;
                    }
                } finally {
                    close(c);
                }
            }
        } catch (Exception e) {
            // an accept which is ended by stop() is no failure
            if (isRunning()) {
                failure = e;
                if (LOG.isDebugEnabled()) {
                    LOG.debug(e.toString(), e);
                }
                LOG.error(e.toString());
            }
        } finally {
            run = false;
            close(serverSocket);
            LOG.info("Service ended ({}).", run);
            ended.countDown();
        }
    }


    /**
     * Process a request
     *
     * @param c the socket
     * @return the request content
     * @throws IOException In case of an I/O error
     */
    private String processRequest(SSLSocket c) throws IOException {
        if (LOG.isDebugEnabled()) {
            SSLUtil.getInstance().processSocketInfo(LOG::debug, c);
        }

        BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(c.getOutputStream(), encoding));
        BufferedReader reader = new BufferedReader(new InputStreamReader(c.getInputStream(), encoding));
        List<String> headerLines = HttpUtil.getInstance().getHeaderLines(reader);
        String requestContent = HttpUtil.getInstance().readRequestContent(reader, HttpUtil.getInstance().getContentLength(headerLines));

        String response = createResponse(headerLines, requestContent);
        HttpUtil.getInstance().write(writer, encoding, "200 OK", "text/html", response);
        writer.flush();
        return requestContent;
    }


    /**
     * Close a resource. The client can already have closed the connection, so an exception is only logged.
     *
     * @param closeable the resource
     */
    private void close(AutoCloseable closeable) {
        try {
            closeable.close();
        } catch (Exception e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Could not close: {}", e.getMessage(), e);
            }
        }
    }


    /**
     * Create response
     *
     * @param headerLines the header lines
     * @param requestContent the request content
     * @return the response
     */
    protected abstract String createResponse(List<String> headerLines, String requestContent);
}
