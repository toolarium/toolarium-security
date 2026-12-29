/*
 * SSLContextFactoryTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.ssl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.keystore.ISecurityManagerProvider;
import com.github.toolarium.security.keystore.SecurityManagerProviderFactory;
import com.github.toolarium.security.keystore.util.KeyStoreUtil;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Test the {@link SSLContextFactory}.
 * 
 * @author patrick
 */
public class SSLContextFactoryTest {
    private static final Logger LOG = LoggerFactory.getLogger(SSLContextFactoryTest.class);
    private SSLEchoService sslEchoService;


    /**
     * Constructor for SSLContextFactoryTest
     */
    public SSLContextFactoryTest() {
        // NOP
    }


    /**
     * Stop the echo service and pass its failure to the test.
     *
     * @throws Exception in case of a failure of the service
     */
    @AfterEach
    public void stopSSLEchoService() throws Exception {
        if (sslEchoService != null) {
            sslEchoService.stop();
            assertTrue(sslEchoService.awaitEnd(30));
            if (sslEchoService.getFailure() != null) {
                throw sslEchoService.getFailure();
            }
        }
    }


    /**
     * Test the key store configuration. Test on command line:
     * <code>
     * curl -d '{"key1":"value1", "key2":"value2"}' -H "Content-Type: application/json" -k -s -X POST "https://localhost:8080/"
     * curl -d 'exit' -H "Content-Type: application/json" -k -s -X POST "https://localhost:8080/"
     * </code>
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     */
    // not part of the automatic tests: it waits for a request with the content "exit", activate it to test by hand
    //@Test()
    public void manualTest() throws GeneralSecurityException, IOException {
        // create self-signed certificate
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance().getSecurityManagerProvider("toolarium", "changit".toCharArray());
        assertNotNull(securityManagerProvider);
        
        int port = 8080;
        sslEchoService = new SSLEchoService(securityManagerProvider, port);
        Thread thread = new Thread(sslEchoService);
        thread.setDaemon(true);
        thread.start();
        try {
            Thread.sleep(100L);
        } catch (InterruptedException e) {
            // NOP
        }

        while (sslEchoService.isRunning()) {
            try {
                Thread.sleep(100L);
            } catch (InterruptedException e) {
                // NOP
            }
        }
    }


    /**
     * Test and accept all certificates
     *
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     * @throws InterruptedException In case of an interrupt error
     */
    @Test
    public void httpClientTestAcceptAllCertificates() throws GeneralSecurityException, IOException, InterruptedException {
        // create self-signed certificate
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance().getSecurityManagerProvider("toolarium", "changit".toCharArray());
        assertNotNull(securityManagerProvider);

        // start echo service
        sslEchoService = startSSLEchoService(securityManagerProvider);

        SSLContext sslContext = SSLContext.getInstance("TLS");
        @SuppressWarnings("deprecation")
        TrustManager[] trustAllCerts = KeyStoreUtil.getInstance().getTrustAllCertificateManager();
        sslContext.init(null, trustAllCerts, new SecureRandom());

        runTestAndEndup(sslContext);
    }

    
    /**
     * Test and accept self-signed certificate
     *
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     * @throws InterruptedException In case of an interrupt error
     */
    @Test
    public void httpClientTestAcceptSelfSignedCertificate() throws GeneralSecurityException, IOException, InterruptedException {
        // create self-signed certificate
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance().getSecurityManagerProvider("toolarium", "changit".toCharArray());
        assertNotNull(securityManagerProvider);

        // start echo service
        sslEchoService = startSSLEchoService(securityManagerProvider);
 
        SSLContext sslContext = SSLContext.getInstance("TLS");
        
        // use trust manager with added self-signed certificate
        sslContext.init(securityManagerProvider.getKeyManagers(), securityManagerProvider.getTrustManagers(), new SecureRandom()); 

        runTestAndEndup(sslContext);
    }

    
    /**
     * Test and accept self-signed certificate
     *
     * @throws IOException in case of a file read error
     * @throws GeneralSecurityException in case of error
     * @throws InterruptedException In case of an interrupt error
     */
    @Test
    public void httpClientTest() throws GeneralSecurityException, IOException, InterruptedException {
        // create self-signed certificate
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance().getSecurityManagerProvider("toolarium", "changit".toCharArray());
        assertNotNull(securityManagerProvider);

        // start echo service
        sslEchoService = startSSLEchoService(securityManagerProvider);
        
        // get ssl context from factory
        SSLContext sslContext = SSLContextFactory.getInstance().createSslContext(securityManagerProvider);
        
        runTestAndEndup(sslContext);
    }


    /**
     * Run test and endup
     *
     * @param sslContext the ssl context
     * @throws IOException In case of an I/O error
     * @throws InterruptedException In case of an interrupt error
     */
    protected void runTestAndEndup(SSLContext sslContext) throws IOException, InterruptedException {
        final URI uri = URI.create("https://localhost:" + sslEchoService.getPort());

        // prepare client
        HttpClient httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(10))
                .sslContext(sslContext)
                .build();
        
        // test echo service
        String requestText = "Test of java SSL write";
        HttpRequest request = HttpRequest.newBuilder()
                .POST(HttpRequest.BodyPublishers.ofString(requestText))
                .uri(uri)
                .timeout(Duration.ofSeconds(30))
                .build();
        
        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        HttpHeaders headers = response.headers();
        if (LOG.isDebugEnabled()) {
            headers.map().forEach((k, v) -> LOG.debug("{}:{}", k, v));
            LOG.debug("Response {}:\n{}", response.statusCode(), response.body());
        }
        assertEquals(requestText, response.body());

        // send stop server command: exit
        request = HttpRequest.newBuilder()
                .POST(HttpRequest.BodyPublishers.ofString("exit"))
                .uri(uri)
                .timeout(Duration.ofSeconds(30))
                .build();

        response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals("exit", response.body());
        assertTrue(sslEchoService.awaitEnd(30));
        assertFalse(sslEchoService.isRunning());
    }


    /**
     * Test createSslContext with an explicit cipher suite allow-list
     *
     * @throws GeneralSecurityException in case of error
     * @throws IOException in case of error
     */
    @Test
    public void testCreateSslContextWithCipherSuites() throws GeneralSecurityException, IOException {
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance()
                .getSecurityManagerProvider(SecurityManagerProviderFactory.DEFAULT_ALIAS, SecurityManagerProviderFactory.DEFAULT_PASSWORD.toCharArray());
        assertNotNull(securityManagerProvider);

        // AES-GCM suites are supported by all modern JVMs
        List<String> expected = Arrays.asList("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384");
        SSLContext sslContext = SSLContextFactory.getInstance().createSslContext(securityManagerProvider,
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384");
        assertNotNull(sslContext);

        // the restriction is applied to everything the context creates
        assertEquals(expected, Arrays.asList(sslContext.createSSLEngine().getEnabledCipherSuites()));
        assertEquals(expected, Arrays.asList(sslContext.createSSLEngine("localhost", 443).getEnabledCipherSuites()));
        assertEquals(expected, Arrays.asList(sslContext.getDefaultSSLParameters().getCipherSuites()));
        assertEquals(expected, Arrays.asList(sslContext.getSocketFactory().getDefaultCipherSuites()));
        try (SSLSocket socket = (SSLSocket) sslContext.getSocketFactory().createSocket()) {
            assertEquals(expected, Arrays.asList(socket.getEnabledCipherSuites()));
        }
        try (SSLServerSocket serverSocket = (SSLServerSocket) sslContext.getServerSocketFactory().createServerSocket()) {
            assertEquals(expected, Arrays.asList(serverSocket.getEnabledCipherSuites()));
        }
    }


    /**
     * Test an entirely invalid cipher suite list: the recommended suites are used, so the restriction is not lost.
     * With at least one supported suite the unknown ones are skipped.
     *
     * @throws GeneralSecurityException in case of error
     */
    @Test
    public void testCreateSslContextWithInvalidCipherSuites() throws GeneralSecurityException {
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance()
                .getSecurityManagerProvider(SecurityManagerProviderFactory.DEFAULT_ALIAS, SecurityManagerProviderFactory.DEFAULT_PASSWORD.toCharArray());
        assertNotNull(securityManagerProvider);

        final String invalidCipherSuite = "INVALID_CIPHER_SUITE_THAT_DOES_NOT_EXIST";
        SSLEngine engine = SSLContextFactory.getInstance().createSslContext(securityManagerProvider).createSSLEngine();
        String[] defaultCipherSuites = engine.getEnabledCipherSuites();
        List<String> recommended = Arrays.asList(SSLContextFactory.getInstance().getRecommendedCipherSuites());
        assertFalse(recommended.containsAll(Arrays.asList(defaultCipherSuites)));

        java.io.PrintStream standardOutput = System.out; // CHECKSTYLE IGNORE THIS LINE
        java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
        System.setOut(new java.io.PrintStream(output, true));
        SSLEngine restrictedEngine;
        try {
            restrictedEngine = SSLContextFactory.getInstance().createSslContext(securityManagerProvider, invalidCipherSuite).createSSLEngine();
        } finally {
            System.setOut(standardOutput);
        }
        assertTrue(output.toString().contains("the recommended cipher suites are used instead"), output.toString());
        assertTrue(restrictedEngine.getEnabledCipherSuites().length > 0);
        assertTrue(recommended.containsAll(Arrays.asList(restrictedEngine.getEnabledCipherSuites())));
        assertTrue(Arrays.asList("TLSv1.2", "TLSv1.3").containsAll(Arrays.asList(restrictedEngine.getEnabledProtocols())));

        SSLContextFactory.getInstance().applyCipherSuites(engine, invalidCipherSuite);
        assertArrayEquals(restrictedEngine.getEnabledCipherSuites(), engine.getEnabledCipherSuites());

        SSLContext sslContext = SSLContextFactory.getInstance().createSslContext(securityManagerProvider, invalidCipherSuite, defaultCipherSuites[0]);
        assertArrayEquals(new String[] {defaultCipherSuites[0]}, sslContext.createSSLEngine().getEnabledCipherSuites());
    }


    /**
     * Test applyCipherSuites with a valid supported suite
     *
     * @throws GeneralSecurityException in case of error
     */
    @Test
    public void testApplyCipherSuites() throws GeneralSecurityException {
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance()
                .getSecurityManagerProvider(SecurityManagerProviderFactory.DEFAULT_ALIAS, SecurityManagerProviderFactory.DEFAULT_PASSWORD.toCharArray());
        SSLContext sslContext = SSLContextFactory.getInstance().createSslContext(securityManagerProvider);
        SSLEngine engine = sslContext.createSSLEngine();

        // Pick a suite that is guaranteed to be supported
        List<String> supported = Arrays.asList(engine.getSupportedCipherSuites());
        assertFalse(supported.isEmpty());
        String firstSuite = supported.get(0);

        SSLContextFactory.getInstance().applyCipherSuites(engine, firstSuite);
        List<String> enabled = Arrays.asList(engine.getEnabledCipherSuites());
        assertTrue(enabled.contains(firstSuite));
        assertEquals(1, enabled.size());
    }


    /**
     * Test applyCipherSuites null and empty guards: engine enabled list must remain unchanged
     *
     * @throws GeneralSecurityException in case of error
     */
    @Test
    public void testApplyCipherSuitesNullAndEmptyGuards() throws GeneralSecurityException {
        ISecurityManagerProvider securityManagerProvider = SecurityManagerProviderFactory.getInstance()
                .getSecurityManagerProvider(SecurityManagerProviderFactory.DEFAULT_ALIAS, SecurityManagerProviderFactory.DEFAULT_PASSWORD.toCharArray());
        SSLContext sslContext = SSLContextFactory.getInstance().createSslContext(securityManagerProvider);
        SSLEngine engine = sslContext.createSSLEngine();

        // null engine must not throw
        SSLContextFactory.getInstance().applyCipherSuites(null, "TLS_AES_128_GCM_SHA256");

        // empty suites must not change engine
        String[] before = engine.getEnabledCipherSuites();
        SSLContextFactory.getInstance().applyCipherSuites(engine);

        assertNotNull(engine.getEnabledCipherSuites());
        assertEquals(Arrays.asList(before), Arrays.asList(engine.getEnabledCipherSuites()));
    }


    /**
     * Start SSL echo service on a free port
     *
     * @param securityManagerProvider the security manager provider
     * @return the service
     * @throws GeneralSecurityException in case of error
     * @throws IOException in case the port can not be bound
     */
    protected SSLEchoService startSSLEchoService(ISecurityManagerProvider securityManagerProvider) throws GeneralSecurityException, IOException {
        // start echo service
        SSLEchoService service = new SSLEchoService(securityManagerProvider, 0);
        Thread thread = new Thread(service);
        thread.setDaemon(true);
        thread.start();

        return service;
    }
}
