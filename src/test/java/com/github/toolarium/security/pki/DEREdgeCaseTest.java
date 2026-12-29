/*
 * DEREdgeCaseTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.pki;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.pki.impl.rsa.data.BigInt;
import com.github.toolarium.security.pki.impl.rsa.der.DERInputStream;
import com.github.toolarium.security.pki.impl.rsa.der.DEROutputStream;
import com.github.toolarium.security.pki.impl.rsa.der.DERValue;
import com.github.toolarium.security.pki.impl.rsa.der.ObjectIdentifier;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;


/**
 * Test the DER parser with invalid and unusual data.
 *
 * @author patrick
 */
public class DEREdgeCaseTest {

    /**
     * Data which was misread before is rejected.
     */
    @Test
    public void testInvalidData() {
        // a tag with several bytes
        assertThrows(IOException.class, () -> new DERValue(new ByteArrayInputStream(new byte[] {(byte) 0x9F, 0x1F, 0x01, 0x00})));
        assertThrows(IOException.class, () -> new DERInputStream(new byte[] {(byte) 0x9F, 0x1F, 0x01, 0x00}).getDERValue());
        // data after an indefinite length
        assertThrows(IOException.class, () -> new DERValue(new ByteArrayInputStream(new byte[] {0x30, (byte) 0x80, 0x00, 0x00, 0x02, 0x01, 0x07})));
        assertThrows(IOException.class, () -> new DERValue(new ByteArrayInputStream(new byte[0])));
        // a claimed length of 32 MB without data: only small blocks are requested
        final int[] maxRequest = new int[1];
        ByteArrayInputStream in = new ByteArrayInputStream(new byte[] {0x04, (byte) 0x84, 0x02, 0x00, 0x00, 0x00}) {
            /**
             * @see java.io.ByteArrayInputStream#read(byte[], int, int)
             */
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                maxRequest[0] = Math.max(maxRequest[0], len);
                return super.read(b, off, len);
            }
        };
        assertThrows(IOException.class, () -> new DERValue(in));
        assertTrue(maxRequest[0] > 0 && maxRequest[0] <= 4096);
        // a negative length
        assertThrows(IOException.class, () -> new DERInputStream(new byte[] {0x04, 0x00}).subStream(-1, true));
        assertThrows(IllegalArgumentException.class, () -> new DEROutputStream().writeImplicit((byte) 0x81, new DEROutputStream()));
        assertThrows(IllegalArgumentException.class, () -> new ObjectIdentifier((int[]) null));
    }


    /**
     * Impossible days are rejected.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testInvalidDate() throws Exception {
        assertEquals(1709164800000L, new DERInputStream(encodeTime("240229000000Z")).getUTCTime().getTime());
        assertThrows(IOException.class, () -> new DERInputStream(encodeTime("230229000000Z")).getUTCTime());
        assertThrows(IOException.class, () -> new DERInputStream(encodeTime("240231000000Z")).getUTCTime());
    }


    /**
     * A larger value is read completely from a stream.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testLargeValue() throws Exception {
        byte[] content = new byte[10000];
        content[content.length - 1] = 1;
        byte[] encoded = new DERValue(DERValue.tag_OctetString, content).toByteArray();
        assertArrayEquals(content, new DERValue(new ByteArrayInputStream(encoded)).getOctetString());
    }


    /**
     * Compare with null, large arrays and long object identifiers.
     */
    @Test
    public void testData() {
        assertFalse(new ObjectIdentifier("1.2.3").equals((ObjectIdentifier) null));
        assertFalse(new BigInt(new byte[] {1}).equals((BigInt) null));
        assertEquals("1.2.840.113549.1.1.1", new ObjectIdentifier("1.2.840.113549.1.1.1").toString());
    }


    /**
     * Get the null, empty and line break handling of the PEM format.
     *
     * @throws Exception in case of error
     */
    @Test
    public void testFormat() throws Exception {
        com.github.toolarium.security.pki.util.PKIUtil util = com.github.toolarium.security.pki.util.PKIUtil.getInstance();
        assertNull(util.formatBuffer((String) null, 4, "S", "E"));
        assertNull(util.normalizeBuffer((String) null, "S", "E"));
        assertEquals("S\nabcd\nE", util.formatBuffer("abcd\r\n", 4, "S", "E"));
        assertEquals("S\nabcd\nef\nE", util.formatBuffer("abcdef", 4, "S", "E"));
        assertThrows(IllegalArgumentException.class, () -> util.formatBuffer("abcd", 0, "S", "E"));

        StringBuilder message = new StringBuilder();
        util.processCertificate(message::append, null);
        assertEquals("There is no X.509 certificate!", message.toString());

        assertNull(KeyConverterFactory.getInstance().getConverter("RSA").getPrivateKey((byte[]) null));
        assertThrows(IllegalArgumentException.class, () -> KeyConverterFactory.getInstance().getConverter((KeyConverterFactory.Types) null));
    }


    /**
     * Encode a UTC time.
     *
     * @param time the time
     * @return the encoded time
     */
    private byte[] encodeTime(String time) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x17);
        out.write(time.length());
        byte[] content = time.getBytes(StandardCharsets.US_ASCII);
        out.write(content, 0, content.length);
        return out.toByteArray();
    }
}
