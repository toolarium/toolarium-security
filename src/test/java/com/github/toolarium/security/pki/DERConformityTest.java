/*
 * DERConformityTest.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.pki;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.toolarium.security.pki.impl.rsa.data.BigInt;
import com.github.toolarium.security.pki.impl.rsa.der.DERIndefLenConverter;
import com.github.toolarium.security.pki.impl.rsa.der.DERInputStream;
import com.github.toolarium.security.pki.impl.rsa.der.DEROutputStream;
import com.github.toolarium.security.pki.impl.rsa.der.DERValue;
import com.github.toolarium.security.pki.impl.rsa.der.ObjectIdentifier;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.Locale;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Test;


/**
 * Tests that the DER classes read and write values as defined by the standard and as other implementations do.
 *
 * @author patrick
 */
public class DERConformityTest {
    private static final String NON_ASCII = "Zürich";
    private static final String NOON_2020 = "2020-01-01T12:00:00Z";


    /**
     * Constructor for DERConformityTest
     */
    public DERConformityTest() {
        // NOP
    }


    /**
     * An UTF8String is written with the tag 0x0C, as other implementations do.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testUTF8String() throws IOException {
        byte[] expected = new DERUTF8String(NON_ASCII).getEncoded();
        DEROutputStream out = new DEROutputStream();
        out.putUTF8String(NON_ASCII);
        assertArrayEquals(expected, out.toByteArray());
        assertEquals(NON_ASCII, new DERInputStream(expected).getUTF8String());
        assertEquals(NON_ASCII, new DERInputStream(expected).getDERValue().getAsString());
    }


    /**
     * The time zone offset is subtracted if the local time is ahead of UTC and added otherwise.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testTimeZoneOffset() throws IOException {
        assertEquals(date("2020-01-01T11:00:00Z"), readUTCTime("200101120000+0100"));
        assertEquals(date("2020-01-01T17:30:00Z"), readUTCTime("200101120000-0530"));
        assertEquals(date("2020-01-01T11:00:00Z"), readGeneralizedTime("20200101120000+0100"));
        assertEquals(date("2020-01-01T17:30:00Z"), readGeneralizedTime("20200101120000-0530"));
    }


    /**
     * Parsed times have no milliseconds, also before 1970.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testTimeWithoutMilliseconds() throws IOException {
        assertEquals(date("2099-01-01T00:00:00Z"), readGeneralizedTime("20990101000000Z"));
        assertEquals(date("1960-01-01T00:00:01Z"), readGeneralizedTime("19600101000001Z"));
        assertEquals(date("1960-01-01T00:00:01Z"), readUTCTime("600101000001Z"));
    }


    /**
     * The two digit year of an UTC time covers 1950 to 2049, other years are not written.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testUTCTimeCentury() throws IOException {
        assertEquals(date("1950-01-01T00:00:00Z"), readUTCTime("500101000000Z"));
        assertEquals(date("2049-12-31T23:59:59Z"), readUTCTime("491231235959Z"));

        for (String time : new String[] {"1950-01-01T00:00:00Z", "2049-12-31T23:59:59Z"}) {
            DEROutputStream out = new DEROutputStream();
            out.putUTCTime(date(time));
            assertEquals(date(time), new DERInputStream(out.toByteArray()).getUTCTime());
        }

        for (String time : new String[] {"1949-12-31T23:59:59Z", "2050-01-01T00:00:00Z", "2060-06-01T00:00:00Z"}) {
            DEROutputStream out = new DEROutputStream();
            assertThrows(IOException.class, () -> out.putUTCTime(date(time)), time);
            assertEquals(0, out.size());
        }
    }


    /**
     * Times do not depend on the calendar of the default locale.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testTimeWithOtherDefaultLocale() throws IOException {
        Locale defaultLocale = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("th-TH")); // Buddhist calendar
            DEROutputStream utcTime = new DEROutputStream();
            utcTime.putUTCTime(date(NOON_2020));
            assertArrayEquals(createValue(DERValue.tag_UtcTime, "200101120000Z"), utcTime.toByteArray());
            assertEquals(date(NOON_2020), new DERInputStream(utcTime.toByteArray()).getUTCTime());

            DEROutputStream generalizedTime = new DEROutputStream();
            generalizedTime.putGeneralizedTime(date(NOON_2020));
            assertArrayEquals(createValue(DERValue.tag_GeneralizedTime, "20200101120000Z"), generalizedTime.toByteArray());
            assertEquals(date(NOON_2020), new DERInputStream(generalizedTime.toByteArray()).getGeneralizedTime());
        } finally {
            Locale.setDefault(defaultLocale);
        }
    }


    /**
     * Lengths which are not in the shortest form are converted correctly inside of indefinite-length sections.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testNonMinimalLengthInIndefiniteLength() throws IOException {
        byte[] data = {0x30, (byte) 0x80, 0x04, (byte) 0x82, 0x00, 0x01, 0x41, 0x00, 0x00};
        assertArrayEquals(new byte[] {0x30, 0x03, 0x04, 0x01, 0x41}, new DERIndefLenConverter().convert(data));

        byte[] nested = {0x30, (byte) 0x80, 0x30, (byte) 0x80, 0x04, (byte) 0x81, 0x01, 0x41, 0x00, 0x00, 0x02, (byte) 0x83, 0x00, 0x00, 0x01, 0x09, 0x00, 0x00};
        assertArrayEquals(new byte[] {0x30, 0x08, 0x30, 0x03, 0x04, 0x01, 0x41, 0x02, 0x01, 0x09}, new DERIndefLenConverter().convert(nested));
    }


    /**
     * Empty strings at the end of the data can be read.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testEmptyStrings() throws IOException {
        assertEquals(0, new DERInputStream(new byte[] {DERValue.tag_OctetString, 0x00}).getOctetString().length);
        assertEquals("", new DERInputStream(new byte[] {DERValue.tag_UTF8String, 0x00}).getUTF8String());
        assertEquals("", new DERInputStream(new byte[] {DERValue.tag_PrintableString, 0x00}).getPrintableString());
        new DERInputStream(new byte[0]).getBytes(new byte[0]);
        assertThrows(IOException.class, () -> new DERInputStream(new byte[0]).getBytes(new byte[1]));
    }


    /**
     * Components of an object identifier up to the maximum integer value are written and read, larger ones are rejected.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testLargeObjectIdentifierComponents() throws IOException {
        for (String oid : new String[] {"1.2.268435455", "1.2.268435456", "1.2.2147483647.5", "2.999.1", "2.2147483647"}) {
            byte[] expected = new ASN1ObjectIdentifier(oid).getEncoded();
            DEROutputStream out = new DEROutputStream();
            out.putOID(new ObjectIdentifier(oid));
            assertArrayEquals(expected, out.toByteArray(), oid);
            assertEquals(oid, new DERInputStream(expected).getOID().toString());
        }

        byte[] tooLarge = new ASN1ObjectIdentifier("1.2.2147483648").getEncoded();
        assertThrows(IOException.class, () -> new DERInputStream(tooLarge).getOID());
        assertThrows(IllegalArgumentException.class, () -> new DEROutputStream().putOID(new ObjectIdentifier(new int[] {1, 2, -1})));
        assertThrows(IllegalArgumentException.class, () -> new DEROutputStream().putOID(new ObjectIdentifier("1.40")));
        assertThrows(IllegalArgumentException.class, () -> new DEROutputStream().putOID(new ObjectIdentifier("3.1")));
    }


    /**
     * The first different component decides the order of object identifiers.
     */
    @Test
    public void testObjectIdentifierOrder() {
        ObjectIdentifier first = new ObjectIdentifier("1.2.5");
        ObjectIdentifier second = new ObjectIdentifier("1.3.4");
        assertTrue(second.precedes(first));
        assertFalse(first.precedes(second));
        assertFalse(first.precedes(new ObjectIdentifier("1.2.5")));
    }


    /**
     * Negative and too large values are rejected.
     */
    @Test
    public void testBigIntRange() {
        assertThrows(IllegalArgumentException.class, () -> new BigInt(-1));
        assertEquals(Integer.MAX_VALUE, new BigInt(Integer.MAX_VALUE).toInt());
        assertEquals(255, new BigInt(255).toInt());
        assertThrows(NumberFormatException.class, () -> new BigInt(new byte[] {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF}).toInt());
        assertEquals(1, new BigInt(new byte[] {0, 0, 0, 0, 1}).toInt());
    }


    /**
     * The comparison is numeric, leading zeros have no effect.
     */
    @Test
    public void testBigIntEquals() {
        assertEquals(new BigInt(0), new BigInt(BigInteger.ZERO));
        assertEquals(new BigInt(0).hashCode(), new BigInt(BigInteger.ZERO).hashCode());
        assertEquals(new BigInt(0), new BigInt(new byte[] {0, 0}));
        assertEquals(new BigInt(5), new BigInt(new byte[] {0, 5}));
        assertNotEquals(new BigInt(5), new BigInt(new byte[] {5, 0}));
        assertEquals(0, new BigInt(0).toInt());
    }


    /**
     * Characters which can not be encoded are rejected and nothing is written.
     *
     * @throws IOException in case of error
     */
    @Test
    public void testCharactersNotEncodable() throws IOException {
        DEROutputStream out = new DEROutputStream();
        assertThrows(IOException.class, () -> out.putPrintableString(NON_ASCII));
        assertThrows(IOException.class, () -> out.putT61String(NON_ASCII));
        assertThrows(IOException.class, () -> out.putIA5String(NON_ASCII));
        assertEquals(0, out.size());
        assertThrows(IllegalArgumentException.class, () -> new DERValue(NON_ASCII));

        out.putBMPString(NON_ASCII);
        assertEquals(NON_ASCII, new DERInputStream(out.toByteArray()).getBMPString());
        assertEquals("Zurich", new DERValue("Zurich").getPrintableString());
    }


    /**
     * Read an UTC time.
     *
     * @param time the encoded time
     * @return the date
     * @throws IOException in case of error
     */
    private Date readUTCTime(String time) throws IOException {
        return new DERInputStream(createValue(DERValue.tag_UtcTime, time)).getUTCTime();
    }


    /**
     * Read a generalized time.
     *
     * @param time the encoded time
     * @return the date
     * @throws IOException in case of error
     */
    private Date readGeneralizedTime(String time) throws IOException {
        return new DERInputStream(createValue(DERValue.tag_GeneralizedTime, time)).getGeneralizedTime();
    }


    /**
     * Create a date.
     *
     * @param time the ISO 8601 time
     * @return the date
     */
    private Date date(String time) {
        return Date.from(Instant.parse(time));
    }


    /**
     * Create an encoded value.
     *
     * @param tag the tag
     * @param content the content
     * @return the encoding
     */
    private byte[] createValue(byte tag, String content) {
        byte[] data = content.getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        out.write(data.length);
        out.write(data, 0, data.length);
        return out.toByteArray();
    }
}
