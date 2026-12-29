/*
 * ObjectIdentifier.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.pki.impl.rsa.der;

import java.io.IOException;
import java.io.Serializable;


/**
 * Represent an ISO Object Identifier.
 *
 * <P>Object Identifiers are arbitrary length hierarchical identifiers. The individual components are numbers, and they define paths from the
 * root of an ISO-managed identifier space.  You will sometimes see a string name used instead of (or in addition to) the numerical id.
 * These are synonyms for the numerical IDs, but are not widely used since most sites do not know all the requisite strings, while all
 * sites can parse the numeric forms.
 *
 * <P>So for example, JavaSoft has the sole authority to assign the meaning to identifiers below the 1.3.6.1.4.1.42.2.17 node in the
 * hierarchy, and other organizations can easily acquire the ability to assign such unique identifiers.
 * 
 * @author patrick
 */
public class ObjectIdentifier implements Serializable {
    /** use serialVersionUID from JDK 1.1. for interoperability */
    private static final long serialVersionUID = 8697030238860181294L;
    private static final int allocationQuantum = 5; // >= 2

    /*
     * To simplify, we assume no individual component of an object ID is larger than 32 bits.  Then we represent the path from the root as
     * an array that's (usually) only filled at the beginning.
     */
    private int[] components; // path from root
    private int componentLen; // how much is used.


    /**
     * Constructs an object identifier from a string. This string should be of the form 1.23.34.45.56 etc.
     * 
     * @param oid the if
     */
    public ObjectIdentifier(String oid) {
        int ch = '.';
        int start = 0;
        int end = 0;

        // Calculate length of oid
        componentLen = 0;
        while ((end = oid.indexOf(ch, start)) != -1) {
            start = end + 1;
            componentLen += 1;
        }
        componentLen += 1;
        components = new int[componentLen];

        start = 0;
        int i = 0;
        String comp = null;

        while ((end = oid.indexOf(ch, start)) != -1) {
            comp = oid.substring(start, end);
            components[i++] = Integer.valueOf(comp).intValue();
            start = end + 1;
        }
        comp = oid.substring(start);
        components[i] = Integer.valueOf(comp).intValue();
    }

    
    /**
     * Constructs an object ID from an array of integers. This is used to construct constant object IDs.
     * 
     * @param values the values
     * @throws IllegalArgumentException if the values are null
     */
    public ObjectIdentifier(int[] values) {
        if (values == null) {
            throw new IllegalArgumentException("X509.ObjectIdentifier() -- invalid components (null)");
        }

        components = values.clone();
        componentLen = values.length;
    }

    
    /**
     * Constructs an object ID from an ASN.1 encoded input stream. The encoding of the ID in the stream uses "DER", a BER/1 subset.
     * In this case, that means a triple { typeId, length, data }.
     *
     * <P><STRONG>NOTE:</STRONG>  When an exception is thrown, the input stream has not been returned to its "initial" state.
     *
     * @param in DER-encoded data holding an object ID
     * @exception IOException indicates a decoding error
     */
    public ObjectIdentifier(DERInputStream in) throws IOException {
        /*
         * Object IDs are a "universal" type, and their tag needs only
         * one byte of encoding.  Verify that the tag of this datum
         * is that of an object ID.
         *
         * Then get and check the length of the ID's encoding.  We set
         * up so that we can use in.available() to check for the end of
         * this value in the data stream.
         */
        byte typeId = (byte) in.getByte();
        if (typeId != DERValue.tag_ObjectId) {
            throw new IOException("X509.ObjectIdentifier() -- data isn't an object ID" + " (tag = " + typeId + ")");
        }
        
        // read the length first: the long form consumes more than one byte
        int length = in.getLength();
        if (length < 0 || length > in.available()) {
            throw new IOException("X509.ObjectIdentifier() -- not enough data");
        }

        int bufferEnd = in.available() - length;

        initFromEncoding(in, bufferEnd);
    }


    /**
     * Build the OID from the rest of a DER input buffer; the tag and length have been removed/verified
     * 
     * @param buf the buffer
     * @throws IOException In case of a data error
     */
    public ObjectIdentifier(DERInputBuffer buf) throws IOException {
        initFromEncoding(new DERInputStream(buf), 0);
    }

    
    /**
     * Helper function -- get the OID from a stream, after tag and length are verified.
     * 
     * @param in the stream
     * @param bufferEnd the end of the buffer
     * @throws IOException In case of a data error
     */
    private void initFromEncoding(DERInputStream in, int bufferEnd) throws IOException {
        if (in.available() <= bufferEnd) {
            throw new IOException("X509.ObjectIdentifier() -- empty object identifier");
        }

        // Now get the components ("sub IDs") one at a time. We fill a temporary buffer, resizing it as needed.
        boolean firstSubid = true;
        for (components = new int[allocationQuantum], componentLen = 0; in.available() > bufferEnd;) {
            if (firstSubid) {
                // the first two components are combined (x * 40 + y): so the value can be larger than the second component
                long component = getComponent(in, Integer.MAX_VALUE + 80L);

                /*
                 * The ISO root has three children (0, 1, 2) and those nodes
                 * aren't allowed to assign IDs larger than 39.  These rules
                 * are memorialized by some special casing in the BER encoding
                 * of object IDs ... or maybe it's vice versa.
                 *
                 * NOTE:  the allocation quantum is large enough that we know
                 * we don't have to reallocate here!
                 */
                int x;
                if (component < 40) {
                    x = 0;
                } else if (component < 80) {
                    x = 1;
                } else {
                    x = 2;
                }
                
                int y = (int) (component - (x * 40));

                components[0] = x;
                components[1] = y;
                componentLen = 2;
                firstSubid = false;

            } else {

                //Other components are encoded less exotically. The only potential trouble is the need to grow the array.
                if (componentLen >= components.length) {
                    int[] tmpComponents = new int[components.length * 2];
                    System.arraycopy(components, 0, tmpComponents, 0, components.length);
                    components = tmpComponents;
                }
                components[componentLen++] = (int) getComponent(in, Integer.MAX_VALUE);
            }
        }

        
        // Final sanity check -- if we didn't use exactly the number of bytes specified, something's quite wrong.
        if (in.available() != bufferEnd) {
            throw new IOException("X509.ObjectIdentifier() -- malformed input data");
        }
    }


    /**
     * n.b. the only public interface is DEROutputStream.putOID()
     * 
     * @param out the stream
     * @throws IllegalArgumentException if the object identifier has less than 2 components or an invalid component
     */
    void encode(DEROutputStream out) {
        if (components == null || componentLen < 2) {
            throw new IllegalArgumentException("X509.ObjectIdentifier() -- an object identifier needs at least 2 components");
        }

        for (int n = 0; n < componentLen; n++) {
            if (components[n] < 0) {
                throw new IllegalArgumentException("X509.ObjectIdentifier() -- a component must not be negative");
            }
        }

        if (components[0] > 2 || (components[0] < 2 && components[1] > 39)) {
            throw new IllegalArgumentException("X509.ObjectIdentifier() -- invalid first components: " + components[0] + "." + components[1]);
        }

        DEROutputStream bytes = new DEROutputStream();
        int i;

        // the first two components are combined into one sub identifier, which is encoded like the others (e.g. 2.999)
        putComponent(bytes, (components[0] * 40L) + components[1]);
        for (i = 2; i < componentLen; i++) {
            putComponent(bytes, components[i]);
        }

        
        // Now that we've constructed the component, encode it in the stream we were given.
        out.write(DERValue.tag_ObjectId, bytes);
    }

    
    /**
     * Tricky OID component parsing technique ... note that one bit per octet is lost, a component has at most 5 octets.
     * Also, notice this parses in big-endian format.
     *
     * @param in the stream
     * @param maxValue the maximum value
     * @return the component id
     * @throws IOException In case of a data error or if the value is larger than the maximum value
     */
    private static long getComponent(DERInputStream in, long maxValue) throws IOException {
        long retval;
        int i;
        int tmp;

        for (i = 0, retval = 0; i < 5; i++) {
            retval <<= 7;
            tmp = in.getByte();
            retval |= (tmp & 0x07f);
            if (retval > maxValue) {
                break;
            }
            if ((tmp & 0x080) == 0) {
                return retval;
            }
        }

        throw new IOException("X509.OID, component value too big");
    }

    
    /**
     * Reverse of the above routine.  Notice it needs to emit in big-endian form, so it buffers the output until it's ready. (Minimum length encoding is a DER requirement.)
     * 
     * @param out the stream
     * @param v the value
     */
    private static void putComponent(DEROutputStream out, long v) {
        long val = v;
        int i;
        byte[] buf = new byte[5]; // 32 bits need up to 5 octets with 7 bits

        for (i = 0; i < 5; i++) {
            buf[i] = (byte) (val & 0x07f);
            val >>>= 7;
            if (val == 0) {
                break;
            }
        }

        for (; i > 0; --i) {
            out.write(buf[i] | 0x080);
        }
        out.write(buf[0]);
    }

    // xxx this API should probably facilitate the JDK sort utility

    /**
     * Compares this identifier with another, for sorting purposes. An identifier does not precede itself.
     *
     * @param other identifer that may precede this one.
     * @return true iff <em>other</em> precedes this one in a particular sorting order.
     */
    public boolean precedes(ObjectIdentifier other) {
        // shorter IDs go first
        if (other == this || componentLen < other.componentLen) {
            return false;
        }
        
        if (other.componentLen < componentLen) {
            return true;
        }

        // the first different component decides, the lesser component goes first
        for (int i = 0; i < componentLen; i++) {
            if (other.components[i] != components[i]) {
                return other.components[i] < components[i];
            }
        }

        // identical IDs don't precede each other
        return false;
    }


    /**
     * @see java.lang.Object#equals(java.lang.Object)
     */
    @Override
    public boolean equals(Object other) {
        if (other instanceof ObjectIdentifier) {
            return equals((ObjectIdentifier) other);
        }
        
        return false;
    }

    
    /**
     * Compares this identifier with another, for equality.
     *
     * @param other the object to compare
     * @return true iff the names are identical.
     */
    public boolean equals(ObjectIdentifier other) {
        int i;

        if (other == this) {
            return true;
        }
        
        if (other == null || componentLen != other.componentLen) {
            return false;
        }
            
        for (i = 0; i < componentLen; i++) {
            if (components[i] != other.components[i]) {
                return false;
            }
        }
        return true;
    }

    
    /**
     * @see java.lang.Object#hashCode()
     */
    @Override
    public int hashCode() {
        return toString().hashCode();
    }

    
    /**
     * Returns a string form of the object ID.  The format is the conventional "dot" notation for such IDs, without any
     * user-friendly descriptive strings, since those strings will not be understood everywhere.
     * 
     * @return the string
     */
    @Override
    public String toString() {
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < componentLen; i++) {
            if (i != 0) {
                result.append('.');
            }
            result.append(components[i]);
        }
        return result.toString();
    }
}


