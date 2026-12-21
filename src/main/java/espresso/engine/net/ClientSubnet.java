/*
 * Copyright (c) 2027 Mark S. Kolich
 * https://mark.koli.ch
 *
 * Permission is hereby granted, free of charge, to any person
 * obtaining a copy of this software and associated documentation
 * files (the "Software"), to deal in the Software without
 * restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following
 * conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
 * OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
 * HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
 * WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

package espresso.engine.net;

import javax.annotation.Nullable;
import java.util.Arrays;

import static com.google.common.base.Preconditions.checkNotNull;
import static espresso.engine.crypto.Bytes.u16;

/**
 * Names each device in the DNS queries Espresso forwards from the gateway, with an EDNS Client
 * Subnet option (RFC 7871) carrying its VPN address. Every VPN device's DNS reaches the resolver
 * from this host's own address; with the option, a resolver that reads it can tell the
 * devices apart.
 *
 * <p>A query with an OPT record gets the option added to it, replacing any Client Subnet option
 * of the device's own: a device mustn't name another. A query without one, as most of Apple's
 * are, gets an OPT record offering 512 bytes, as much as a query without EDNS accepts, so the
 * answer is no larger than it would have been; the OPT record the resolver then answers with is
 * taken out of the answer ({@link #withoutOpt}), since a device that sent none mustn't get one
 * (RFC 6891 7).
 *
 * <p>Anything unusual is left as it is: a query that isn't a plain standard query, an OPT record
 * that isn't the last record (it would be before a TSIG signature, which changing the query would
 * break), or anything malformed. Reads untrusted bytes: every length is checked.
 */
/* package */ final class ClientSubnet {

    /* package */ static final int OPTION_CODE = 8;

    private static final int HEADER_LENGTH = 12;
    private static final int FLAGS_OFFSET = 2;
    private static final int QDCOUNT_OFFSET = 4;
    private static final int ANCOUNT_OFFSET = 6;
    private static final int NSCOUNT_OFFSET = 8;
    private static final int ARCOUNT_OFFSET = 10;
    private static final int QR = 0x8000;
    private static final int OPCODE_MASK = 0x7800;
    private static final int TYPE_OPT = 41;
    private static final int QUESTION_FIXED_LENGTH = 4;
    private static final int RECORD_FIXED_LENGTH = 10;
    private static final int OPTION_HEADER_LENGTH = 4;
    private static final int POINTER = 0xC0;
    private static final int MAX_LABEL = 63;
    private static final int MAX_SHORT = 0xFFFF;
    private static final int BYTE = 0xFF;

    /**
     * What a query without EDNS accepts over UDP (RFC 1035), offered in an OPT record Espresso adds.
     */
    private static final int UDP_PAYLOAD_WITHOUT_EDNS = 512;
    private static final int FAMILY_IPV4 = 1;
    private static final int IPV4_PREFIX = 32;

    /**
     * The option itself: code, length, family, source and scope prefix lengths, and the address.
     */
    private static final int OPTION_LENGTH = OPTION_HEADER_LENGTH + 4 + 4;

    /**
     * A query with the device named in it.
     *
     * <p>{@code query}: the query to send. {@code optAdded}: whether it got an OPT record it didn't
     * have, to be taken out of the answer.
     */
    /* package */ record Tagged(
            byte[] query,
            boolean optAdded) {

        /* package */ Tagged {
            checkNotNull(query, "Query cannot be null.");
        }

    }

    private ClientSubnet() {
    }

    /**
     * {@code query} with a Client Subnet option naming {@code clientIp}, or null to send it as it
     * is.
     */
    @Nullable
    /* package */ static Tagged tag(
            final byte[] query,
            final int clientIp) {
        if (!isPlainQuery(query)) {
            return null;
        }

        final int additional = u16(query, ARCOUNT_OFFSET);
        final int questionEnd = skipName(query, HEADER_LENGTH) + QUESTION_FIXED_LENGTH;
        if (questionEnd < QUESTION_FIXED_LENGTH || questionEnd > query.length) {
            return null;
        }

        if (additional == 0) {
            if (questionEnd != query.length) {
                return null;
            }

            final byte[] tagged = Arrays.copyOf(query, query.length + 1 + RECORD_FIXED_LENGTH + OPTION_LENGTH);
            int offset = query.length;
            // The root name, then TYPE, CLASS (the UDP payload size), TTL (all zero) and RDLENGTH.
            tagged[offset++] = 0;
            offset = put16(tagged, offset, TYPE_OPT);
            offset = put16(tagged, offset, UDP_PAYLOAD_WITHOUT_EDNS);
            offset += 4;
            offset = put16(tagged, offset, OPTION_LENGTH);
            writeOption(tagged, offset, clientIp);
            put16(tagged, ARCOUNT_OFFSET, 1);
            return new Tagged(tagged, true);
        }

        if (additional != 1) {
            return null;
        }

        // The one additional record must be an OPT record, owned by the root, and the last thing in
        // the query.
        if (questionEnd + 1 + RECORD_FIXED_LENGTH > query.length || query[questionEnd] != 0
                || u16(query, questionEnd + 1) != TYPE_OPT) {
            return null;
        }

        final int rdlengthOffset = questionEnd + 1 + RECORD_FIXED_LENGTH - 2;
        final int rdata = rdlengthOffset + 2;
        final int rdlength = u16(query, rdlengthOffset);
        if (rdata + rdlength != query.length) {
            return null;
        }

        return withClientSubnetOption(query, rdlengthOffset, rdata, rdlength, clientIp);
    }

    /**
     * {@code response} without its OPT record, if that is its last record; else as it is.
     */
    /* package */ static byte[] withoutOpt(
            final byte[] response) {
        if (response.length < HEADER_LENGTH || (u16(response, FLAGS_OFFSET) & QR) == 0
                || u16(response, ARCOUNT_OFFSET) == 0) {
            return response;
        }

        int offset = HEADER_LENGTH;
        for (int i = 0; i < u16(response, QDCOUNT_OFFSET); i++) {
            offset = skipName(response, offset);
            if (offset < 0 || offset + QUESTION_FIXED_LENGTH > response.length) {
                return response;
            }

            offset += QUESTION_FIXED_LENGTH;
        }

        final int records = u16(response, ANCOUNT_OFFSET) + u16(response, NSCOUNT_OFFSET)
                + u16(response, ARCOUNT_OFFSET);
        int last = -1;
        int lastType = -1;
        for (int i = 0; i < records; i++) {
            last = offset;
            offset = skipName(response, offset);
            if (offset < 0 || offset + RECORD_FIXED_LENGTH > response.length) {
                return response;
            }

            lastType = u16(response, offset);
            offset += RECORD_FIXED_LENGTH + u16(response, offset + RECORD_FIXED_LENGTH - 2);
            if (offset > response.length) {
                return response;
            }
        }

        if (lastType != TYPE_OPT || offset != response.length) {
            return response;
        }

        final byte[] stripped = Arrays.copyOf(response, last);
        put16(stripped, ARCOUNT_OFFSET, u16(response, ARCOUNT_OFFSET) - 1);

        return stripped;
    }

    /**
     * Whether {@code query} is a standard query (not a response, opcode 0) with one question and
     * no answer or authority records.
     */
    private static boolean isPlainQuery(
            final byte[] query) {
        if (query.length < HEADER_LENGTH || (u16(query, FLAGS_OFFSET) & (QR | OPCODE_MASK)) != 0) {
            return false;
        }

        return u16(query, QDCOUNT_OFFSET) == 1 && u16(query, ANCOUNT_OFFSET) == 0
                && u16(query, NSCOUNT_OFFSET) == 0;
    }

    /**
     * {@code query}, whose OPT record is its last record with its RDATA from {@code rdata} to the
     * end, with that record's options kept but for any Client Subnet option of the device's own,
     * and one naming {@code clientIp} added; null if the options are malformed or would no longer
     * fit.
     */
    @Nullable
    private static Tagged withClientSubnetOption(
            final byte[] query,
            final int rdlengthOffset,
            final int rdata,
            final int rdlength,
            final int clientIp) {
        // Its options, without any Client Subnet option of the device's own.
        final byte[] kept = new byte[rdlength];
        int keptLength = 0;
        int offset = rdata;
        while (offset < query.length) {
            if (offset + OPTION_HEADER_LENGTH > query.length) {
                return null;
            }

            final int length = OPTION_HEADER_LENGTH + u16(query, offset + 2);
            if (offset + length > query.length) {
                return null;
            }

            if (u16(query, offset) != OPTION_CODE) {
                System.arraycopy(query, offset, kept, keptLength, length);
                keptLength += length;
            }

            offset += length;
        }

        final int newRdlength = keptLength + OPTION_LENGTH;
        if (newRdlength > MAX_SHORT) {
            return null;
        }

        final byte[] tagged = new byte[rdata + newRdlength];
        System.arraycopy(query, 0, tagged, 0, rdata);
        put16(tagged, rdlengthOffset, newRdlength);
        System.arraycopy(kept, 0, tagged, rdata, keptLength);
        writeOption(tagged, rdata + keptLength, clientIp);

        return new Tagged(tagged, false);
    }

    private static void writeOption(
            final byte[] out,
            final int offset,
            final int clientIp) {
        int at = put16(out, offset, OPTION_CODE);
        at = put16(out, at, OPTION_LENGTH - OPTION_HEADER_LENGTH);
        at = put16(out, at, FAMILY_IPV4);
        out[at++] = (byte) IPV4_PREFIX;
        // The scope prefix length, zero in a query.
        out[at++] = 0;
        out[at++] = (byte) (clientIp >>> 24);
        out[at++] = (byte) (clientIp >>> 16);
        out[at++] = (byte) (clientIp >>> 8);
        out[at] = (byte) clientIp;
    }

    /**
     * Where the name at {@code offset} ends, or -1 if it runs past the end or isn't a name.
     */
    private static int skipName(
            final byte[] message,
            final int offset) {
        int position = offset;
        while (position < message.length) {
            final int label = message[position] & BYTE;
            if (label == 0) {
                return position + 1;
            }

            if ((label & POINTER) == POINTER) {
                return position + 2 <= message.length ? position + 2 : -1;
            }

            if (label > MAX_LABEL) {
                return -1;
            }

            position += 1 + label;
        }

        return -1;
    }

    private static int put16(
            final byte[] bytes,
            final int offset,
            final int value) {
        bytes[offset] = (byte) (value >>> 8);
        bytes[offset + 1] = (byte) value;

        return offset + 2;
    }

}
