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

package espresso.engine.ike.payload;

import espresso.engine.ike.IkeParseException;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The Identification payloads, IDi and IDr (RFC 7296 3.5).
 *
 * <p>{@code idType}: the ID type, e.g. {@link #ID_FQDN}. {@code data}: the identification data.
 */
public record IdPayload(
        int idType,
        byte[] data) {

    public static final int ID_IPV4_ADDR = 1;
    public static final int ID_FQDN = 2;
    public static final int ID_RFC822_ADDR = 3;
    public static final int ID_IPV6_ADDR = 5;
    public static final int ID_KEY_ID = 11;

    private static final int FIXED_LENGTH = 4;
    private static final int IPV4_LENGTH = 4;

    public IdPayload {
        checkNotNull(data, "Data cannot be null.");
    }

    public static IdPayload parse(
            final byte[] body) {
        if (body.length < FIXED_LENGTH) {
            throw new IkeParseException("Truncated ID payload");
        }

        return new IdPayload(Byte.toUnsignedInt(body[0]), Arrays.copyOfRange(body, FIXED_LENGTH, body.length));
    }

    /**
     * An ID for a configured identity string: an IPv4 address literal becomes ID_IPV4_ADDR, one
     * containing {@code @} becomes ID_RFC822_ADDR, anything else ID_FQDN.
     */
    public static IdPayload forIdentity(
            final String identity) {
        if (identity.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            try {
                return new IdPayload(ID_IPV4_ADDR, InetAddress.getByName(identity).getAddress());
            } catch (final UnknownHostException e) {
                throw new IllegalArgumentException("Invalid IPv4 identity: " + identity, e);
            }
        }

        final int type = identity.contains("@") ? ID_RFC822_ADDR : ID_FQDN;
        return new IdPayload(type, identity.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * The identity as a string, for matching against configuration and for logs.
     */
    public String identity() {
        if (idType == ID_IPV4_ADDR && data.length == IPV4_LENGTH) {
            return Byte.toUnsignedInt(data[0]) + "." + Byte.toUnsignedInt(data[1]) + "."
                    + Byte.toUnsignedInt(data[2]) + "." + Byte.toUnsignedInt(data[3]);
        }

        return new String(data, StandardCharsets.UTF_8);
    }

    /**
     * The payload body, which is what the AUTH computation MACs ("RestOfIDPayload").
     */
    public byte[] encode() {
        return ByteBuffer.allocate(FIXED_LENGTH + data.length)
                .put((byte) idType)
                .put(new byte[FIXED_LENGTH - 1])
                .put(data)
                .array();
    }

}
