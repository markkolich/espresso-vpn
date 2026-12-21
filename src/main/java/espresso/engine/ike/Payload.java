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

package espresso.engine.ike;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;

import javax.annotation.Nullable;
import java.nio.ByteBuffer;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One IKEv2 payload: its type, critical bit, and body (everything after the 4 byte generic
 * payload header). Typed views live in {@code espresso.ike.payload}.
 *
 * <pre>
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * | Next Payload  |C|  RESERVED   |         Payload Length        |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * </pre>
 *
 * <p>{@code type}: the payload type, see {@link PayloadType}. {@code critical}: the critical bit.
 * {@code body}: the payload body.
 */
public record Payload(
        int type,
        boolean critical,
        byte[] body) {

    public static final int HEADER_LENGTH = 4;

    private static final int CRITICAL_BIT = 0x80;
    private static final int MAX_LENGTH = 0xFFFF;

    public Payload {
        checkNotNull(body, "Body cannot be null.");
    }

    public static Payload of(
            final int type,
            final byte[] body) {
        return new Payload(type, false, body);
    }

    /**
     * Writes a generic payload header.
     */
    public static void writeHeader(
            final ByteBuffer out,
            final int nextPayload,
            final boolean critical,
            final int bodyLength) {
        final int length = HEADER_LENGTH + bodyLength;
        if (length > MAX_LENGTH) {
            throw new IllegalArgumentException("Payload too long: " + length);
        }

        out.put((byte) nextPayload);
        out.put((byte) (critical ? CRITICAL_BIT : 0));
        out.putShort((short) length);
    }

    /**
     * The encoded length of a chain of payloads.
     */
    public static int encodedLength(
            final List<Payload> payloads) {
        int length = 0;
        for (final Payload payload : payloads) {
            length += HEADER_LENGTH + payload.body.length;
        }

        return length;
    }

    /**
     * Encodes a chain of payloads, each header naming the next payload's type; the last one
     * names {@code lastNext} (normally {@link PayloadType#NONE}).
     */
    public static void encodeChain(
            final ByteBuffer out,
            final List<Payload> payloads,
            final int lastNext) {
        for (int i = 0; i < payloads.size(); i++) {
            final Payload payload = payloads.get(i);
            final int next = (i + 1 < payloads.size()) ? payloads.get(i + 1).type : lastNext;
            writeHeader(out, next, payload.critical, payload.body.length);
            out.put(payload.body);
        }
    }

    /**
     * The result of parsing a payload chain: the plain payloads, and the encrypted SK payload
     * that ends the chain, if there is one.
     *
     * <p>{@code payloads}: the payloads before any SK payload. {@code encrypted}: the SK payload,
     * or null.
     */
    public record Chain(
            List<Payload> payloads,
            @Nullable Encrypted encrypted) {

        public Chain {
            checkNotNull(payloads, "Payloads cannot be null.");
        }

    }

    /**
     * An SK payload, which must be the last payload of a message.
     *
     * <p>{@code firstInnerType}: the type of the first payload inside the encrypted data.
     * {@code headerOffset}: the offset of the SK payload header within the parsed buffer.
     * {@code body}: {@code IV | ciphertext | ICV}.
     */
    public record Encrypted(
            int firstInnerType,
            int headerOffset,
            byte[] body) {

        public Encrypted {
            checkNotNull(body, "Body cannot be null.");
        }

    }

    /**
     * Parses payloads from the buffer's position to its limit, starting with {@code firstType}.
     *
     * @throws IkeParseException if a length is wrong, the chain does not end exactly at the
     *     limit, or an SK payload is not last
     */
    public static Chain parseChain(
            final ByteBuffer buffer,
            final int firstType) {
        final List<Payload> payloads = Lists.newArrayList();
        int type = firstType;
        while (type != PayloadType.NONE) {
            if (buffer.remaining() < HEADER_LENGTH) {
                throw new IkeParseException("Truncated payload header for type " + type);
            }

            final int headerOffset = buffer.position();
            final int next = Byte.toUnsignedInt(buffer.get());
            final boolean critical = (buffer.get() & CRITICAL_BIT) != 0;
            final int length = Short.toUnsignedInt(buffer.getShort());
            if (length < HEADER_LENGTH || length - HEADER_LENGTH > buffer.remaining()) {
                throw new IkeParseException("Payload type " + type + " has invalid length " + length);
            }

            final byte[] body = new byte[length - HEADER_LENGTH];
            buffer.get(body);

            if (type == PayloadType.SK) {
                if (buffer.hasRemaining()) {
                    throw new IkeParseException("SK payload is not the last payload");
                }

                return new Chain(ImmutableList.copyOf(payloads), new Encrypted(next, headerOffset, body));
            }

            payloads.add(new Payload(type, critical, body));
            type = next;
        }

        if (buffer.hasRemaining()) {
            throw new IkeParseException(buffer.remaining() + " trailing bytes after the last payload");
        }

        return new Chain(ImmutableList.copyOf(payloads), null);
    }

}
