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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import espresso.engine.ike.IkeParseException;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The Configuration payload (RFC 7296 3.15), which hands the client its virtual IP and DNS.
 *
 * <p>{@code cfgType}: {@link #CFG_REQUEST}, {@link #CFG_REPLY}, . {@code attributes}: the
 * configuration attributes.
 */
public record CpPayload(
        int cfgType,
        List<Attribute> attributes) {

    public static final int CFG_REQUEST = 1;
    public static final int CFG_REPLY = 2;

    public static final int INTERNAL_IP4_ADDRESS = 1;
    public static final int INTERNAL_IP4_NETMASK = 2;
    public static final int INTERNAL_IP4_DNS = 3;

    private static final int FIXED_LENGTH = 4;
    private static final int ATTRIBUTE_HEADER_LENGTH = 4;
    private static final int ATTRIBUTE_TYPE_MASK = 0x7FFF;

    public CpPayload {
        checkNotNull(attributes, "Attributes cannot be null.");
    }

    /**
     * One configuration attribute.
     *
     * <p>{@code type}: the attribute type. {@code value}: the value; empty in a request asking for
     * "any".
     */
    public record Attribute(
            int type,
            byte[] value) {

        public Attribute {
            checkNotNull(value, "Value cannot be null.");
        }

    }

    public boolean requests(
            final int attributeType) {
        return attributes.stream().anyMatch(a -> a.type() == attributeType);
    }

    public static CpPayload parse(
            final byte[] body) {
        // Shorter, position() below threw IllegalArgumentException, which escaped as a bug.
        if (body.length < FIXED_LENGTH) {
            throw new IkeParseException("CP payload of " + body.length + " bytes");
        }

        try {
            final ByteBuffer buffer = ByteBuffer.wrap(body);
            final int cfgType = Byte.toUnsignedInt(buffer.get());
            buffer.position(FIXED_LENGTH);
            final List<Attribute> attributes = Lists.newArrayList();
            while (buffer.hasRemaining()) {
                final int type = Short.toUnsignedInt(buffer.getShort()) & ATTRIBUTE_TYPE_MASK;
                final int length = Short.toUnsignedInt(buffer.getShort());
                if (length > buffer.remaining()) {
                    throw new IkeParseException("Configuration attribute overruns the payload");
                }

                final byte[] value = new byte[length];
                buffer.get(value);
                attributes.add(new Attribute(type, value));
            }

            return new CpPayload(cfgType, ImmutableList.copyOf(attributes));
        } catch (final BufferUnderflowException e) {
            throw new IkeParseException("Truncated CP payload");
        }
    }

    public byte[] encode() {
        int length = FIXED_LENGTH;
        for (final Attribute attribute : attributes) {
            length += ATTRIBUTE_HEADER_LENGTH + attribute.value().length;
        }

        final ByteBuffer out = ByteBuffer.allocate(length);
        out.put((byte) cfgType);
        out.put(new byte[FIXED_LENGTH - 1]);
        for (final Attribute attribute : attributes) {
            out.putShort((short) attribute.type());
            out.putShort((short) attribute.value().length);
            out.put(attribute.value());
        }

        return out.array();
    }

}
