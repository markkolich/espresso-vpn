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
import espresso.engine.ike.NotifyType;

import java.nio.ByteBuffer;
import java.util.Arrays;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The Notify payload (RFC 7296 3.10).
 *
 * <p>{@code protocolId}: the protocol the SPI belongs to, or 0. {@code spi}: the SPI, usually
 * empty. {@code type}: the notify message type, see {@link NotifyType}. {@code data}: the
 * notification data.
 */
public record NotifyPayload(
        int protocolId,
        byte[] spi,
        int type,
        byte[] data) {

    private static final int FIXED_LENGTH = 4;

    public NotifyPayload {
        checkNotNull(spi, "SPI cannot be null.");
        checkNotNull(data, "Data cannot be null.");
    }

    public static NotifyPayload of(
            final int type,
            final byte[] data) {
        return new NotifyPayload(0, new byte[0], type, data);
    }

    public static NotifyPayload of(
            final int type) {
        return of(type, new byte[0]);
    }

    public static NotifyPayload parse(
            final byte[] body) {
        if (body.length < FIXED_LENGTH) {
            throw new IkeParseException("Truncated Notify payload");
        }

        final ByteBuffer buffer = ByteBuffer.wrap(body);
        final int protocolId = Byte.toUnsignedInt(buffer.get());
        final int spiSize = Byte.toUnsignedInt(buffer.get());
        final int type = Short.toUnsignedInt(buffer.getShort());
        if (FIXED_LENGTH + spiSize > body.length) {
            throw new IkeParseException("Notify SPI overruns the payload");
        }

        return new NotifyPayload(protocolId,
                Arrays.copyOfRange(body, FIXED_LENGTH, FIXED_LENGTH + spiSize),
                type,
                Arrays.copyOfRange(body, FIXED_LENGTH + spiSize, body.length));
    }

    public byte[] encode() {
        return ByteBuffer.allocate(FIXED_LENGTH + spi.length + data.length)
                .put((byte) protocolId)
                .put((byte) spi.length)
                .putShort((short) type)
                .put(spi)
                .put(data)
                .array();
    }

}
