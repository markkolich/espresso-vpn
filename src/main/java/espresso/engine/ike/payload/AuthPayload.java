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

import java.nio.ByteBuffer;
import java.util.Arrays;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The Authentication payload (RFC 7296 3.8).
 *
 * <p>{@code method}: the authentication method, e.g. {@link #SHARED_KEY}. {@code data}: the
 * authentication data.
 */
public record AuthPayload(
        int method,
        byte[] data) {

    public static final int SHARED_KEY = 2;

    private static final int FIXED_LENGTH = 4;

    public AuthPayload {
        checkNotNull(data, "Data cannot be null.");
    }

    public static AuthPayload parse(
            final byte[] body) {
        if (body.length < FIXED_LENGTH) {
            throw new IkeParseException("Truncated AUTH payload");
        }

        return new AuthPayload(Byte.toUnsignedInt(body[0]), Arrays.copyOfRange(body, FIXED_LENGTH, body.length));
    }

    public byte[] encode() {
        return ByteBuffer.allocate(FIXED_LENGTH + data.length)
                .put((byte) method)
                .put(new byte[FIXED_LENGTH - 1])
                .put(data)
                .array();
    }

}
