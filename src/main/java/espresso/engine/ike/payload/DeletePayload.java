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

import java.nio.ByteBuffer;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The Delete payload (RFC 7296 3.11).
 *
 * <p>{@code protocolId}: {@link SaPayload#PROTOCOL_IKE} (no SPIs) or
 * {@link SaPayload#PROTOCOL_ESP}. {@code spis}: the SPIs being deleted: for ESP, the sender's
 * inbound SPIs.
 */
public record DeletePayload(
        int protocolId,
        List<Integer> spis) {

    private static final int FIXED_LENGTH = 4;
    private static final int ESP_SPI_LENGTH = 4;

    public DeletePayload {
        checkNotNull(spis, "SPIs cannot be null.");
    }

    public static DeletePayload parse(
            final byte[] body) {
        if (body.length < FIXED_LENGTH) {
            throw new IkeParseException("Truncated Delete payload");
        }

        final ByteBuffer buffer = ByteBuffer.wrap(body);
        final int protocolId = Byte.toUnsignedInt(buffer.get());
        final int spiSize = Byte.toUnsignedInt(buffer.get());
        final int count = Short.toUnsignedInt(buffer.getShort());
        if (protocolId == SaPayload.PROTOCOL_IKE) {
            return new DeletePayload(protocolId, ImmutableList.of());
        }

        if (spiSize != ESP_SPI_LENGTH || buffer.remaining() != count * ESP_SPI_LENGTH) {
            throw new IkeParseException("Invalid Delete payload SPIs");
        }

        final List<Integer> spis = Lists.newArrayListWithCapacity(count);
        for (int i = 0; i < count; i++) {
            spis.add(buffer.getInt());
        }

        return new DeletePayload(protocolId, ImmutableList.copyOf(spis));
    }

    public byte[] encode() {
        final int spiSize = protocolId == SaPayload.PROTOCOL_IKE ? 0 : ESP_SPI_LENGTH;
        final ByteBuffer out = ByteBuffer.allocate(FIXED_LENGTH + spiSize * spis.size());
        out.put((byte) protocolId);
        out.put((byte) spiSize);
        out.putShort((short) spis.size());
        for (final int spi : spis) {
            out.putInt(spi);
        }

        return out.array();
    }

}
