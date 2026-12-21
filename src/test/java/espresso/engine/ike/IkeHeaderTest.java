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

import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class IkeHeaderTest {

    /**
     * The header of an IKE_SA_INIT request: initiator SPI set, responder SPI zero, first payload
     * SA (33), version 2.0, exchange 34, Initiator flag, message ID 0, total length 28.
     */
    private static final byte[] IKE_SA_INIT_REQUEST = {
        (byte) 0x8a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x21, 0x20, 0x22, 0x08,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x1c,
    };

    @Test
    public void parsesIkeSaInitRequestTest() {
        final IkeHeader header = IkeHeader.parse(ByteBuffer.wrap(IKE_SA_INIT_REQUEST));

        assertEquals(0x8a1b2c3d4e5f6071L, header.initiatorSpi());
        assertEquals(0L, header.responderSpi());
        assertEquals(33, header.nextPayload());
        assertEquals(2, header.majorVersion());
        assertEquals(0, header.minorVersion());
        assertEquals(Optional.of(ExchangeType.IKE_SA_INIT), header.getExchangeType());
        assertTrue(header.isInitiator());
        assertFalse(header.isResponse());
        assertEquals(0L, header.messageId());
        assertEquals(IkeHeader.LENGTH, header.length());
    }

    @Test
    public void readsUnsignedMessageIdTest() {
        final byte[] bytes = IKE_SA_INIT_REQUEST.clone();
        bytes[20] = (byte) 0xff;
        bytes[21] = (byte) 0xff;
        bytes[22] = (byte) 0xff;
        bytes[23] = (byte) 0xfe;

        assertEquals(0xfffffffeL, IkeHeader.parse(ByteBuffer.wrap(bytes)).messageId());
    }

    @Test
    public void advancesPastHeaderTest() {
        final ByteBuffer buffer = ByteBuffer.wrap(IKE_SA_INIT_REQUEST);
        IkeHeader.parse(buffer);

        assertEquals(IkeHeader.LENGTH, buffer.position());
    }

    @Test
    public void roundTripsTest() {
        final IkeHeader header = IkeHeader.parse(ByteBuffer.wrap(IKE_SA_INIT_REQUEST));
        final ByteBuffer out = ByteBuffer.allocate(IkeHeader.LENGTH);
        header.writeTo(out);

        assertArrayEquals(IKE_SA_INIT_REQUEST, out.array());
    }

    @Test
    public void rejectsTruncatedHeaderTest() {
        final ByteBuffer buffer = ByteBuffer.wrap(IKE_SA_INIT_REQUEST, 0, IkeHeader.LENGTH - 1);

        assertThrows(IkeParseException.class, () -> IkeHeader.parse(buffer));
    }

    @Test
    public void rejectsLengthLongerThanDatagramTest() {
        final byte[] bytes = IKE_SA_INIT_REQUEST.clone();
        bytes[27] = 0x40;

        assertThrows(IkeParseException.class, () -> IkeHeader.parse(ByteBuffer.wrap(bytes)));
    }

    @Test
    public void rejectsTrailingBytesBeyondLengthTest() {
        final ByteBuffer buffer = ByteBuffer.allocate(IkeHeader.LENGTH + 4);
        buffer.put(IKE_SA_INIT_REQUEST).flip();
        buffer.limit(IkeHeader.LENGTH + 4);

        assertThrows(IkeParseException.class, () -> IkeHeader.parse(buffer));
    }

    @Test
    public void rejectsLengthWithHighBitSetTest() {
        final byte[] bytes = IKE_SA_INIT_REQUEST.clone();
        bytes[24] = (byte) 0x80;

        assertThrows(IkeParseException.class, () -> IkeHeader.parse(ByteBuffer.wrap(bytes)));
    }

    @Test
    public void unknownExchangeTypeIsEmptyTest() {
        final byte[] bytes = IKE_SA_INIT_REQUEST.clone();
        bytes[18] = 99;

        assertEquals(Optional.empty(), IkeHeader.parse(ByteBuffer.wrap(bytes)).getExchangeType());
    }

}
