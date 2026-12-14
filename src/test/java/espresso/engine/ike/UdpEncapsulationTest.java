/*
 * Copyright (c) 2026 Mark S. Kolich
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

import espresso.engine.ike.UdpEncapsulation.Kind;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class UdpEncapsulationTest {

    @Test
    public void natKeepaliveTest() {
        assertEquals(Kind.NAT_KEEPALIVE, classify(new byte[] {(byte) 0xff}));
    }

    @Test
    public void singleByteOtherThanKeepaliveIsInvalidTest() {
        assertEquals(Kind.INVALID, classify(new byte[] {0x00}));
    }

    @Test
    public void nonEspMarkerIsIkeTest() {
        assertEquals(Kind.IKE, classify(new byte[] {0, 0, 0, 0, 1, 2, 3, 4}));
    }

    @Test
    public void nonZeroSpiIsEspTest() {
        assertEquals(Kind.ESP, classify(new byte[] {0, 0, 0, 1, 0, 0, 0, 1}));
    }

    @Test
    public void espShorterThanHeaderIsInvalidTest() {
        assertEquals(Kind.INVALID, classify(new byte[] {0, 0, 0, 1, 0}));
    }

    @Test
    public void tooShortIsInvalidTest() {
        assertEquals(Kind.INVALID, classify(new byte[] {0, 0}));
        assertEquals(Kind.INVALID, classify(new byte[0]));
    }

    @Test
    public void doesNotMovePositionTest() {
        final ByteBuffer buffer = ByteBuffer.wrap(new byte[] {0, 0, 0, 0, 1, 2, 3, 4});
        UdpEncapsulation.classify(buffer);

        assertEquals(0, buffer.position());
    }

    private static Kind classify(
            final byte[] datagram) {
        return UdpEncapsulation.classify(ByteBuffer.wrap(datagram));
    }

}
