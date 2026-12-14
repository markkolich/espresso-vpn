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

import java.nio.ByteBuffer;

/**
 * Tells apart the three kinds of datagram that share the NAT traversal port (RFC 3948).
 *
 * <ul>
 *   <li><b>IKE</b>: a 4-byte zero "non-ESP marker", then an IKE message.</li>
 *   <li><b>ESP</b>: an ESP packet, whose first 4 bytes are its non-zero SPI.</li>
 *   <li><b>NAT-keepalive</b>: a single {@code 0xFF} byte, sent to keep a NAT mapping open.</li>
 * </ul>
 *
 * <p>The IKE port (500) carries IKE messages only, with no marker.
 */
public final class UdpEncapsulation {

    public static final int NON_ESP_MARKER_LENGTH = 4;

    private static final int NAT_KEEPALIVE_LENGTH = 1;
    private static final byte NAT_KEEPALIVE = (byte) 0xFF;

    /**
     * An ESP header is a 4-byte SPI followed by a 4-byte sequence number.
     */
    private static final int ESP_HEADER_LENGTH = 8;

    public enum Kind {
        IKE,
        ESP,
        NAT_KEEPALIVE,
        INVALID
    }

    private UdpEncapsulation() {
    }

    /**
     * Classifies a datagram received on the NAT traversal port without consuming it: the
     * buffer's position is left unchanged. For {@link Kind#IKE}, the caller skips
     * {@link #NON_ESP_MARKER_LENGTH} bytes to reach the IKE header.
     */
    public static Kind classify(
            final ByteBuffer datagram) {
        final int remaining = datagram.remaining();
        final int position = datagram.position();

        if (remaining == NAT_KEEPALIVE_LENGTH) {
            return datagram.get(position) == NAT_KEEPALIVE ? Kind.NAT_KEEPALIVE : Kind.INVALID;
        }

        if (remaining < NON_ESP_MARKER_LENGTH) {
            return Kind.INVALID;
        }

        if (datagram.getInt(position) == 0) {
            return Kind.IKE;
        }

        return remaining >= ESP_HEADER_LENGTH ? Kind.ESP : Kind.INVALID;
    }

}
