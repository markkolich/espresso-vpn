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

package espresso.engine.metrics;

import espresso.engine.net.Ipv4;

/**
 * What kind of traffic an IPv4 packet is, for each device's traffic mix. QUIC is told apart from
 * other UDP by its port, 443: HTTP/3, which most of an iPhone's traffic to Apple, Google and the
 * big CDNs now is.
 */
public enum Protocol {

    TCP,
    UDP,
    QUIC,
    OTHER;

    private static final int QUIC_PORT = 443;
    private static final int PROTOCOL_OFFSET = 9;
    private static final int IHL_MASK = 0x0F;
    private static final int WORD = 4;
    private static final int PORTS_LENGTH = 4;

    /**
     * Classifies a packet by its IPv4 header and, for UDP, its server's port.
     *
     * <p>{@code packet}: an IPv4 packet; anything too short to tell is {@link #OTHER}.
     * {@code fromClient}: true if the client sent it (the server's port is the destination), false
     * if it goes to the client (the server's port is the source).
     */
    public static Protocol of(
            final byte[] packet,
            final boolean fromClient) {
        if (packet.length < Ipv4.MIN_HEADER_LENGTH) {
            return OTHER;
        }

        return switch (Byte.toUnsignedInt(packet[PROTOCOL_OFFSET])) {
            case Ipv4.PROTOCOL_TCP -> TCP;
            case Ipv4.PROTOCOL_UDP -> {
                final int ports = (packet[0] & IHL_MASK) * WORD;
                if (packet.length < ports + PORTS_LENGTH) {
                    yield UDP;
                }

                final int at = fromClient ? ports + 2 : ports;
                final int port = (Byte.toUnsignedInt(packet[at]) << Byte.SIZE) | Byte.toUnsignedInt(packet[at + 1]);
                yield port == QUIC_PORT ? QUIC : UDP;
            }
            default -> OTHER;
        };
    }

}
