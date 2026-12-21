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

package espresso.engine.metrics;

import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class ProtocolTest {

    private static final int CLIENT_PORT = 51_000;

    @Test
    public void tellsQuicFromOtherUdpByTheServersPortTest() {
        assertEquals(Protocol.QUIC, Protocol.of(udp(CLIENT_PORT, 443), true));
        assertEquals(Protocol.QUIC, Protocol.of(udp(443, CLIENT_PORT), false));
        assertEquals(Protocol.UDP, Protocol.of(udp(CLIENT_PORT, 53), true));
        // The client's own port being 443 doesn't make it QUIC.
        assertEquals(Protocol.UDP, Protocol.of(udp(443, CLIENT_PORT), true));
    }

    @Test
    public void classifiesByTheIpHeaderTest() {
        assertEquals(Protocol.TCP, Protocol.of(packet(Ipv4.PROTOCOL_TCP, 20), true));
        assertEquals(Protocol.OTHER, Protocol.of(packet(Ipv4.PROTOCOL_ICMP, 8), false));
        assertEquals(Protocol.OTHER, Protocol.of(new byte[3], true));
        // UDP too short to have ports is still UDP.
        assertEquals(Protocol.UDP, Protocol.of(packet(Ipv4.PROTOCOL_UDP, 0), true));
    }

    private static byte[] udp(
            final int sourcePort,
            final int destinationPort) {
        final byte[] packet = packet(Ipv4.PROTOCOL_UDP, 8);
        ByteBuffer.wrap(packet, Ipv4.MIN_HEADER_LENGTH, 4).putShort((short) sourcePort)
                .putShort((short) destinationPort);

        return packet;
    }

    private static byte[] packet(
            final int protocol,
            final int payload) {
        final byte[] packet = new byte[Ipv4.MIN_HEADER_LENGTH + payload];
        Ipv4.writeHeader(packet, protocol, Ipv4.parse("10.0.0.2"), Ipv4.parse("192.0.2.1"), 1);

        return packet;
    }

}
