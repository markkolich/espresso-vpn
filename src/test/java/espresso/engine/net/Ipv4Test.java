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

package espresso.engine.net;

import espresso.engine.crypto.Bytes;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class Ipv4Test {

    /**
     * The classic example header (192.168.0.1 → 192.168.0.199, UDP), whose checksum is 0xb861.
     */
    @Test
    public void headerChecksum() {
        final byte[] header = Bytes.fromHex("450000730000400040110000c0a80001c0a800c7");

        assertEquals(0xB861, Ipv4.checksum(header, 0, header.length, 0));
    }

    @Test
    public void builtPacketsParseAndVerify() {
        final byte[] packet = Ipv4.build(Ipv4.PROTOCOL_UDP, Ipv4.parse("10.77.0.1"), Ipv4.parse("10.77.0.2"),
                7, new byte[] {1, 2, 3});
        final Ipv4.Header header = Ipv4.parseHeader(packet);

        assertEquals(Ipv4.PROTOCOL_UDP, header.protocol());
        assertEquals("10.77.0.1", Ipv4.format(header.source()));
        assertEquals(3, header.payloadLength());
        assertFalse(header.fragment());
        // A correct header checksums to zero.
        assertEquals(0, Ipv4.checksum(packet, 0, Ipv4.MIN_HEADER_LENGTH, 0));
    }

    @Test
    public void rejectsNonIpv4() {
        assertNull(Ipv4.parseHeader(new byte[10]));
        assertNull(Ipv4.parseHeader(Bytes.fromHex("600000000000000000000000000000000000000000")));
    }

    @Test
    public void tcpSegmentsRoundTrip() {
        final int client = Ipv4.parse("10.77.0.2");
        final int server = Ipv4.parse("93.184.215.14");
        final byte[] packet = TcpSegment.build(server, 443, client, 51000, 1000, 2000,
                TcpSegment.SYN | TcpSegment.ACK, 65535, 1360, new byte[0], 1);
        final Ipv4.Header ip = Ipv4.parseHeader(packet);
        final TcpSegment segment = TcpSegment.parse(packet, ip);

        assertEquals(443, segment.sourcePort());
        assertEquals(1000, segment.sequence());
        assertEquals(1360, segment.mss());
        assertTrue(segment.has(TcpSegment.SYN));
        // The TCP checksum, over the pseudo-header, verifies to zero.
        assertEquals(0, Ipv4.checksum(packet, ip.headerLength(), ip.payloadLength(),
                Ipv4.pseudoHeaderSum(server, client, Ipv4.PROTOCOL_TCP, ip.payloadLength())));
    }

    @Test
    public void windowScaleOptionRoundTrips() {
        final int client = Ipv4.parse("10.77.0.2");
        final int server = Ipv4.parse("93.184.215.14");
        final byte[] payload = {1, 2, 3, 4, 5};
        final byte[] packet = TcpSegment.build(server, 443, client, 51000, 7, 9, TcpSegment.SYN | TcpSegment.ACK,
                1000, 1360, 7, payload.length, (out, offset) -> System.arraycopy(payload, 0, out, offset, 5), 1);
        final Ipv4.Header ip = Ipv4.parseHeader(packet);
        final TcpSegment segment = TcpSegment.parse(packet, ip);

        assertEquals(1360, segment.mss());
        assertEquals(7, segment.windowScale());
        assertEquals(1000, segment.window());
        assertEquals(5, segment.payload().length);
        assertEquals(0, Ipv4.checksum(packet, ip.headerLength(), ip.payloadLength(),
                Ipv4.pseudoHeaderSum(server, client, Ipv4.PROTOCOL_TCP, ip.payloadLength())));
        assertEquals(-1, TcpSegment.parse(TcpSegment.build(server, 443, client, 51000, 7, 9, TcpSegment.ACK, 1000, -1,
                new byte[0], 1), Ipv4.parseHeader(TcpSegment.build(server, 443, client, 51000, 7, 9, TcpSegment.ACK,
                1000, -1, new byte[0], 1))).windowScale());
    }

    @Test
    public void cidrAndPool() {
        final Cidr cidr = Cidr.parse("10.77.0.0/24");
        assertTrue(cidr.contains(Ipv4.parse("10.77.0.200")));
        assertFalse(cidr.contains(Ipv4.parse("10.78.0.1")));

        final AddressPool pool = new AddressPool(cidr);
        assertEquals("10.77.0.1", Ipv4.format(pool.getGateway()));
        final int first = pool.allocate("iphone").getAsInt();
        assertEquals("10.77.0.2", Ipv4.format(first));
        assertEquals("10.77.0.3", Ipv4.format(pool.allocate("ipad").getAsInt()));
        pool.release(first);
        // The same identity gets its old address back.
        assertEquals(first, pool.allocate("iphone").getAsInt());
    }

}
