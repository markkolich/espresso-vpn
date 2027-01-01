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

package espresso.engine.net;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import com.google.common.collect.Lists;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class NetStackTest {

    private static final int CLIENT = Ipv4.parse("10.99.0.2");
    private static final int PROTOCOL_IGMP = 2;
    private static final int MORE_FRAGMENTS = 0x2000;

    private final List<NetStack.Refusal> refused_;

    private final NetStack stack_;

    public NetStackTest() {
        refused_ = Lists.newArrayList();
        stack_ = stack(ImmutableList.of());
    }

    @Test
    public void forwardsOnlyTheConfiguredPortsAndOnlyForTheirDevicesTest() {
        final NetStack.Forward forBob = new NetStack.Forward(8081, new InetSocketAddress("127.0.0.1", 8081),
                ImmutableSet.of("bob"), "foobar", "/foobar/", false);
        final NetStack.Forward forEveryone = new NetStack.Forward(8084, new InetSocketAddress("127.0.0.1", 8084),
                ImmutableSet.of(), null, null, false);
        final NetStack stack = stack(ImmutableList.of(forBob, forEveryone));
        final int gateway = Ipv4.parse("10.99.0.1");
        // Alice, to bob's forward, to a port with none, and UDP to a forwarded port.
        stack.onPacket(CLIENT, TcpSegment.build(new TcpSegment.Template(CLIENT, 40_000, gateway, 8081, 1360, -1), 1, 0,
                TcpSegment.SYN, 65_535, new byte[0], 1));
        stack.onPacket(CLIENT, TcpSegment.build(new TcpSegment.Template(CLIENT, 40_001, gateway, 9999, 1360, -1), 1, 0,
                TcpSegment.SYN, 65_535, new byte[0], 2));
        stack.onPacket(CLIENT, udp("10.99.0.1", 8084));

        assertEquals(3, refused_.size());
        assertRefusal(refused_.get(0), "TCP", "10.99.0.1", 8081,
                "the gateway's port 8081 isn't forwarded for this device");
        assertRefusal(refused_.get(1), "TCP", "10.99.0.1", 9999,
                "the gateway only serves DNS (53), the admin API (80) and its forwards (TCP 8081, 8084)");
        assertRefusal(refused_.get(2), "UDP", "10.99.0.1", 8084,
                "the gateway only serves DNS (53), the admin API (80) and its forwards (TCP 8081, 8084)");
        final List<NetStack.ForwardStats> stats = stack.forwardStats();
        assertEquals(ImmutableList.of(forBob, forEveryone), stats.stream().map(NetStack.ForwardStats::forward)
                .collect(ImmutableList.toImmutableList()));
        assertEquals(1L, stats.get(0).refused());
        assertEquals(0L, stats.get(1).refused(), "UDP to it isn't a connection refused");
        assertTrue(forBob.allows("bob"));
        assertFalse(forBob.allows("alice"));
        assertFalse(forBob.allows(null));
        assertTrue(forEveryone.allows(null));
    }

    /**
     * The admin API mapping (gateway port 80 to the API on this host's loopback) is TCP only: UDP
     * to the gateway's port 80 used to get a UDP flow to the API's loopback address.
     */
    @Test
    public void theAdminMappingIsTcpOnlyTest() {
        final NetStack stack = new NetStack(null, new NetStackSettings(Cidr.parse("10.99.0.0/24"),
                new InetSocketAddress("127.0.0.1", 53), 1360, 64, 1024, 0.75, 10_000, 60_000L, 60_000L, 10_000L,
                1L << 20, 1L << 20, false, () -> new InetSocketAddress("127.0.0.1", 8083), ImmutableList.of()),
                (clientIp, packet) -> { }, clientIp -> new NetStack.Meter() {
                    @Override
                    public void refused(
                            final NetStack.Refusal refusal) {
                        refused_.add(refusal);
                    }
                }, clientIp -> "alice");
        stack.onPacket(CLIENT, udp("10.99.0.1", 80));

        assertEquals(1, refused_.size());
        assertRefusal(refused_.get(0), "UDP", "10.99.0.1", 80, "the admin API is TCP only");
    }

    @Test
    public void onlyConnectsBeyondLocalNetworksTimeTheInternetTest() {
        assertTrue(stack_.isInternet(Ipv4.parse("17.253.144.10")));
        assertTrue(stack_.isInternet(Ipv4.parse("172.32.0.1")));
        // The gateway's DNS and admin API are on this host.
        assertFalse(stack_.isInternet(Ipv4.parse("10.99.0.1")));
        assertFalse(stack_.isInternet(Ipv4.parse("192.168.0.53")));
        assertFalse(stack_.isInternet(Ipv4.parse("10.1.2.3")));
        assertFalse(stack_.isInternet(Ipv4.parse("172.16.5.5")));
        assertFalse(stack_.isInternet(Ipv4.parse("100.64.0.1")));
    }

    @Test
    public void saysWhyItRefusesEachPacketTest() {
        // mDNS, to the gateway's NTP port, to another device on the VPN, IGMP, a fragment, and a
        // ping past the gateway.
        stack_.onPacket(CLIENT, udp("224.0.0.251", 5353));
        stack_.onPacket(CLIENT, udp("10.99.0.1", 123));
        stack_.onPacket(CLIENT, udp("10.99.0.3", 443));
        stack_.onPacket(CLIENT, Ipv4.build(PROTOCOL_IGMP, CLIENT, Ipv4.parse("224.0.0.22"), 1, new byte[8]));
        final byte[] fragment = udp("192.0.2.1", 443);
        ByteBuffer.wrap(fragment).putShort(6, (short) MORE_FRAGMENTS);
        stack_.onPacket(CLIENT, fragment);
        final byte[] ping = new byte[8];

        ping[0] = 8;
        stack_.onPacket(CLIENT, Ipv4.build(Ipv4.PROTOCOL_ICMP, CLIENT, Ipv4.parse("192.0.2.1"), 1, ping));

        assertEquals(6, refused_.size());
        assertRefusal(refused_.get(0), "UDP", "224.0.0.251", 5353, "multicast, which isn't relayed");
        assertRefusal(refused_.get(1), "UDP", "10.99.0.1", 123,
                "the gateway only serves DNS (53) and the admin API (80)");
        assertRefusal(refused_.get(2), "UDP", "10.99.0.3", 443, "another VPN address");
        assertRefusal(refused_.get(3), "IGMP", "224.0.0.22", -1, "only TCP, UDP and ping are relayed");
        assertRefusal(refused_.get(4), "UDP", "192.0.2.1", -1, "an IP fragment: fragments aren't reassembled");
        assertRefusal(refused_.get(5), "ICMP", "192.0.2.1", -1, "only the gateway answers ping");
        assertNull(refused_.get(0).host(), "never looked up");
        assertEquals(6L, stack_.getStats().getRefused());
    }

    private NetStack stack(
            final List<NetStack.Forward> forwards) {
        return new NetStack(null, new NetStackSettings(Cidr.parse("10.99.0.0/24"),
                new InetSocketAddress("127.0.0.1", 53), 1360, 64, 1024, 0.75, 10_000, 60_000L, 60_000L, 10_000L,
                1L << 20, 1L << 20, false, null, forwards),
                (clientIp, packet) -> { }, clientIp -> new NetStack.Meter() {
                    @Override
                    public void refused(
                            final NetStack.Refusal refusal) {
                        refused_.add(refusal);
                    }
                }, clientIp -> "alice");
    }

    private static void assertRefusal(
            final NetStack.Refusal refusal,
            final String protocol,
            final String destination,
            final int port,
            final String reason) {
        assertEquals(protocol, refusal.protocol());
        assertEquals(Ipv4.parse(destination), refusal.destination());
        assertEquals(port, refusal.port());
        assertEquals(reason, refusal.reason());
    }

    private static byte[] udp(
            final String destination,
            final int port) {
        final byte[] datagram = new byte[8 + 4];
        ByteBuffer.wrap(datagram).putShort((short) 50_000).putShort((short) port).putShort((short) datagram.length);

        return Ipv4.build(Ipv4.PROTOCOL_UDP, CLIENT, Ipv4.parse(destination), 1, datagram);
    }

}
