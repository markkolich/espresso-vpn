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
import com.google.common.collect.Maps;
import com.google.common.collect.Sets;
import espresso.engine.loop.NettyLoop;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class UdpFlowTest {

    private static final int CLIENT = Ipv4.parse("10.99.0.2");
    private static final int SILENT_PORT = 50_000;
    private static final int TALKING_PORT = 50_001;
    private static final long IDLE_MILLIS = 500L;
    private static final long TIMEOUT_MILLIS = 5_000L;
    private static final long REAPED_WITHIN_MILLIS = 25_000L;
    private static final long TICK_MILLIS = 100L;

    /**
     * Packets relayed back to each of the client's ports. Confined to the loop.
     */
    private final Map<Integer, Integer> received_;

    public UdpFlowTest() {
        received_ = Maps.newHashMap();
    }

    /**
     * A server that never stops sending used to hold a flow open for good, though its client was
     * long done with it: enough of them, and the device could open nothing more. The client that
     * still sends keeps its flow. Takes one reaper interval (15 s).
     */
    @Test
    public void serverAloneDoesNotHoldFlowOpenTest() throws Exception {
        final NettyLoop loop = new NettyLoop("test-udp-flow", true);
        try (DatagramSocket server = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            final NetStack stack = new NetStack(loop, new NetStackSettings(Cidr.parse("10.99.0.0/24"),
                    (InetSocketAddress) server.getLocalSocketAddress(), 1360, 64, 1024, 0.75, 10_000, 60_000L,
                    IDLE_MILLIS, IDLE_MILLIS, 1L << 20, 1L << 20, false, null, ImmutableList.of()),
                    (clientIp, packet) -> received_.merge(destinationPort(packet), 1, Integer::sum),
                    clientIp -> new NetStack.Meter() { }, clientIp -> "alice");
            loop.call(() -> {
                stack.start();
                stack.onPacket(CLIENT, query(SILENT_PORT));
                stack.onPacket(CLIENT, query(TALKING_PORT));
                return null;
            }, TIMEOUT_MILLIS);

            final Set<SocketAddress> flows = Sets.newHashSet(peer(server), peer(server));
            assertEquals(2, flows.size());
            final long deadline = System.nanoTime() + REAPED_WITHIN_MILLIS * 1_000_000L;
            while (stack.getStats().getUdpFlows() == 2 && System.nanoTime() < deadline) {
                tick(loop, stack, server, flows);
            }

            assertEquals(1, stack.getStats().getUdpFlows(), "the flow only its server used is closed");
            final int silent = received(loop, SILENT_PORT);
            final int talking = received(loop, TALKING_PORT);
            assertTrue(silent > 2 * UdpFlow.SERVER_ONLY_TIMEOUTS, "its server was heard until then");
            for (int i = 0; i < 5; i++) {
                tick(loop, stack, server, flows);
            }

            assertEquals(silent, received(loop, SILENT_PORT));
            assertTrue(received(loop, TALKING_PORT) > talking, "the client that still sends keeps its flow");

            loop.call(() -> {
                stack.stop();
                return null;
            }, TIMEOUT_MILLIS);
        } finally {
            loop.shutdown();
        }
    }

    /**
     * An app can send to port 53 of any server it likes: counted as DNS, those flows used up what is
     * kept for the device's lookups through the gateway. Of 16 flows here, 2 are kept for those and
     * 2 for TCP.
     */
    @Test
    public void otherServersPort53LeavesRoomForLookupsTest() throws Exception {
        final NettyLoop loop = new NettyLoop("test-udp-kinds", true);
        try {
            final NetStack stack = new NetStack(loop, new NetStackSettings(Cidr.parse("10.99.0.0/24"),
                    new InetSocketAddress(InetAddress.getLoopbackAddress(), 9), 1360, 16, 1024, 0.75, 10_000, 60_000L,
                    IDLE_MILLIS, IDLE_MILLIS, 1L << 20, 1L << 20, false, null, ImmutableList.of()),
                    (clientIp, packet) -> { }, clientIp -> new NetStack.Meter() { }, clientIp -> "alice");
            final int[] open = loop.call(() -> {
                for (int i = 0; i < 20; i++) {
                    stack.onPacket(CLIENT, query(SILENT_PORT + i, "192.0.2.1"));
                }

                final int elsewhere = stack.getStats().getUdpFlows();
                for (int i = 0; i < 20; i++) {
                    stack.onPacket(CLIENT, query(SILENT_PORT + i));
                }

                final int withLookups = stack.getStats().getUdpFlows();
                // In the same task, so nothing was sent yet.
                stack.stop();

                return new int[] {elsewhere, withLookups, stack.getStats().getUdpFlows()};
            }, TIMEOUT_MILLIS);

            assertEquals(12, open[0], "another server's port 53 leaves what is kept");
            assertEquals(14, open[1], "the lookups get theirs, and leave TCP's");
            assertEquals(0, open[2]);
        } finally {
            loop.shutdown();
        }
    }

    /**
     * The server sends to both flows; the client only on one.
     */
    private static void tick(
            final NettyLoop loop,
            final NetStack stack,
            final DatagramSocket server,
            final Set<SocketAddress> flows) throws Exception {
        for (final SocketAddress flow : flows) {
            server.send(new DatagramPacket(new byte[4], 4, flow));
        }

        loop.call(() -> {
            stack.onPacket(CLIENT, query(TALKING_PORT));
            return null;
        }, TIMEOUT_MILLIS);
        Thread.sleep(TICK_MILLIS);
    }

    private int received(
            final NettyLoop loop,
            final int port) throws Exception {
        return loop.call(() -> received_.getOrDefault(port, 0), TIMEOUT_MILLIS);
    }

    private static SocketAddress peer(
            final DatagramSocket server) throws IOException {
        server.setSoTimeout((int) TIMEOUT_MILLIS);
        final DatagramPacket packet = new DatagramPacket(new byte[64], 64);
        server.receive(packet);

        return packet.getSocketAddress();
    }

    private static int destinationPort(
            final byte[] packet) {
        return Short.toUnsignedInt(ByteBuffer.wrap(packet).getShort(Ipv4.MIN_HEADER_LENGTH + 2));
    }

    /**
     * A datagram to the gateway's DNS port, which is relayed to the test's server.
     */
    private static byte[] query(
            final int sourcePort) {
        return query(sourcePort, "10.99.0.1");
    }

    private static byte[] query(
            final int sourcePort,
            final String server) {
        final byte[] datagram = new byte[8 + 4];
        ByteBuffer.wrap(datagram).putShort((short) sourcePort).putShort((short) 53).putShort((short) datagram.length);

        return Ipv4.build(Ipv4.PROTOCOL_UDP, CLIENT, Ipv4.parse(server), 1, datagram);
    }

}
