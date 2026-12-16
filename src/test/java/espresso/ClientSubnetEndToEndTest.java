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

package espresso;

import com.google.common.collect.ImmutableMap;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static com.google.common.primitives.Bytes.concat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * With network.dns-client-subnet, DNS a device sends the gateway names the device, by VPN
 * address, in an EDNS Client Subnet option, so the resolver can tell devices
 * apart; and an OPT record Espresso added for it is taken out of the answer again. The resolver
 * here records each query and answers by echoing it back as a response, as one that supports the
 * option may.
 */
public final class ClientSubnetEndToEndTest extends AbstractEndToEndTest {

    private static final int DNS_PORT = 53;
    private static final int OPT = 41;
    private static final long TIMEOUT_SECONDS = 5L;

    private final BlockingQueue<byte[]> received_;
    private DatagramSocket resolver_;

    public ClientSubnetEndToEndTest() {
        super("espresso-test.conf");
        received_ = new LinkedBlockingQueue<>();
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        resolver_ = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        Thread.ofPlatform().daemon().start(this::answer);

        return ImmutableMap.of(
                "espresso.network.dns", "127.0.0.1:" + resolver_.getLocalPort(),
                "espresso.network.dns-client-subnet", "true");
    }

    @AfterAll
    public void stopResolver() {
        resolver_.close();
    }

    @Test
    public void namesTheDeviceAndTakesTheOptRecordItAddedOutOfTheAnswerTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final int device = phone.getVirtualIp();
            // As most of Apple's are: no OPT record.
            final byte[] query = query(0x4242, 0, new byte[0]);
            phone.sendPacket(udp(device, 40000, GATEWAY, DNS_PORT, query));

            final byte[] seen = received_.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            assertNotNull(seen, "the resolver was asked");
            assertEquals(1, u16(seen, 10), "an OPT record added");
            assertEquals(512, u16(seen, query.length + 3), "offering no more than a query without one accepts");
            assertArrayEquals(ecs(device), Arrays.copyOfRange(seen, query.length + 11, seen.length));

            final byte[] answer = payload(phone.receivePacket());
            assertEquals(0, u16(answer, 10), "the device gets no OPT record, as it sent none");
            assertArrayEquals(Arrays.copyOfRange(query, 4, query.length), Arrays.copyOfRange(answer, 4, answer.length));
        }
    }

    @Test
    public void replacesAClientSubnetTheDeviceSentItselfTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            final int device = phone.getVirtualIp();
            // Naming another device: it mustn't pass for one.
            final byte[] query = query(0x4343, 4096, ecs(Ipv4.parse("10.77.0.99")));
            phone.sendPacket(udp(device, 40001, GATEWAY, DNS_PORT, query));

            final byte[] seen = received_.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            assertNotNull(seen);
            final int opt = query.length - 11 - 12;
            assertEquals(4096, u16(seen, opt + 3), "the device's own OPT record");
            assertArrayEquals(ecs(device), Arrays.copyOfRange(seen, opt + 11, seen.length));

            final byte[] answer = payload(phone.receivePacket());
            assertEquals(1, u16(answer, 10), "its OPT record answered, as the resolver sent it");
        }
    }

    /**
     * Records each query, and answers it with the same message as a response.
     */
    private void answer() {
        final byte[] buffer = new byte[65_535];
        while (!resolver_.isClosed()) {
            try {
                final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                resolver_.receive(packet);
                final byte[] query = Arrays.copyOf(packet.getData(), packet.getLength());
                received_.add(query);
                final byte[] response = query.clone();

                response[2] |= (byte) 0x80;
                resolver_.send(new DatagramPacket(response, response.length, packet.getSocketAddress()));
            } catch (final SocketException e) {
                return;
            } catch (final IOException e) {
                // Carry on.
            }
        }
    }

    /**
     * A query for foobar.example A, with an OPT record offering {@code udpPayload} bytes and
     * {@code options} unless {@code udpPayload} is 0.
     */
    private static byte[] query(
            final int id,
            final int udpPayload,
            final byte[] options) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (final int value : new int[] {id, 0x0100, 1, 0, 0, udpPayload == 0 ? 0 : 1}) {
            u16(out, value);
        }

        out.writeBytes(new byte[] {6, 'f', 'o', 'o', 'b', 'a', 'r', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0});
        u16(out, 1);
        u16(out, 1);
        if (udpPayload != 0) {
            out.write(0);
            for (final int value : new int[] {OPT, udpPayload, 0, 0, options.length}) {
                u16(out, value);
            }

            out.writeBytes(options);
        }

        return out.toByteArray();
    }

    /**
     * A Client Subnet option naming {@code address}, a /32.
     */
    private static byte[] ecs(
            final int address) {
        final byte[] addressBytes = ByteBuffer.allocate(4).putInt(address).array();
        return concat(new byte[] {0, 8, 0, 8, 0, 1, 32, 0}, addressBytes);
    }

    private static byte[] payload(
            final byte[] packet) {
        final Ipv4.Header ip = Ipv4.parseHeader(packet);
        return Arrays.copyOfRange(packet, ip.headerLength() + 8, packet.length);
    }

    private static byte[] udp(
            final int source,
            final int sourcePort,
            final int destination,
            final int destinationPort,
            final byte[] payload) {
        final byte[] datagram = ByteBuffer.allocate(8 + payload.length)
                .putShort((short) sourcePort)
                .putShort((short) destinationPort)
                .putShort((short) (8 + payload.length))
                .putShort((short) 0)
                .put(payload)
                .array();
        return Ipv4.build(Ipv4.PROTOCOL_UDP, source, destination, 1, datagram);
    }

    private static int u16(
            final byte[] bytes,
            final int offset) {
        return (bytes[offset] & 0xFF) << 8 | bytes[offset + 1] & 0xFF;
    }

    private static void u16(
            final ByteArrayOutputStream out,
            final int value) {
        out.write(value >>> 8);
        out.write(value);
    }

}
