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

import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import espresso.crypto.Bytes;
import espresso.ike.IkeMessage;
import espresso.ike.NotifyType;
import espresso.ike.PayloadType;
import espresso.net.Ipv4;
import espresso.net.TcpSegment;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Connects a test initiator to the real server over UDP, exactly as a phone would, and sends
 * traffic through the tunnel: ping to the gateway, and UDP and TCP to the gateway's DNS port,
 * which the server forwards to a local echo server standing in for the DNS resolver.
 */
public final class TunnelEndToEndTest extends AbstractEndToEndTest {

    private static final int DNS_PORT = 53;

    private ServerSocket tcpEcho_;
    private DatagramSocket udpEcho_;

    public TunnelEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        // A TCP and a UDP echo server on the same port, standing in for the upstream resolver.
        tcpEcho_ = new ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress());
        udpEcho_ = new DatagramSocket(new InetSocketAddress("127.0.0.1", tcpEcho_.getLocalPort()));
        Thread.ofPlatform().daemon().start(this::runTcpEcho);
        Thread.ofPlatform().daemon().start(this::runUdpEcho);
        return ImmutableMap.of("espresso.network.dns", "127.0.0.1:" + tcpEcho_.getLocalPort());
    }

    @AfterAll
    public void stopEchoServers() throws IOException {
        tcpEcho_.close();
        udpEcho_.close();
    }

    @Test
    public void connectsAndPingsTheGateway() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage auth = phone.connect("alice", "alice-test-key-0123456789abcdef");

            assertTrue(auth.findNotify(NotifyType.MOBIKE_SUPPORTED).isPresent());
            assertTrue(Ipv4.format(phone.getVirtualIp()).startsWith("10.77.0."));
            assertEquals(GATEWAY, phone.getDnsServer());

            final byte[] echo = ping(phone, 7);
            assertEquals(GATEWAY, Ipv4.parseHeader(echo).source());
            assertEquals(0, echo[Ipv4.MIN_HEADER_LENGTH]); // echo reply

            final JsonNode sa = findSa("alice");
            assertEquals("ESTABLISHED", sa.path("state").asText());
            assertEquals(Ipv4.format(phone.getVirtualIp()), sa.path("virtualIp").asText());
        }
    }

    @Test
    public void relaysUdpAndTcp() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            final int client = phone.getVirtualIp();

            // UDP: a "DNS query" to the gateway comes back from the gateway.
            final byte[] query = "espresso?".getBytes(StandardCharsets.US_ASCII);
            phone.sendPacket(udp(client, 40000, GATEWAY, DNS_PORT, query));
            final byte[] answer = phone.receivePacket();
            final Ipv4.Header ip = Ipv4.parseHeader(answer);
            assertEquals(Ipv4.PROTOCOL_UDP, ip.protocol());
            assertEquals(GATEWAY, ip.source());
            assertArrayEquals(query, Bytes.slice(answer, ip.headerLength() + 8, query.length));

            // TCP: handshake, echo, and close through the userspace TCP endpoint.
            final TunnelTcpClient tcp = new TunnelTcpClient(phone, client, 41000, GATEWAY, DNS_PORT);
            tcp.connect();
            final byte[] message = new byte[20_000];
            for (int i = 0; i < message.length; i++) {
                message[i] = (byte) i;
            }
            tcp.send(message);
            assertArrayEquals(message, tcp.read(message.length));
            tcp.close();
            assertTrue(tcp.awaitFin(), "the server's FIN never arrived");
        }
    }

    @Test
    public void survivesChildRekeyAndLivenessChecks() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());

            phone.rekeyChild();
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            assertEquals(1, findSa("carol").path("children").size());

            // An empty INFORMATIONAL is a liveness check, answered with an empty one.
            assertTrue(phone.informational(ImmutableList.of()).payloads().isEmpty());

            phone.disconnect();
            assertTrue(findSaOrNull("carol") == null, "the SA should be gone after Delete");
        }
    }

    /**
     * A hand-configured iPhone (no profile) offers AES-CBC-256 / HMAC-SHA2-256 / MODP-2048 for IKE,
     * AES-CBC-256 / HMAC-SHA2-256 for ESP, and MODP-2048 PFS when it rekeys.
     */
    @Test
    public void acceptsIosManualConfigurationDefaults() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_,
                TestIkeInitiator.IOS_MANUAL_SUITE, TestIkeInitiator.IOS_MANUAL_CHILD_SUITE)) {
            phone.connect("erin", "erin-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());

            final JsonNode sa = findSa("erin");
            assertEquals("AES_CBC-256/HMAC_SHA2_256_128/HMAC_SHA2_256/DH14", sa.path("suite").asText());
            assertEquals("AES_CBC-256/HMAC_SHA2_256_128", sa.path("children").get(0).path("suite").asText());

            phone.rekeyChild();
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            assertEquals("AES_CBC-256/HMAC_SHA2_256_128/DH14",
                    findSa("erin").path("children").get(0).path("suite").asText());
        }
    }

    /**
     * Nothing a silent or probing client sends may linger, unlike Libreswan's STATE_MAIN_R0: an
     * IKEv1 probe creates no state at all, and an IKE_SA_INIT never followed by IKE_AUTH expires
     * after {@code half-open-timeout} (1s in the test config).
     */
    @Test
    public void halfOpenSasExpireAndIkev1LeavesNothing() throws Exception {
        try (TestIkeInitiator scanner = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            // An IKEv1 Main Mode header (major version 1, exchange 2), as from a scanner.
            final byte[] ikev1 = ByteBuffer.allocate(28)
                    .putLong(Bytes.randomLong()).putLong(0L)
                    .put((byte) 1).put((byte) 0x10).put((byte) 2).put((byte) 0)
                    .putInt(0).putInt(28)
                    .array();
            scanner.sendRaw(ikev1);

            scanner.initOnly();
            scanner.initOnly();
            assertEquals(2, awaitHalfOpen(count -> count == 2));
            assertTrue(getJson("/sas").toString().contains("INIT_DONE"));

            // Never authenticated: gone once the half-open timeout passes.
            assertEquals(0, awaitHalfOpen(count -> count == 0));
            assertTrue(!getJson("/sas").toString().contains("INIT_DONE"));
        }
    }

    private int awaitHalfOpen(
            final java.util.function.IntPredicate done) throws Exception {
        final long deadline = System.currentTimeMillis() + 10_000L;
        int halfOpen = getJson("/status").path("ike").path("stats").path("halfOpen").asInt();
        while (!done.test(halfOpen) && System.currentTimeMillis() < deadline) {
            Thread.sleep(100L);
            halfOpen = getJson("/status").path("ike").path("stats").path("halfOpen").asInt();
        }
        return halfOpen;
    }

    @Test
    public void rejectsWrongKeysAndUnknownClients() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage response = phone.connect("dave", "not-daves-key-0123456789abcdef");
            assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
            assertTrue(response.first(PayloadType.AUTH).isEmpty());
        }
        try (TestIkeInitiator stranger = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage response = stranger.connect("mallory", "mallory-key-0123456789abcdef");
            assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
        }
        assertTrue(getJson("/status").path("ike").path("stats").path("ikeAuthFailures").asLong() >= 2);
    }

    @Test
    public void tcpToRefusedDestinationIsReset() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("dave", "dave-test-key-0123456789abcdef");
            // Loopback is never reachable through the tunnel.
            final TunnelTcpClient tcp = new TunnelTcpClient(phone, phone.getVirtualIp(), 42000,
                    Ipv4.parse("127.0.0.1"), 8080);
            assertThrows(IOException.class, tcp::connect);
        }
    }

    @Test
    public void statusPageShowsConnectedClients() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            ping(phone, 1);

            final java.net.http.HttpResponse<String> page = getPage("/");
            assertEquals(200, page.statusCode());
            assertTrue(page.headers().firstValue("Content-Type").orElse("").startsWith("text/html"));
            final String html = page.body();
            assertTrue(html.contains("<title>Espresso VPN</title>"));
            assertTrue(html.contains("☕"), "the coffee icon survives the template's UTF-8 round trip");
            assertTrue(html.contains("<strong>alice</strong>"), "the connected client is listed");
            assertTrue(html.contains(Ipv4.format(phone.getVirtualIp())), "with its virtual IP");
            assertTrue(html.contains("vpn.example.com"), "and the server identity");
            assertTrue(html.contains("api/v1/clients/alice/mobileconfig"), "with a profile link");
            assertTrue(!html.contains("alice-test-key"), "keys never appear on the page");
        }
    }

    @Test
    public void servesProvisioning() throws Exception {
        final String psk = getJson("/psk").path("psk").asText();
        assertEquals(32, java.util.Base64.getDecoder().decode(psk).length);

        final JsonNode clients = getJson("/clients");
        assertEquals("vpn.example.com", clients.path("serverId").asText());
        assertTrue(clients.path("clients").toString().contains("alice"));
        assertTrue(!clients.toString().contains("alice-test-key"), "client keys must never be listed");

        final java.net.http.HttpResponse<String> profile = get("/clients/alice/mobileconfig");
        assertEquals(200, profile.statusCode());
        assertTrue(profile.headers().firstValue("Content-Type").orElse("")
                .startsWith("application/x-apple-aspen-config"));
        assertTrue(profile.body().contains("<key>LocalIdentifier</key><string>alice</string>"));
        // Present so iOS doesn't prompt for them while installing; Espresso ignores both.
        assertTrue(profile.body().contains("<key>AuthName</key><string>alice</string>"));
        assertTrue(profile.body().contains("<key>AuthPassword</key><string>unused</string>"));
        assertTrue(profile.body().contains("<key>RemoteIdentifier</key><string>vpn.example.com</string>"));
        assertTrue(profile.body().contains("alice-test-key-0123456789abcdef"));

        assertEquals(404, get("/clients/mallory/mobileconfig").statusCode());
    }

    // Helpers

    private static byte[] udp(
            final int source,
            final int sourcePort,
            final int destination,
            final int destinationPort,
            final byte[] payload) {
        final byte[] datagram = ByteBuffer.allocate(8 + payload.length)
                .putShort((short) sourcePort).putShort((short) destinationPort)
                .putShort((short) (8 + payload.length)).putShort((short) 0)
                .put(payload)
                .array();
        return Ipv4.build(Ipv4.PROTOCOL_UDP, source, destination, 1, datagram);
    }

    private void runTcpEcho() {
        while (!tcpEcho_.isClosed()) {
            try (Socket socket = tcpEcho_.accept()) {
                final InputStream in = socket.getInputStream();
                final OutputStream out = socket.getOutputStream();
                in.transferTo(out);
            } catch (final IOException e) {
                // Closed.
            }
        }
    }

    private void runUdpEcho() {
        final byte[] buffer = new byte[2048];
        while (!udpEcho_.isClosed()) {
            try {
                final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                udpEcho_.receive(packet);
                udpEcho_.send(new DatagramPacket(packet.getData(), packet.getLength(), packet.getSocketAddress()));
            } catch (final IOException e) {
                // Closed.
            }
        }
    }

    /**
     * Just enough of a TCP client, speaking through the tunnel, to drive the server's
     * userspace TCP endpoint: in-order data only, an ACK for every segment.
     */
    private static final class TunnelTcpClient {

        private final TestIkeInitiator phone_;
        private final int client_;
        private final int clientPort_;
        private final int server_;
        private final int serverPort_;

        private int sndNxt_ = Bytes.randomInt();
        private int rcvNxt_;
        private boolean finReceived_;

        private TunnelTcpClient(
                final TestIkeInitiator phone,
                final int client,
                final int clientPort,
                final int server,
                final int serverPort) {
            phone_ = phone;
            client_ = client;
            clientPort_ = clientPort;
            server_ = server;
            serverPort_ = serverPort;
        }

        /* package */ void connect() throws IOException {
            sendSegment(TcpSegment.SYN, new byte[0], 1360);
            sndNxt_++;
            final TcpSegment synAck = next();
            if (synAck.has(TcpSegment.RST) || !synAck.has(TcpSegment.SYN) || synAck.acknowledgment() != sndNxt_) {
                throw new IOException("Connection refused");
            }
            assertTrue(synAck.mss() > 0, "SYN-ACK must carry an MSS option");
            rcvNxt_ = synAck.sequence() + 1;
            sendSegment(TcpSegment.ACK, new byte[0], -1);
        }

        /* package */ void send(
                final byte[] data) throws IOException {
            for (int offset = 0; offset < data.length; offset += 1000) {
                final byte[] chunk = Bytes.slice(data, offset, Math.min(1000, data.length - offset));
                sendSegment(TcpSegment.ACK | TcpSegment.PSH, chunk, -1);
                sndNxt_ += chunk.length;
            }
        }

        /* package */ byte[] read(
                final int length) throws IOException {
            final ByteArrayOutputStream received = new ByteArrayOutputStream();
            while (received.size() < length) {
                final TcpSegment segment = next();
                if (segment.payload().length > 0 && segment.sequence() == rcvNxt_) {
                    received.writeBytes(segment.payload());
                    rcvNxt_ += segment.payload().length;
                }
                if (segment.has(TcpSegment.FIN) && segment.sequence() + segment.payload().length == rcvNxt_) {
                    rcvNxt_++;
                    finReceived_ = true;
                }
                if (segment.payload().length > 0 || segment.has(TcpSegment.FIN)) {
                    sendSegment(TcpSegment.ACK, new byte[0], -1);
                }
            }
            return received.toByteArray();
        }

        /* package */ void close() throws IOException {
            sendSegment(TcpSegment.FIN | TcpSegment.ACK, new byte[0], -1);
            sndNxt_++;
        }

        /* package */ boolean awaitFin() throws IOException {
            while (!finReceived_) {
                final TcpSegment segment = next();
                if (segment.has(TcpSegment.FIN)) {
                    rcvNxt_ = segment.sequence() + segment.payload().length + 1;
                    finReceived_ = true;
                    sendSegment(TcpSegment.ACK, new byte[0], -1);
                }
            }
            return true;
        }

        private TcpSegment next() throws IOException {
            while (true) {
                final byte[] packet = phone_.receivePacket();
                final Ipv4.Header ip = Ipv4.parseHeader(packet);
                if (ip.protocol() != Ipv4.PROTOCOL_TCP) {
                    continue;
                }
                final TcpSegment segment = TcpSegment.parse(packet, ip);
                if (segment.destinationPort() == clientPort_) {
                    return segment;
                }
            }
        }

        private void sendSegment(
                final int flags,
                final byte[] payload,
                final int mss) throws IOException {
            phone_.sendPacket(TcpSegment.build(client_, clientPort_, server_, serverPort_, sndNxt_, rcvNxt_, flags,
                    65_535, mss, payload, 1));
        }

    }

}
