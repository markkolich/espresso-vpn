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
import com.google.common.net.HttpHeaders;
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.net.Ipv4;
import espresso.engine.net.TcpSegment;
import espresso.engine.net.TestMessages;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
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

    private EchoServers echo_;

    public TunnelEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        // A TCP and a UDP echo server on the same port, standing in for the upstream resolver.
        echo_ = EchoServers.start();
        return ImmutableMap.of("espresso.network.dns", "127.0.0.1:" + echo_.getPort());
    }

    @AfterAll
    public void stopEchoServers() {
        echo_.close();
    }

    @Test
    public void connectsAndPingsTheGateway() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage auth = phone.connect("alice", "alice-test-key-0123456789abcdef");

            assertTrue(auth.findNotify(NotifyType.MOBIKE_SUPPORTED).isPresent());
            assertTrue(Ipv4.format(phone.getVirtualIp()).startsWith("10.77.0."));
            assertEquals(GATEWAY, phone.getDnsServer());
            // By default a full tunnel: TSr is everything, with the pool inside it, not added again.
            final TsPayload tsr = TsPayload.parse(auth.first(PayloadType.TSR).orElseThrow().body());
            assertEquals(1, tsr.selectors().size());
            assertEquals(0, tsr.selectors().get(0).startIpv4());
            assertEquals(-1, tsr.selectors().get(0).endIpv4());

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

    /**
     * The device's latency comes from its TCP round trips: the handshake's, and each ACK of new
     * data, through the tunnel.
     */
    @Test
    public void measuresLatencyConnectionsAndTheMixFromTcpFlows() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            final TunnelTcpClient tcp = new TunnelTcpClient(phone, phone.getVirtualIp(), 41500, GATEWAY, DNS_PORT);
            tcp.connect();
            final byte[] message = "foobar".getBytes(StandardCharsets.US_ASCII);
            tcp.send(message);
            assertArrayEquals(message, tcp.read(message.length));
            tcp.close();
            assertTrue(tcp.awaitFin(), "the server's FIN never arrived");

            final JsonNode activity = getJson("/clients/carol/activity");
            final JsonNode lowest = activity.get("latency").get("lowestMicros");
            final long newest = lowest.get(lowest.size() - 1).asLong();
            assertTrue(newest >= 0L, "no round trip was measured");
            assertTrue(activity.get("segments").get("totals").get(0).asLong() >= 1L, "no data segment counted");
            assertTrue(activity.get("connectionsOpened").get("totals").get(0).asLong() >= 1L,
                    "no connection counted");
            assertTrue(activity.get("mix").get("totals").get(0).asLong() > 0L, "no TCP bytes in the mix");
            final String metrics = getPage("/metrics").body();
            assertTrue(metrics.contains("# TYPE espresso_client_round_trip_seconds gauge\n"));
            assertTrue(metrics.contains("espresso_client_round_trip_seconds{client=\"carol\"} "));
            assertTrue(metrics.contains("espresso_client_tcp_segments_sent_total{client=\"carol\"} "));
            assertTrue(metrics.contains("espresso_client_tcp_connections_opened_total{client=\"carol\"} "));
            assertTrue(metrics.contains("espresso_client_protocol_bytes_total{client=\"carol\",protocol=\"tcp\"} "));
            final String page = getPage("/devices/carol").body();
            assertTrue(page.contains("<path class=\"rtt\" d=\"M"));
            assertTrue(page.contains("<polyline class=\"conn\" points=\""));
            assertTrue(page.contains("<div class=\"mix\"><span class=\"tcp\""));
        }
    }

    /**
     * The device page's live connections: each open flow with what it has carried, named by the
     * TLS server name its first bytes give, or by what the device looked up in DNS.
     */
    @Test
    public void showsEachOpenConnectionByName() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            final int client = phone.getVirtualIp();
            // The echo server plays the resolver: the phone's "lookup" comes back as the answer.
            final int quicServer = Ipv4.parse("192.0.2.44");
            phone.sendPacket(udp(client, 40100, GATEWAY, DNS_PORT,
                    TestMessages.dnsResponse("quic.example.com", quicServer)));
            phone.receivePacket();
            // QUIC to the address it was given; nothing answers from TEST-NET, but the flow is open.
            phone.sendPacket(udp(client, 40101, quicServer, 443, new byte[] {1, 2, 3}));
            // TCP whose first bytes are a ClientHello naming its server.
            final TunnelTcpClient tcp = new TunnelTcpClient(phone, client, 41600, GATEWAY, DNS_PORT);
            tcp.connect();
            final byte[] hello = TestMessages.clientHello("tls.example.com", 100);
            tcp.send(hello);
            assertArrayEquals(hello, tcp.read(hello.length));

            final JsonNode open = getJson("/devices/carol/connections");
            assertTrue(open.get("connected").asBoolean());
            final JsonNode tls = connection(open, "tcp-41600-");
            assertEquals("tls.example.com", tls.get("host").asText());
            assertEquals("TLS", tls.get("hostSource").asText());
            assertEquals(hello.length, tls.get("upBytes").asLong());
            assertEquals(hello.length, tls.get("downBytes").asLong());
            assertEquals("open", tls.get("state").asText());
            final JsonNode quic = connection(open, "quic-40101-192.0.2.44-443");
            assertEquals("QUIC", quic.get("protocol").asText());
            assertEquals("quic.example.com", quic.get("host").asText());
            assertEquals("DNS", quic.get("hostSource").asText());
            assertEquals(3L, quic.get("upBytes").asLong());
            for (final JsonNode c : open.get("connections")) {
                assertTrue(!c.get("id").asText().startsWith("udp-40100-"), "DNS lookups are counted, not listed");
            }

            // The page, and the fragment it polls, show the same.
            assertTrue(getPage("/devices/carol").body().contains("<strong>tls.example.com</strong>"));
            final String fragment = getPage("/devices/carol/connections").body();
            assertTrue(fragment.contains("data-id=\"tcp-41600-"));
            assertTrue(fragment.contains("<strong>quic.example.com</strong>"));
            tcp.close();
        }
        assertEquals(404, get("/devices/mallory/connections").statusCode());
        assertEquals(404, getPage("/devices/mallory/connections").statusCode());
    }

    private static JsonNode connection(
            final JsonNode open,
            final String idPrefix) {
        for (final JsonNode c : open.get("connections")) {
            if (c.get("id").asText().startsWith(idPrefix)) {
                return c;
            }
        }
        throw new AssertionError("no connection " + idPrefix + " in " + open);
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

    /**
     * ChaCha20-Poly1305 for both SAs, including a PFS rekey of the Child SA.
     */
    @Test
    public void tunnelsWithChaCha20Poly1305() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_,
                TestIkeInitiator.CHACHA_SUITE, TestIkeInitiator.CHACHA_CHILD_SUITE)) {
            phone.connect("dave", "dave-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            assertTrue(findSa("dave").path("suite").asText().startsWith("CHACHA20_POLY1305-256/"));

            phone.rekeyChild();
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            assertTrue(findSa("dave").path("children").get(0).path("suite").asText().startsWith("CHACHA20_POLY1305"));
            phone.disconnect();
        }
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
            // Nor is link-local, where cloud hosts serve their metadata (and credentials): refused
            // by policy, not merely unreachable from here.
            final long refused = getJson("/status").path("ike").path("stats").path("netRefused").asLong();
            assertThrows(IOException.class, new TunnelTcpClient(phone, phone.getVirtualIp(), 42001,
                    Ipv4.parse("169.254.169.254"), 80)::connect);
            assertEquals(refused + 1, getJson("/status").path("ike").path("stats").path("netRefused").asLong());
        }
    }

    /**
     * A tiny MSS option would make Espresso send, and encrypt, a packet for every byte or two of a
     * download, which is CPU every other client shares (the low-MSS resource exhaustion of Linux's
     * CVE-2019-11479). It is raised to RFC 9293's 536.
     */
    @Test
    public void tinyMssIsRaisedToTheMinimum() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            final TunnelTcpClient tcp = new TunnelTcpClient(phone, phone.getVirtualIp(), 43000, GATEWAY, 53)
                    .withMss(1);
            tcp.connect();
            tcp.send(new byte[1000]);
            assertEquals(536, tcp.nextDataSegment().payload().length);
            tcp.reset();
        }
    }

    /**
     * Sequence numbers compare modulo 2^32. A segment exactly 2^31 away from what Espresso
     * expects is old data, not a FIN that half closes the connection.
     */
    @Test
    public void segmentHalfTheSequenceSpaceAwayIsNotAFin() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("erin", "erin-test-key-0123456789abcdef");
            final TunnelTcpClient tcp = new TunnelTcpClient(phone, phone.getVirtualIp(), 43001, GATEWAY, 53);
            tcp.connect();
            tcp.sendAt(Integer.MIN_VALUE, TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
            final byte[] data = "still open".getBytes(StandardCharsets.US_ASCII);
            tcp.send(data);
            assertArrayEquals(data, tcp.read(data.length));
            tcp.reset();
        }
    }

    @Test
    public void statusPageShowsConnectedClients() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            ping(phone, 1);

            final java.net.http.HttpResponse<String> page = getPage("/");
            assertEquals(200, page.statusCode());
            assertTrue(page.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse("").startsWith("text/html"));
            final String html = page.body();
            assertTrue(html.contains("<title>Espresso VPN</title>"));
            assertTrue(html.contains("☕"), "the coffee icon survives the template's UTF-8 round trip");
            assertTrue(html.contains("<strong>alice</strong>"), "the connected client is listed");
            final String devices = getPage("/devices").body();
            assertTrue(devices.contains(Ipv4.format(phone.getVirtualIp())), "with its virtual IP");
            assertTrue(devices.contains("/espresso/api/v1/clients/alice/mobileconfig"), "with a profile link");
            assertTrue(getPage("/config").body().contains("vpn.example.com"), "and the server identity");
            for (final String path : new String[] {"/", "/devices", "/devices/alice", "/activity", "/config",
                    "/diagnostics"}) {
                assertTrue(!getPage(path).body().contains("alice-test-key"), "keys never appear on " + path);
            }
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
        assertTrue(profile.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse("")
                .startsWith("application/x-apple-aspen-config"));
        assertEquals("attachment; filename=\"alice.mobileconfig\"",
                profile.headers().firstValue(HttpHeaders.CONTENT_DISPOSITION).orElse(""),
                "saved as alice.mobileconfig");
        assertTrue(profile.body().contains("<key>LocalIdentifier</key><string>alice</string>"));
        assertTrue(profile.body().contains("<key>PayloadDisplayName</key><string>Espresso VPN</string>"));
        assertTrue(!profile.body().contains("(alice)"), "the client id stays out of display names");
        // Present so iOS doesn't prompt for them while installing; Espresso ignores both.
        assertTrue(profile.body().contains("<key>AuthName</key><string>alice</string>"));
        assertTrue(profile.body().contains("<key>AuthPassword</key><string>unused</string>"));
        assertTrue(profile.body().contains("<key>RemoteIdentifier</key><string>vpn.example.com</string>"));
        assertTrue(profile.body().contains("alice-test-key-0123456789abcdef"));
        // The defaults: no Connect On Demand, and a check every 10 minutes.
        assertTrue(profile.body().contains("<key>OnDemandEnabled</key><integer>0</integer>"));
        assertTrue(profile.body().contains("<key>DeadPeerDetectionRate</key><string>Medium</string>"));
        assertTrue(profile.body().contains("<key>IncludeAllNetworks</key><integer>0</integer>"));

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

}
