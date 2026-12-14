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
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ESP on crypto threads ({@code espresso.network.threads = 3}): two devices' tunnels at once,
 * each a stream that must arrive whole and in order, with nothing dropped on the way between the
 * event loop and the crypto threads.
 */
public final class CryptoThreadsEndToEndTest extends AbstractEndToEndTest {

    private static final int DNS_PORT = 53;
    private static final int STREAM_BYTES = 200_000;

    private EchoServers echo_;

    public CryptoThreadsEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        echo_ = EchoServers.start();
        return ImmutableMap.of(
                "espresso.network.dns", "127.0.0.1:" + echo_.getPort(),
                "espresso.network.threads", "3");
    }

    @AfterAll
    public void stopEchoServers() {
        echo_.close();
    }

    @Test
    public void twoDevicesStreamThroughCryptoThreadsTest() throws Exception {
        try (TestIkeInitiator alice = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator bob = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            alice.connect("alice", "alice-test-key-0123456789abcdef");
            bob.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(alice, 1)).source());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(bob, 1)).source());

            final byte[] aliceData = stream(1);
            final byte[] bobData = stream(7);
            final TunnelTcpClient aliceTcp = new TunnelTcpClient(alice, alice.getVirtualIp(), 42000, GATEWAY,
                    DNS_PORT, 7);
            final TunnelTcpClient bobTcp = new TunnelTcpClient(bob, bob.getVirtualIp(), 42000, GATEWAY, DNS_PORT, 7);
            aliceTcp.connect();
            bobTcp.connect();
            // Both in flight together, then each echoed back whole and in order.
            aliceTcp.send(aliceData);
            bobTcp.send(bobData);

            assertArrayEquals(aliceData, aliceTcp.read(aliceData.length));
            assertArrayEquals(bobData, bobTcp.read(bobData.length));
            aliceTcp.close();
            bobTcp.close();
        }

        final JsonNode stats = getJson("/status").path("ike").path("stats");
        assertEquals(0, stats.path("cryptoDropped").asLong());
        assertEquals(0, stats.path("espReplays").asLong());
        assertEquals(0, stats.path("espAuthFailures").asLong());

        final Set<String> threads = Thread.getAllStackTraces().keySet().stream()
                .map(Thread::getName)
                .collect(ImmutableSet.toImmutableSet());
        // Each tunnel is pinned to a crypto thread by its SPI, so which ones started varies; a
        // crypto thread starts only when it first has work.
        assertTrue(threads.stream().anyMatch(name -> name.startsWith("espresso-crypto-")), threads::toString);
        assertTrue(getJson("/config").toString().contains("3 (1 main, 2 encrypting)"));
    }

    private static byte[] stream(
            final int seed) {
        final byte[] data = new byte[STREAM_BYTES];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i * seed + (i >>> 8));
        }

        return data;
    }

}
