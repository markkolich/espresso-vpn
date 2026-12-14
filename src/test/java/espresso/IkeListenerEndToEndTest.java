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
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sends real UDP datagrams to both IKE listeners and checks, through the status API, that each
 * one was classified as expected. The listeners answer nothing yet, so the counters are the
 * only observable effect.
 */
public final class IkeListenerEndToEndTest extends AbstractEndToEndTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final long POLL_MILLIS = 25L;

    public IkeListenerEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void classifiesDatagramsOnBothPortsTest() throws Exception {
        final byte[] ikeSaInit = ikeSaInitHeader();

        try (DatagramChannel client = DatagramChannel.open()) {
            // IKE port: a bare IKE message, and some garbage.
            send(client, ikeAddress_, ikeSaInit);
            send(client, ikeAddress_, new byte[] {1, 2, 3});

            // NAT-T port: IKE behind the non-ESP marker, ESP, a NAT-keepalive, and garbage.
            final byte[] markedIke = new byte[4 + ikeSaInit.length];
            System.arraycopy(ikeSaInit, 0, markedIke, 4, ikeSaInit.length);
            send(client, natTraversalAddress_, markedIke);
            send(client, natTraversalAddress_, new byte[] {0, 0, 0x10, 0x01, 0, 0, 0, 1, 42});
            send(client, natTraversalAddress_, new byte[] {(byte) 0xff});
            send(client, natTraversalAddress_, new byte[] {7, 7});
        }

        final JsonNode stats = awaitDatagrams(6);
        assertEquals(2, stats.path("ikeMessages").asLong());
        assertEquals(1, stats.path("espPackets").asLong());
        assertEquals(1, stats.path("natKeepalives").asLong());
        assertEquals(2, stats.path("malformed").asLong());
    }

    private JsonNode awaitDatagrams(
            final long expected) throws Exception {
        final Instant deadline = Instant.now().plus(TIMEOUT);
        JsonNode stats = getJson("/status").path("ike").path("stats");
        while (stats.path("datagrams").asLong() < expected && Instant.now().isBefore(deadline)) {
            Thread.sleep(POLL_MILLIS);
            stats = getJson("/status").path("ike").path("stats");
        }

        assertTrue(stats.path("datagrams").asLong() >= expected, "Timed out waiting for datagrams: " + stats);
        return stats;
    }

    private static void send(
            final DatagramChannel client,
            final InetSocketAddress target,
            final byte[] payload) throws Exception {
        client.send(ByteBuffer.wrap(payload), target);
    }

    /**
     * A header-only IKE_SA_INIT request: no payloads, so a 28 byte message.
     */
    private static byte[] ikeSaInitHeader() {
        final ByteBuffer buffer = ByteBuffer.allocate(28);
        buffer.putLong(0x0123456789abcdefL); // initiator SPI
        buffer.putLong(0L); // responder SPI
        buffer.put((byte) 0); // no next payload
        buffer.put((byte) 0x20); // version 2.0
        buffer.put((byte) 34); // IKE_SA_INIT
        buffer.put((byte) 0x08); // Initiator
        buffer.putInt(0); // message ID
        buffer.putInt(28); // length

        return buffer.array();
    }

}
