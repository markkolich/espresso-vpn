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

package espresso;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The network stack's buffer budget. A client that opens many connections to fast servers and
 * never acknowledges what it is sent would otherwise make the stack hold up to 256 KiB per
 * connection, 1024 connections per client: more than the heap. Here the budget is 64 KiB, and
 * each of 8 connections is sent 1 MiB.
 */
public final class BufferBudgetEndToEndTest extends AbstractEndToEndTest {

    private static final int BUDGET = 64 * 1024;
    private static final int BURST = 1024 * 1024;
    private static final int FLOWS = 8;

    /**
     * Each socket read is sized to what is left of the budget, so a connection overshoots it by at
     * most a byte (a read buffer can't be empty). Reads used to be sized from past reads alone, so
     * every connection with one under way could bring in up to 64 KiB past the budget.
     */
    private static final long CEILING = BUDGET + FLOWS;

    private EchoServers servers_;

    public BufferBudgetEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        servers_ = EchoServers.start(BURST);
        return ImmutableMap.of(
                "espresso.network.dns", "127.0.0.1:" + servers_.getPort(),
                "espresso.network.max-buffered-bytes", String.valueOf(BUDGET));
    }

    @AfterAll
    public void stopServers() {
        servers_.close();
    }

    @Test
    public void bufferedDataStaysWithinTheBudgetAndRecoversTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");

            // Eight downloads the client never reads.
            final List<TunnelTcpClient> flows = Lists.newArrayList();
            for (int i = 0; i < FLOWS; i++) {
                final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 43000 + i, GATEWAY, 53);
                flow.connect();
                flows.add(flow);
            }

            Thread.sleep(1_000L);

            final long buffered = bufferedBytes();
            assertTrue(buffered > 0L, "the stack is holding data for the client");
            assertTrue(buffered <= CEILING, "buffered " + buffered + " bytes, more than " + CEILING);

            // Abort them all: everything they held is released ...
            for (final TunnelTcpClient flow : flows) {
                flow.reset();
            }

            // Wait for every connection to close first: until then, the ones still open legitimately
            // read more as the others free budget.
            final long deadline = System.currentTimeMillis() + 5_000L;
            while (stats().path("tcpFlows").asInt() > 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(25L);
            }

            assertEquals(0, stats().path("tcpFlows").asInt());
            assertEquals(0L, bufferedBytes(), "nothing is left accounted once every connection is closed");

            // ... and a new connection gets data flowing again.
            final TunnelTcpClient fresh = new TunnelTcpClient(phone, phone.getVirtualIp(), 44000, GATEWAY, 53);
            fresh.connect();
            assertTrue(fresh.read(32 * 1024).length >= 32 * 1024, "the new connection receives data");
            fresh.reset();
        }
    }

    private com.fasterxml.jackson.databind.JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

    private long bufferedBytes() throws Exception {
        return stats().path("bufferedBytes").asLong();
    }

}
