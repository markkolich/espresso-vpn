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
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TCP window scaling (RFC 7323) in the userspace TCP stack. Without it every connection through
 * the tunnel is capped at 64 KiB in flight, about 12 Mbit/s at a 43 ms round trip. A client that
 * offers the option gets Espresso's shift back, and both directions' windows are scaled.
 */
public final class WindowScalingEndToEndTest extends AbstractEndToEndTest {

    private static final int CLIENT_SHIFT = 4;
    private static final int OUR_SHIFT = 7;

    private EchoServers servers_;

    public WindowScalingEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        // Each connection is sent 4 MiB as soon as it opens, as from a download.
        servers_ = EchoServers.start(4 * 1024 * 1024);
        return ImmutableMap.of("espresso.network.dns", "127.0.0.1:" + servers_.getPort());
    }

    @AfterAll
    public void stopServers() {
        servers_.close();
    }

    @Test
    public void windowsAreScaledBothWaysTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 45000, GATEWAY, 53,
                    CLIENT_SHIFT);
            flow.connect();
            assertEquals(OUR_SHIFT, flow.getSynAck().windowScale(), "the SYN-ACK offers Espresso's shift");

            // The initial burst; its segments advertise Espresso's receive window, scaled: more than
            // 16 bits could ever say.
            final TunnelTcpClient.Collected burst = flow.collect(300);
            assertTrue(burst.bytes() > 0L);
            final long advertised = (long) burst.last().window() << OUR_SHIFT;
            assertTrue(advertised > 65_535L, "advertised " + advertised + " bytes");

            // Acknowledge everything with a window field of 100: scaled by the client's shift, that is
            // 1600 bytes. Unscaled, Espresso would send at most 100.
            flow.ackWithWindow(100);
            final long more = flow.collect(300).bytes();
            assertTrue(more > 100L && more <= 100L << CLIENT_SHIFT, "sent " + more + " bytes");
            flow.reset();
        }
    }

    @Test
    public void clientsWithoutTheOptionAreNotScaledTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 45001, GATEWAY, 53);
            flow.connect();
            assertEquals(-1, flow.getSynAck().windowScale(), "no option offered, none answered (RFC 7323 1.3)");
            flow.reset();
        }
    }

}
