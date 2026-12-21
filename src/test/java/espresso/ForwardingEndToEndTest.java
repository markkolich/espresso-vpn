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

import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.collect.ImmutableMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The gateway's forwards ({@code espresso.network.forwards}): a device connects to the gateway's
 * port and reaches a service on this host's loopback, here an echo server; a forward that isn't
 * for the device refuses it, and the Forwarding page counts both.
 */
public final class ForwardingEndToEndTest extends AbstractEndToEndTest {

    private static final int FOR_EVERYONE = 8081;
    private static final int FOR_BOB = 8082;
    private static final int OVER_HTTPS = 8083;

    private EchoServers echo_;

    public ForwardingEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        echo_ = EchoServers.start();
        final String echo = "127.0.0.1:" + echo_.getPort();

        // Typesafe Config reads keys numbered from 0 as a list.
        return ImmutableMap.<String, String>builder()
                .put("espresso.network.forwards.0.port", String.valueOf(FOR_EVERYONE))
                .put("espresso.network.forwards.0.to", echo)
                .put("espresso.network.forwards.0.name", "foobar")
                .put("espresso.network.forwards.0.path", "/foobar/")
                .put("espresso.network.forwards.1.port", String.valueOf(FOR_BOB))
                .put("espresso.network.forwards.1.to", echo)
                .put("espresso.network.forwards.1.clients.0", "bob@example.com")
                .put("espresso.network.forwards.2.port", String.valueOf(OVER_HTTPS))
                .put("espresso.network.forwards.2.to", echo)
                .put("espresso.network.forwards.2.path", "/")
                .put("espresso.network.forwards.2.https", "true")
                .build();
    }

    @AfterAll
    public void stopEchoServers() {
        echo_.close();
    }

    @Test
    public void relaysTheGatewaysPortsToTheirServicesForTheirDevicesOnlyTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final int client = phone.getVirtualIp();

            final TunnelTcpClient forwarded = new TunnelTcpClient(phone, client, 42_000, GATEWAY, FOR_EVERYONE);
            forwarded.connect();
            final byte[] message = "foobar through the gateway".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            forwarded.send(message);
            assertArrayEquals(message, forwarded.read(message.length));

            forwarded.close();
            assertTrue(forwarded.awaitFin(), "the echo server's FIN never arrived");

            final TunnelTcpClient notForAlice = new TunnelTcpClient(phone, client, 42_001, GATEWAY, FOR_BOB);
            final IOException refused = assertThrows(IOException.class, notForAlice::connect);
            assertEquals("Connection refused", refused.getMessage());
        }

        final JsonNode forwards = getJson("/forwarding").path("forwards");
        assertEquals(3, forwards.size());
        final JsonNode foobar = forwards.get(0);
        assertEquals("foobar", foobar.path("name").asText());
        assertEquals("10.77.0.1:" + FOR_EVERYONE, foobar.path("gateway").asText());
        assertEquals("http://10.77.0.1:" + FOR_EVERYONE + "/foobar/", foobar.path("link").asText());
        assertEquals("Every device", foobar.path("devices").asText());
        assertEquals("1", foobar.path("opened").asText());
        final JsonNode bob = forwards.get(1);

        assertEquals("bob@example.com", bob.path("devices").asText());
        assertEquals("1", bob.path("refused").asText());
        assertTrue(bob.path("link").isMissingNode() || bob.path("link").isNull(), "no path, no link");
        assertEquals("https://10.77.0.1:" + OVER_HTTPS + "/", forwards.get(2).path("link").asText());
    }

}
