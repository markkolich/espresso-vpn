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

import com.google.common.net.HttpHeaders;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Devices on the VPN reach the admin API at the gateway ({@code espresso.network.admin}), with
 * no port opened: the gateway's port 80 is relayed to the admin API.
 */
public final class AdminOverTunnelEndToEndTest extends AbstractEndToEndTest {

    public AdminOverTunnelEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void relaysTheGatewaysPort80ToTheAdminApiTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");

            final String page = httpGet(phone, 41001, "/espresso/");
            assertTrue(page.startsWith("HTTP/1.1 200"), page);
            assertTrue(page.contains("Espresso VPN"));

            // All of the admin API, profiles included.
            final String profile = httpGet(phone, 41002, "/espresso/api/v1/clients/alice/mobileconfig");
            assertTrue(profile.startsWith("HTTP/1.1 200"), profile);
            assertTrue(profile.contains("<key>LocalIdentifier</key><string>alice</string>"));

            // The gateway still only offers DNS and the admin API.
            final TunnelTcpClient other = new TunnelTcpClient(phone, phone.getVirtualIp(), 41003, GATEWAY, 443);
            assertThrows(IOException.class, other::connect);
        }
    }

    private static String httpGet(
            final TestIkeInitiator phone,
            final int clientPort,
            final String path) throws IOException {
        final TunnelTcpClient tcp = new TunnelTcpClient(phone, phone.getVirtualIp(), clientPort, GATEWAY, 80);
        tcp.connect();
        tcp.send(("GET " + path + " HTTP/1.1\r\n" + HttpHeaders.HOST + ": 10.77.0.1\r\n" + HttpHeaders.CONNECTION
                + ": close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));

        return new String(tcp.readToFin(), StandardCharsets.UTF_8);
    }

}
