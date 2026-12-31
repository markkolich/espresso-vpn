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

import espresso.engine.crypto.Bytes;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The tunnel follows the client to a new address without reconnecting, as when a phone moves
 * between Wi-Fi and cellular: explicitly with MOBIKE (RFC 4555), and implicitly when a NAT
 * rebinds and authenticated ESP arrives from a new port (RFC 3948). Only authenticated packets
 * move it: a forged packet from elsewhere does not redirect the client's traffic.
 *
 * <p>Each move is simulated by switching the test client to a new local port; the server tells
 * addresses apart by IP and port alike.
 */
public final class MobikeEndToEndTest extends AbstractEndToEndTest {

    public MobikeEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void updateSaAddressesMovesTheTunnelTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage auth = phone.connect("alice", "alice-test-key-0123456789abcdef");
            assertTrue(auth.findNotify(NotifyType.MOBIKE_SUPPORTED).isPresent(), "MOBIKE must be negotiated");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());

            // "Switch networks", then tell the server.
            phone.moveToNewPort();
            final byte[] cookie2 = Bytes.random(16);
            final IkeMessage update = phone.updateSaAddresses(cookie2);

            // RFC 4555 3.5: the response carries NAT detection for the new path, and COOKIE2
            // echoed back.
            assertTrue(update.findNotify(NotifyType.NAT_DETECTION_SOURCE_IP).isPresent());
            assertTrue(update.findNotify(NotifyType.NAT_DETECTION_DESTINATION_IP).isPresent());
            assertArrayEquals(cookie2, update.findNotify(NotifyType.COOKIE2).orElseThrow().data());
            assertTrue(peerOf("alice").endsWith(":" + phone.getLocalPort()), "peer is " + peerOf("alice"));

            // The same SAs keep working from the new address, in both directions.
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            assertEquals(1, findSa("alice").path("children").size());
        }
    }

    @Test
    public void natRebindingFollowsAuthenticatedEspTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());

            // The NAT gave us a new port, and nobody said a word about it in IKE.
            phone.moveToNewPort();

            // The reply to ESP from the new port comes back to the new port.
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            assertTrue(peerOf("bob@example.com").endsWith(":" + phone.getLocalPort()));
        }
    }

    @Test
    public void forgedPacketsDoNotRedirectTheTunnelTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            final String peer = peerOf("carol");
            final long authFailures = getJson("/status").path("ike").path("stats").path("espAuthFailures").asLong();

            // An attacker who saw the (cleartext) SPI sends garbage for it from another address.
            phone.sendFromElsewhere(phone.forgedEsp());
            Thread.sleep(200L);

            assertEquals(authFailures + 1,
                    getJson("/status").path("ike").path("stats").path("espAuthFailures").asLong());
            assertEquals(peer, peerOf("carol"), "a forged packet must not move the tunnel");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
        }
    }

    /**
     * A late ESP packet from another address (reordered, or captured and replayed there by
     * someone on the path) is still delivered, since it is authentic and new to the replay
     * window, but does not move the tunnel: only the newest packet says where the client is.
     */
    @Test
    public void lateEspFromElsewhereDoesNotMoveTheTunnelTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("dave", "dave-test-key-0123456789abcdef");
            final byte[] late = phone.seal(echoRequest(phone, 1));
            phone.sendEsp(phone.seal(echoRequest(phone, 2)));
            phone.receivePacket();
            final String peer = peerOf("dave");

            phone.sendFromElsewhere(late);
            // The reply to the late ping still comes here, where the client is.
            assertEquals(GATEWAY, Ipv4.parseHeader(phone.receivePacket()).source());
            assertEquals(peer, peerOf("dave"), "a late packet must not move the tunnel");
        }
    }

    /**
     * A phone switching networks can still send ESP on the old one after its MOBIKE update: the
     * newest packet yet, but not from where the phone is going. It is delivered, and answered at
     * the new address. The NAT there giving the phone a new port is still followed at once.
     */
    @Test
    public void espFromTheAddressJustLeftDoesNotMoveTheTunnelBackTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());

            final int left = phone.getLocalPort();
            phone.moveToNewPort();
            phone.updateSaAddresses(Bytes.random(16));
            phone.sendFromPort(left, phone.seal(echoRequest(phone, 2)));
            assertEquals(GATEWAY, Ipv4.parseHeader(phone.receivePacket()).source());
            assertTrue(peerOf("alice").endsWith(":" + phone.getLocalPort()), "peer is " + peerOf("alice"));

            phone.moveToNewPort();
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 3)).source());
            assertTrue(peerOf("alice").endsWith(":" + phone.getLocalPort()), "peer is " + peerOf("alice"));
        }
    }

    private String peerOf(
            final String identity) throws Exception {
        return findSa(identity).path("peer").asText();
    }

}
