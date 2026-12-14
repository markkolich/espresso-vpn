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
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.PayloadType;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * COOKIE challenges (RFC 7296 2.6) against half-open floods. Without them, spoofed IKE_SA_INITs
 * could fill every half-open slot (locking real clients out) and make the server do a
 * Diffie-Hellman for each one. Here the threshold is 2 so a test can reach it.
 */
public final class CookieEndToEndTest extends AbstractEndToEndTest {

    public CookieEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of(
                "espresso.ike.cookie-threshold", "2",
                // Long enough that the deliberately half-open SAs outlive the test.
                "espresso.ike.half-open-timeout", "60s");
    }

    @Test
    public void cookiesAreDemandedUnderLoadAndOnlyGenuineOnesAcceptedTest() throws Exception {
        // Below the threshold: no challenge.
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            assertTrue(phone.connect("alice", "alice-test-key-0123456789abcdef").first(PayloadType.AUTH).isPresent());
            assertFalse(phone.wasCookieChallenged());
            phone.disconnect();
        }

        // Reach the threshold with two clients that never authenticate.
        for (int i = 0; i < 2; i++) {
            try (TestIkeInitiator idle = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                idle.initOnly();
            }
        }

        assertEquals(2, stats().path("halfOpen").asInt());

        // A source that never answers the challenge (as a spoofed one cannot) gets only a cookie:
        // no Diffie-Hellman, no state.
        final byte[] issued;
        try (TestIkeInitiator flood = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage challenge = flood.initIgnoringCookies();
            assertTrue(challenge.findNotify(NotifyType.COOKIE).isPresent());
            assertTrue(challenge.first(PayloadType.KE).isEmpty());
            issued = challenge.findNotify(NotifyType.COOKIE).orElseThrow().data();
        }

        assertEquals(2, stats().path("halfOpen").asInt());
        assertTrue(stats().path("cookiesSent").asLong() >= 1);

        // A forged cookie, and a genuine one replayed with another nonce and SPI, are both just
        // challenged again: the cookie is bound to the request it was issued for.
        try (TestIkeInitiator forger = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            for (final byte[] cookie : new byte[][] {Bytes.random(33), issued}) {
                final IkeMessage response = forger.initWithCookie(cookie);
                assertTrue(response.findNotify(NotifyType.COOKIE).isPresent());
                assertTrue(response.first(PayloadType.KE).isEmpty());
            }
        }

        assertEquals(2, stats().path("halfOpen").asInt());

        // A real client answers the challenge and connects as usual.
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage auth = phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            assertTrue(phone.wasCookieChallenged());
            assertTrue(auth.first(PayloadType.AUTH).isPresent());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
        }
    }

    private JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

}
