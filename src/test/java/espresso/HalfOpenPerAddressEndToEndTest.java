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
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.PayloadType;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The per-address half-open limit ({@code espresso.ike.half-open-per-address}). COOKIEs stop
 * spoofed floods, but a single real host can answer them: without a per-address limit it could
 * take every half-open slot and lock real clients out. Here the limit is 2, and the global COOKIE
 * threshold stays out of the way.
 */
public final class HalfOpenPerAddressEndToEndTest extends AbstractEndToEndTest {

    private static final int SILENCE_MILLIS = 500;

    public HalfOpenPerAddressEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of(
                "espresso.ike.half-open-per-address", "2",
                // Long enough that the deliberately half-open SAs outlive the test.
                "espresso.ike.half-open-timeout", "60s");
    }

    @Test
    public void oneAddressCannotTakeEveryHalfOpenSlotTest() throws Exception {
        // This address's first allowance: two half-open SAs, no COOKIE asked for.
        for (int i = 0; i < 2; i++) {
            try (TestIkeInitiator idle = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                idle.initOnly();
                assertTrue(!idle.wasCookieChallenged());
            }
        }

        assertEquals(2, stats().path("halfOpen").asInt());

        // Past it, the address must answer a COOKIE first: one that doesn't (as a spoofer can't)
        // costs no Diffie-Hellman and leaves no state.
        try (TestIkeInitiator flood = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage challenge = flood.initIgnoringCookies();
            assertTrue(challenge.findNotify(NotifyType.COOKIE).isPresent());
            assertTrue(challenge.first(PayloadType.KE).isEmpty());
        }

        assertEquals(2, stats().path("halfOpen").asInt());

        // So filling an address's allowance with spoofed requests cannot lock out the real client
        // there: it answers the COOKIE and connects.
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage auth = phone.connect("alice", "alice-test-key-0123456789abcdef");
            assertTrue(phone.wasCookieChallenged());
            assertTrue(auth.first(PayloadType.AUTH).isPresent());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            phone.disconnect();
        }

        // Answering COOKIEs earns one more allowance, and no more.
        for (int i = 0; i < 2; i++) {
            try (TestIkeInitiator idle = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                idle.initOnly();
                assertTrue(idle.wasCookieChallenged());
            }
        }

        assertEquals(4, stats().path("halfOpen").asInt());
        try (TestIkeInitiator greedy = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            greedy.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, greedy::initOnly);
        }

        assertEquals(4, stats().path("halfOpen").asInt());
    }

    private JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

}
