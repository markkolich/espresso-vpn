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
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Past the key exchange ceiling, an address a device has logged in from takes from a pool of its
 * own. Only a login that authenticated may make an address known: were a failed one enough, anyone
 * answering COOKIEs could make their own address known. Here 4 a second, so the ceiling is 8 and
 * the pool 1; loopback, one source, is all this needs.
 */
public final class KnownSourceEndToEndTest extends AbstractEndToEndTest {

    private static final String ALICE_KEY = "alice-test-key-0123456789abcdef";

    private static final int CEILING = 8;

    /**
     * Long enough for the server to answer on loopback, short enough to assert silence.
     */
    private static final int SILENCE_MILLIS = 500;

    /**
     * Past the one-second window the last key exchange started.
     */
    private static final long NEW_SECOND_MILLIS = 1_100L;

    /**
     * A count that took longer may have run into the next window, which grants more: measured
     * again, on a slow host.
     */
    private static final long WITHIN_A_SECOND_MILLIS = 800L;
    private static final int ATTEMPTS = 3;

    public KnownSourceEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of(
                "espresso.ike.key-exchange-rate", "4",
                "espresso.ike.key-exchange-rate-per-address", "100",
                "espresso.ike.half-open-per-address", "100");
    }

    @Test
    public void onlyAnAuthenticatedLoginMakesItsAddressKnownTest() throws Exception {
        assertEquals(CEILING, keyExchangesInANewSecond(), "an unknown address: the ceiling");

        Thread.sleep(NEW_SECOND_MILLIS);
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            assertRefused(phone.connect("alice", "not-alices-key-0123456789abcdef"));
        }

        assertEquals(CEILING, keyExchangesInANewSecond(), "after a failed login");

        assertEquals(200, send("PUT", "/clients/alice/disabled").statusCode());
        Thread.sleep(NEW_SECOND_MILLIS);
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            assertRefused(phone.connect("alice", ALICE_KEY));
        }

        assertEquals(200, send("DELETE", "/clients/alice/disabled").statusCode());
        assertEquals(CEILING, keyExchangesInANewSecond(), "after a disabled device's login");

        Thread.sleep(NEW_SECOND_MILLIS);
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", ALICE_KEY);
            phone.disconnect();
        }

        assertEquals(CEILING + 1, keyExchangesInANewSecond(), "a known address: one more, from the pool");
    }

    /**
     * IKE_SA_INITs in a new second until one goes unanswered: the first few without a COOKIE, the
     * rest answering one, which makes loopback's network recent, so the reserve isn't its.
     */
    private int keyExchangesInANewSecond() throws Exception {
        int granted = 0;
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            Thread.sleep(NEW_SECOND_MILLIS);
            final long started = System.currentTimeMillis();
            granted = grantedUntilRefused();
            // The last request is the refused one, answered with silence.
            if (System.currentTimeMillis() - started - SILENCE_MILLIS < WITHIN_A_SECOND_MILLIS) {
                return granted;
            }
        }

        return granted;
    }

    private int grantedUntilRefused() throws IOException {
        int granted = 0;
        while (true) {
            try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                phone.setTimeout(SILENCE_MILLIS);
                phone.initOnly();
                granted++;
            } catch (final IOException e) {
                return granted;
            }
        }
    }

    private static void assertRefused(
            final IkeMessage response) {
        final String payloads = String.valueOf(response.payloads());
        assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent(), payloads);
    }

    private HttpResponse<String> send(
            final String method,
            final String path) throws Exception {
        final HttpRequest request = loggedIn(apiBaseUri_ + path)
                .method(method, HttpRequest.BodyPublishers.noBody())
                .build();
        return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
    }

}
