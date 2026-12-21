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
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.PayloadType;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Bad credentials are rejected at once and leave nothing behind: the client gets
 * AUTHENTICATION_FAILED in its IKE_AUTH response (no waiting, no retries), its half-open SA is
 * deleted before that response is even sent, and the failed SA cannot be used afterwards.
 */
public final class AuthenticationEndToEndTest extends AbstractEndToEndTest {

    private static final String ALICE_KEY = "alice-test-key-0123456789abcdef";

    /**
     * IKE_AUTH is one round trip, so a rejection arrives in well under a second.
     */
    private static final long IMMEDIATE_MILLIS = 1_000L;

    public AuthenticationEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void wrongKeyIsRejectedImmediatelyAndLeavesNothingTest() throws Exception {
        assertRejected("alice", "not-alices-key-0123456789abcdef", true);
    }

    @Test
    public void unknownClientIsRejectedTest() throws Exception {
        assertRejected("mallory", "mallory-key-0123456789abcdef", true);
    }

    /**
     * Each key belongs to one identity: a valid key presented under another client's id fails.
     */
    @Test
    public void anotherClientsKeyIsRejectedTest() throws Exception {
        assertRejected("bob@example.com", ALICE_KEY, true);
    }

    /**
     * A client that sends no AUTH payload is asking for EAP, which Espresso does not offer.
     */
    @Test
    public void eapRequestIsRejectedTest() throws Exception {
        assertRejected("alice", ALICE_KEY, false);
    }

    /**
     * With no client configured with a PPK, a client offering one (USE_PPK) gets the usual IKEv2.
     */
    @Test
    public void ppkIsNotAgreedWithoutAnyConfiguredTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)
                .withPpk("alice", new byte[32], true)) {
            final IkeMessage auth = phone.connect("alice", ALICE_KEY);
            assertTrue(auth.first(PayloadType.AUTH).isPresent());
            assertTrue(!phone.wasPpkAgreed());
            assertTrue(!phone.wasPpkUsed());
            phone.disconnect();
        }
    }

    @Test
    public void failedSaCannotBeUsedAfterwardsTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "not-alices-key-0123456789abcdef");

            // The server dropped the SA: a request on it is answered only with an unprotected
            // INVALID_IKE_SPI, the same as for any SA the server doesn't know.
            final IkeMessage.Received response = IkeMessage.parse(phone.livenessCheckTo(phone.getResponderSpi()));
            assertTrue(!response.isEncrypted());
            assertTrue(response.plain().findNotify(NotifyType.INVALID_IKE_SPI).isPresent());
        }
    }

    /**
     * Repeated guessing creates no lasting state: every attempt is cleaned up as it fails.
     */
    @Test
    public void repeatedFailuresAccumulateNothingTest() throws Exception {
        final long failuresBefore = stats().path("ikeAuthFailures").asLong();
        for (int i = 0; i < 20; i++) {
            try (TestIkeInitiator guesser = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                final IkeMessage response = guesser.connect("alice", "guess-" + i + "-0123456789abcdefgh");
                assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
            }
        }

        final JsonNode stats = stats();
        assertEquals(failuresBefore + 20, stats.path("ikeAuthFailures").asLong());
        assertEquals(0, stats.path("halfOpen").asInt());
    }

    @Test
    public void rightKeyStillConnectsAfterFailuresTest() throws Exception {
        try (TestIkeInitiator guesser = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            guesser.connect("carol", "not-carols-key-0123456789abcdef");
        }

        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage response = phone.connect("carol", "carol-test-key-0123456789abcdef");
            assertTrue(response.first(PayloadType.AUTH).isPresent());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            phone.disconnect();
        }
    }

    private void assertRejected(
            final String identity,
            final String psk,
            final boolean includeAuth) throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final long start = System.currentTimeMillis();
            final IkeMessage response = phone.connect(identity, psk, includeAuth);
            final long elapsed = System.currentTimeMillis() - start;

            assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent(),
                    "expected AUTHENTICATION_FAILED, got " + response.payloads());
            assertTrue(response.first(PayloadType.AUTH).isEmpty(), "the server must not authenticate itself");
            assertTrue(response.first(PayloadType.SA).isEmpty(), "no Child SA for a failed client");
            assertTrue(elapsed < IMMEDIATE_MILLIS, "rejection took " + elapsed + "ms");

            // Gone already: neither half-open nor listed.
            assertEquals(0, stats().path("halfOpen").asInt());
            assertNull(findSaOrNull(identity));
        }
    }

    private JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

}
