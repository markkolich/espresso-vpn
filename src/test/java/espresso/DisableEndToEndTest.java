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
import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.PayloadType;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Disabling a device from its page disconnects it at once and refuses it, right keys and all,
 * until it's enabled again; other devices are untouched. Each test uses its own device, since
 * the server (and what is disabled) is shared by the class.
 */
public final class DisableEndToEndTest extends AbstractEndToEndTest {

    private static final String ALICE_KEY = "alice-test-key-0123456789abcdef";
    private static final String BOB_KEY = "bob-test-key-0123456789abcdef";
    private static final String DAVE_KEY = "dave-test-key-0123456789abcdef";

    public DisableEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void disablingDisconnectsAndRefusesUntilEnabledTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator other = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", ALICE_KEY);
            other.connect("bob@example.com", BOB_KEY);
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());

            final JsonNode disabled = json(send("PUT", "/clients/alice/disabled"));
            assertEquals("alice", disabled.path("id").asText());
            assertFalse(disabled.path("enabled").asBoolean());

            // Gone at once: no SA, and a request on the old one gets only the hint any unknown SA gets.
            assertNull(findSaOrNull("alice"));
            final IkeMessage.Received gone = IkeMessage.parse(phone.livenessCheckTo(phone.getResponderSpi()));
            assertTrue(gone.plain().findNotify(NotifyType.INVALID_IKE_SPI).isPresent());
            assertFalse(device("alice").path("enabled").asBoolean());

            // The other device stays connected.
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(other, 1)).source());
            other.disconnect();
        }

        // Refused with the right key, leaving nothing behind.
        try (TestIkeInitiator again = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage response = again.connect("alice", ALICE_KEY);
            assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
            assertTrue(response.first(PayloadType.AUTH).isEmpty());
            assertNull(findSaOrNull("alice"));
        }

        // One event for disabling it, and nothing for its tries since.
        final JsonNode newest = getJson("/devices/alice").path("events").get(0);
        assertEquals("disabled", newest.path("what").asText());
        assertEquals("disconnected", newest.path("detail").asText());
        assertEquals(1, whats("alice").stream().filter("disabled"::equals).count());
        assertFalse(whats("alice").contains("disconnected"));

        assertTrue(json(send("DELETE", "/clients/alice/disabled")).path("enabled").asBoolean());
        assertTrue(device("alice").path("enabled").asBoolean());
        assertEquals("enabled", whats("alice").get(0));
        try (TestIkeInitiator back = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            assertTrue(back.connect("alice", ALICE_KEY).first(PayloadType.AUTH).isPresent());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(back, 1)).source());
            back.disconnect();
        }
    }

    /**
     * Disabled is checked only once the keys are right: a wrong key is a failed login as ever,
     * counted and logged even while disabled, so only the device itself can tell it's disabled.
     */
    @Test
    public void wrongKeyWhileDisabledIsAFailedLoginTest() throws Exception {
        assertEquals(200, send("PUT", "/clients/carol/disabled").statusCode());
        final long failuresBefore = device("carol").path("authFailures").asLong();
        try (TestIkeInitiator guesser = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage response = guesser.connect("carol", "not-carols-key-0123456789abcdef");
            assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
        }

        assertEquals(failuresBefore + 1, device("carol").path("authFailures").asLong());
        assertEquals(ImmutableList.of("authentication failed", "disabled"), whats("carol").subList(0, 2));
        assertEquals(200, send("DELETE", "/clients/carol/disabled").statusCode());
    }

    /**
     * Disabling or enabling twice changes nothing more, and a device that is not connected can be
     * disabled ahead of time.
     */
    @Test
    public void disablingOrEnablingTwiceIsHarmlessTest() throws Exception {
        assertFalse(json(send("PUT", "/clients/dave/disabled")).path("enabled").asBoolean());
        assertFalse(json(send("PUT", "/clients/dave/disabled")).path("enabled").asBoolean());
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            assertTrue(phone.connect("dave", DAVE_KEY).findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
        }

        assertTrue(json(send("DELETE", "/clients/dave/disabled")).path("enabled").asBoolean());
        assertTrue(json(send("DELETE", "/clients/dave/disabled")).path("enabled").asBoolean());
        assertTrue(device("dave").path("enabled").asBoolean());
    }

    @Test
    public void unknownDeviceIsNotFoundTest() throws Exception {
        assertEquals(404, send("PUT", "/clients/mallory/disabled").statusCode());
        assertEquals(404, send("DELETE", "/clients/mallory/disabled").statusCode());
    }

    /**
     * A plain link or form (GET, POST), which another site can make a browser send, changes
     * nothing.
     */
    @Test
    public void getAndPostChangeNothingTest() throws Exception {
        assertTrue(send("GET", "/clients/erin/disabled").statusCode() >= 400);
        assertTrue(send("POST", "/clients/erin/disabled").statusCode() >= 400);
        assertTrue(device("erin").path("enabled").asBoolean());
    }

    private HttpResponse<String> send(
            final String method,
            final String path) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create(apiBaseUri_ + path))
                .method(method, HttpRequest.BodyPublishers.noBody())
                .build(), HttpResponse.BodyHandlers.ofString());
    }

    private static JsonNode json(
            final HttpResponse<String> response) throws Exception {
        assertEquals(200, response.statusCode(), response.body());
        return MAPPER.readTree(response.body());
    }

    private JsonNode device(
            final String id) throws Exception {
        return getJson("/devices/" + id).path("device");
    }

    /**
     * What each event on the device's page says happened, newest first.
     */
    private List<String> whats(
            final String id) throws Exception {
        final List<String> whats = Lists.newArrayList();
        for (final JsonNode event : getJson("/devices/" + id).path("events")) {
            whats.add(event.path("what").asText());
        }

        return ImmutableList.copyOf(whats);
    }

}
