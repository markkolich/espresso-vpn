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
import com.google.common.collect.ImmutableMap;
import com.google.common.net.HttpHeaders;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The in-memory activity: Prometheus metrics at {@code /metrics}, each client's traffic and
 * connection log at {@code api/v1/clients/{id}/activity}, every event at {@code api/v1/events},
 * and both on the status page.
 */
public final class MetricsEndToEndTest extends AbstractEndToEndTest {

    public MetricsEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of();
    }

    @Test
    public void tracksTrafficConnectionsAndFailuresTest() throws Exception {
        try (TestIkeInitiator wrong = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage response = wrong.connect("alice", "not-alices-key");
            assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
        }

        try (TestIkeInitiator stranger = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            stranger.connect("mallory", "whatever");
        }

        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            for (int i = 0; i < 3; i++) {
                ping(phone, i);
            }

            final String metrics = metrics();
            assertTrue(metrics.contains("# TYPE espresso_client_received_bytes_total counter\n"));
            assertTrue(metrics.contains("espresso_client_connected{client=\"alice\"} 1\n"));
            assertTrue(metrics.contains("espresso_client_connected{client=\"carol\"} 0\n"));
            assertTrue(metrics.contains("espresso_client_connections_total{client=\"alice\"} 1\n"));
            assertTrue(metrics.contains("espresso_client_auth_failures_total{client=\"alice\"} 1\n"));
            assertTrue(metrics.contains("espresso_ike_auth_failures_total{identity=\"unknown\"} 1\n"));
            assertTrue(metrics.contains("espresso_ike_auth_failures_total{identity=\"known\"} 1\n"));
            // Three pings of 36 bytes each way.
            assertTrue(metrics.contains("espresso_client_received_packets_total{client=\"alice\"} 3\n"));
            assertTrue(metrics.contains("espresso_client_sent_bytes_total{client=\"alice\"} 108\n"));
            assertTrue(metrics.contains("jvm_memory_used_bytes{area=\"heap\"} "));
            // Strangers get no series of their own.
            assertFalse(metrics.contains("mallory"));

            final JsonNode activity = getJson("/clients/alice/activity");
            assertEquals(108L, activity.path("bytesReceived").asLong());
            assertEquals(60_000L, activity.path("traffic").path("bucketMillis").asLong());
            final JsonNode received = activity.path("traffic").path("received");
            assertEquals(24 * 60, received.size());
            assertEquals(108L, received.get(received.size() - 1).asLong()
                    + received.get(received.size() - 2).asLong());
            assertEquals(ImmutableList.of("CONNECTED", "AUTH_FAILED"), kinds(activity.path("events")));
            assertEquals(404, get("/clients/mallory/activity").statusCode());

            phone.disconnect();
        }

        final JsonNode events = getJson("/events").path("events");
        assertEquals(ImmutableList.of("DISCONNECTED", "CONNECTED", "AUTH_FAILED", "AUTH_FAILED"), kinds(events));
        assertEquals("mallory", events.get(2).path("client").asText());
        assertEquals("unknown identity", events.get(2).path("detail").asText());

        // The overview's recent activity says the same, for people.
        final JsonNode overview = getJson("/overview");
        assertEquals("authentication failed", overview.path("events").get(2).path("what").asText());
        // Only a configured device's name links to its page: alice's wrong key does, mallory doesn't.
        assertFalse(overview.path("events").get(2).path("device").asBoolean(true), "mallory");
        assertEquals("alice", overview.path("events").get(3).path("client").asText());
        assertTrue(overview.path("events").get(3).path("device").asBoolean(false), "alice's failed login");
        assertTrue(overview.path("events").get(0).path("device").asBoolean(false), "alice's disconnect");
        assertTrue(overview.path("total").path("down").asText().length() > 0);
    }

    private String metrics() throws Exception {
        final HttpResponse<String> response = getPage("/metrics");
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse("")
                .startsWith("text/plain; version=0.0.4"));

        return response.body();
    }

    private static List<String> kinds(
            final JsonNode events) {
        final ImmutableList.Builder<String> kinds = ImmutableList.builder();
        events.forEach(event -> kinds.add(event.path("kind").asText()));

        return kinds.build();
    }

}
