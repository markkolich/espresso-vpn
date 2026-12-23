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
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.sa.SaRegistry;
import org.junit.jupiter.api.Test;

import javax.annotation.Nullable;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * When every half-open slot is taken, a new client evicts the IKE SA that has waited longest for
 * IKE_AUTH instead of being refused. Refused, a handful of hosts that answer COOKIEs could hold
 * every slot, renewing each as it expired, and keep every device from connecting. But one younger
 * than {@link SaRegistry#MIN_EVICTION_AGE_MILLIS} is never evicted: it may be a real client about to
 * send IKE_AUTH, and evicting those let enough hosts lock every client out. The half-open limit must
 * be more than the key exchanges allowed in that time, so some slot is always old enough. Here 1 key
 * exchange a second (2 at most, COOKIE or not), so 7 slots; COOKIEs from 2 half-open, and no
 * per-network limit to speak of, so one host can fill them all.
 */
public final class HalfOpenEvictionEndToEndTest extends AbstractEndToEndTest {

    private static final int SLOTS = 7;

    /**
     * Between holders: at most 2 in any second, the most key exchanges allowed in one.
     */
    private static final long HOLDER_SPACING_MILLIS = 600L;

    public HalfOpenEvictionEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of(
                "espresso.ike.half-open-limit", String.valueOf(SLOTS),
                "espresso.ike.key-exchange-rate", "1",
                "espresso.ike.cookie-threshold", "2",
                "espresso.ike.half-open-per-address", "100",
                // Long enough that the holders' SAs don't expire on their own during the test.
                "espresso.ike.half-open-timeout", "60s");
    }

    @Test
    public void newClientEvictsTheLongestWaitingWhenEverySlotIsTakenTest() throws Exception {
        final List<TestIkeInitiator> holders = Lists.newArrayList();
        try {
            // Hosts that start IKE_SA_INIT (answering the COOKIE challenge once it comes) and
            // never finish, holding every slot.
            for (int i = 0; i < SLOTS; i++) {
                final TestIkeInitiator holder = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                holders.add(holder);
                holder.initOnly();
                Thread.sleep(HOLDER_SPACING_MILLIS);
            }

            assertEquals(SLOTS, stats().path("halfOpen").asInt());
            assertEquals(0L, stats().path("halfOpenEvicted").asLong());

            Thread.sleep(SaRegistry.MIN_EVICTION_AGE_MILLIS + 100L);
            try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                final IkeMessage response = phone.connect("alice", "alice-test-key-0123456789abcdef");
                assertTrue(response.first(PayloadType.AUTH).isPresent(), "a real client still connects");

                assertEquals(1L, stats().path("halfOpenEvicted").asLong());
                assertEquals("1", diagnosticsCounter("Half-open IKE SAs evicted"), "shown on the diagnostics page");
                assertEquals(0L, stats().path("halfOpenRefused").asLong(), "nobody was refused");
                assertEquals("0", diagnosticsCounter("Clients refused (half-open slots full)"));
                final List<Integer> waiting = halfOpenPorts();
                assertEquals(SLOTS - 1, waiting.size(), "the phone's SA is established, not half-open");

                final int longestWaiting = holders.get(0).getLocalPort();
                assertTrue(!waiting.contains(longestWaiting), "the longest waiting was evicted");
                for (final TestIkeInitiator holder : holders.subList(1, SLOTS)) {
                    assertTrue(waiting.contains(holder.getLocalPort()), "the others keep their slots");
                }
            }
        } finally {
            holders.forEach(TestIkeInitiator::close);
        }
    }

    /**
     * The source ports of the half-open IKE SAs, one per holder (each has its own socket).
     */
    private List<Integer> halfOpenPorts() throws Exception {
        final ImmutableList.Builder<Integer> ports = ImmutableList.builder();
        for (final JsonNode sa : getJson("/sas").path("sas")) {
            if ("INIT_DONE".equals(text(sa, "state"))) {
                final String peer = sa.path("peer").asText();
                ports.add(Integer.parseInt(peer.substring(peer.lastIndexOf(':') + 1)));
            }
        }

        return ports.build();
    }

    /**
     * A counter's value as the diagnostics page shows it, or null if it isn't there.
     */
    @Nullable
    private String diagnosticsCounter(
            final String label) throws Exception {
        for (final JsonNode row : getJson("/diagnostics").path("counters")) {
            if (label.equals(text(row, "label"))) {
                return row.path("value").asText();
            }
        }

        return null;
    }

    private JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

}
