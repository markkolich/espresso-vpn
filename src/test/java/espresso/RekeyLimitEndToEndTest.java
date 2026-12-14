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
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.PayloadType;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Each device gets ten CREATE_CHILD_SA requests at once and then one a minute, so it can't make the
 * server do Diffie-Hellman after Diffie-Hellman by rekeying in a loop and deleting the old SAs. A
 * fresh JVM (and server) per test class, so no other test has used these devices' allowance.
 */
public final class RekeyLimitEndToEndTest extends AbstractEndToEndTest {

    private static final int BURST = 10;

    public RekeyLimitEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void deviceRekeyingInALoopIsRefusedAndKeepsItsTunnelTest() throws Exception {
        try (TestIkeInitiator alice = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator bob = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            assertTrue(alice.connect("alice", "alice-test-key-0123456789abcdef").first(PayloadType.AUTH)
                    .isPresent());
            assertTrue(bob.connect("bob@example.com", "bob-test-key-0123456789abcdef").first(PayloadType.AUTH)
                    .isPresent());
            // Each a rekey with PFS and a Delete of the old Child SA, which keeps under the Child
            // SA limit: only the rekeys count.
            for (int i = 0; i < BURST; i++) {
                alice.rekeyChild();
            }

            final IkeMessage child = alice.rekeyChildKeepingOld();
            assertTrue(child.findNotify(NotifyType.TEMPORARY_FAILURE).isPresent(), "got " + child.payloads());
            final IkeMessage ike = alice.rekeyIke();
            assertTrue(ike.findNotify(NotifyType.TEMPORARY_FAILURE).isPresent(), "got " + ike.payloads());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(alice, 1)).source(), "the tunnel still works");
            assertTrue(bob.rekeyChildKeepingOld().first(PayloadType.SA).isPresent(), "another device may rekey");

            // Counted, so a device rekeying in a loop shows on the diagnostics page and in /metrics.
            assertEquals(2L, getJson("/status").path("ike").path("stats").path("rekeysRefused").asLong());
            assertTrue(diagnosticsCounters().contains("Rekeys refused (too often)=2"), diagnosticsCounters());
            assertTrue(getPage("/metrics").body().contains("espresso_ike_rekeys_refused_total 2"));
        }
    }

    private String diagnosticsCounters() throws Exception {
        final StringBuilder counters = new StringBuilder();
        for (final JsonNode row : getJson("/diagnostics").path("counters")) {
            counters.append(row.path("label").asText()).append('=').append(row.path("value").asText()).append('\n');
        }

        return counters.toString();
    }

}
