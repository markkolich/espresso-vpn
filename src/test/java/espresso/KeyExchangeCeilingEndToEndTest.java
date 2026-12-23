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
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * However many networks answer COOKIEs, there are never more than twice {@code key-exchange-rate}
 * key exchanges in a second, and each refused at that ceiling is counted: a flood from many
 * networks that keeps new clients out shows on the diagnostics page and in the metrics. Here 1 a
 * second, so the ceiling is 2, and 5 per network, so the one network on loopback can reach it.
 */
public final class KeyExchangeCeilingEndToEndTest extends AbstractEndToEndTest {

    /**
     * Long enough for the server to answer on loopback, short enough to assert silence.
     */
    private static final int SILENCE_MILLIS = 500;

    public KeyExchangeCeilingEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of(
                "espresso.ike.key-exchange-rate", "1",
                "espresso.ike.key-exchange-rate-per-address", "5");
    }

    @Test
    public void keyExchangesPastTheCeilingAreRefusedAndCountedTest() throws Exception {
        // A new second.
        Thread.sleep(1_100L);
        try (TestIkeInitiator first = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator second = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator third = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            first.initOnly();
            assertFalse(first.wasCookieChallenged(), "within the rate");
            second.initOnly();
            assertTrue(second.wasCookieChallenged(), "past the rate: a COOKIE first");

            third.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, third::initOnly, "past the ceiling, COOKIE or not");
            assertTrue(third.wasCookieChallenged());
        }

        assertEquals(1L, getJson("/status").path("ike").path("stats").path("keyExchangeCeilingRefused").asLong());
        assertEquals("1", diagnosticsCounter("Clients refused (key exchanges per second used up)"));
    }

    private String diagnosticsCounter(
            final String label) throws Exception {
        for (final JsonNode row : getJson("/diagnostics").path("counters")) {
            if (label.equals(text(row, "label"))) {
                return row.path("value").asText();
            }
        }

        return "";
    }

}
