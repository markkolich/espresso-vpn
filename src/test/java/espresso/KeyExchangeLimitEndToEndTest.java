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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * IKE_SA_INIT's Diffie-Hellman work is rationed: past {@code key-exchange-rate} a second, new
 * clients must echo a COOKIE first (which a spoofed source can't), and a host that does is held to
 * {@code key-exchange-rate-per-address}. Here 3 and 1.
 */
public final class KeyExchangeLimitEndToEndTest extends AbstractEndToEndTest {

    /**
     * Long enough for the server to answer on loopback, short enough to assert silence.
     */
    private static final int SILENCE_MILLIS = 500;

    public KeyExchangeLimitEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of(
                "espresso.ike.key-exchange-rate", "3",
                "espresso.ike.key-exchange-rate-per-address", "1");
    }

    @Test
    public void keyExchangesPastTheRateNeedACookieAndAreHeldPerAddress() throws Exception {
        // Invalid public values cost no key exchange, so they don't count.
        for (int i = 0; i < 10; i++) {
            try (TestIkeInitiator scanner = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                scanner.setTimeout(50);
                assertThrows(IOException.class, scanner::initWithInvalidPublicValue);
            }
        }
        try (TestIkeInitiator first = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator second = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator third = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator fourth = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            for (final TestIkeInitiator client : ImmutableList.of(first, second, third)) {
                client.initOnly();
                assertFalse(client.wasCookieChallenged(), "within the rate");
            }
            // The fourth this second must echo a COOKIE, and having echoed one, this address
            // (which had three already) gets no more this second.
            fourth.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, fourth::initOnly);
            assertTrue(fourth.wasCookieChallenged());
        }

        // A new second: in without a COOKIE again.
        Thread.sleep(1_100L);
        try (TestIkeInitiator later = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            later.initOnly();
            assertFalse(later.wasCookieChallenged());
        }
    }

}
