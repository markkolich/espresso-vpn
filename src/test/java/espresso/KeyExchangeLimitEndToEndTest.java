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
    public void keyExchangesPastTheRateNeedACookieAndAreHeldPerAddressTest() throws Exception {
        // A new second, with the other test's half-open SAs gone (half-open-timeout is 1s).
        Thread.sleep(1_100L);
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
                TestIkeInitiator fourth = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator fifth = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            for (final TestIkeInitiator client : ImmutableList.of(first, second, third)) {
                client.initOnly();
                assertFalse(client.wasCookieChallenged(), "within the rate");
            }

            // The fourth this second must echo a COOKIE, and having echoed one, gets in: the three
            // before it echoed none, so their source could have been spoofed, and they don't count
            // against this address. Counted, spoofed requests locked the real host out.
            fourth.initOnly();
            assertTrue(fourth.wasCookieChallenged());
            // A fifth that echoes one is past this address's 1 a second.
            fifth.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, fifth::initOnly);
            assertTrue(fifth.wasCookieChallenged());
        }

        // A new second: in without a COOKIE again.
        Thread.sleep(1_100L);
        try (TestIkeInitiator later = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            later.initOnly();
            assertFalse(later.wasCookieChallenged());
        }
    }

    /**
     * A request that fails to parse is dropped before it costs anything. Its Notify payloads used to
     * be parsed only after it had taken one of this second's key exchanges (and its address's),
     * evicted a half-open SA and cost a Diffie-Hellman: about 20 a second, spoofed, locked any
     * address out.
     */
    @Test
    public void malformedRequestsCostNoKeyExchangeTest() throws Exception {
        Thread.sleep(1_100L);
        try (TestIkeInitiator spoofer = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator victim = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            for (int i = 0; i < 20; i++) {
                spoofer.sendInitWithMalformedNotify();
            }

            victim.initOnly();
            assertFalse(victim.wasCookieChallenged(), "the malformed requests used none of this second's rate");
        }
    }

}
