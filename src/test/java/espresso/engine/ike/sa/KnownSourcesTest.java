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

package espresso.engine.ike.sa;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class KnownSourcesTest {

    @Test
    public void unknownSourcesTakeNothingTest() throws Exception {
        assertFalse(new KnownSources().tryTake(InetAddress.getByName("203.0.113.1"), 0L));
    }

    @Test
    public void sourcesTakeFiveInTenSecondsTest() throws Exception {
        final KnownSources known = new KnownSources();
        final InetAddress home = InetAddress.getByName("203.0.113.1");
        known.remember(home);
        for (int i = 0; i < KnownSources.GRANTS_PER_PERIOD; i++) {
            assertTrue(known.tryTake(home, 500L));
        }

        assertFalse(known.tryTake(home, 500L));
        assertFalse(known.tryTake(home, 10_499L));
        assertTrue(known.tryTake(home, 10_500L), "a new ten seconds");
    }

    @Test
    public void rememberingAgainKeepsWhatWasTakenTest() throws Exception {
        final KnownSources known = new KnownSources();
        final InetAddress home = InetAddress.getByName("203.0.113.1");
        known.remember(home);
        for (int i = 0; i < KnownSources.GRANTS_PER_PERIOD; i++) {
            assertTrue(known.tryTake(home, 0L));
        }

        known.remember(home);
        assertFalse(known.tryTake(home, 0L), "logging in again doesn't refill it");
    }

    @Test
    public void anIpv4SourceIsItsExactAddressTest() throws Exception {
        final KnownSources known = new KnownSources();
        known.remember(InetAddress.getByName("198.51.100.7"));
        assertTrue(known.tryTake(InetAddress.getByName("198.51.100.7"), 0L));
        assertFalse(known.tryTake(InetAddress.getByName("198.51.100.8"), 0L), "a neighbour");
    }

    @Test
    public void anIpv6SourceIsItsSlash64Test() throws Exception {
        final KnownSources known = new KnownSources();
        known.remember(InetAddress.getByName("2001:db8:1:2::1"));
        assertTrue(known.tryTake(InetAddress.getByName("2001:db8:1:2:aaaa::9"), 0L), "the same /64");
        assertFalse(known.tryTake(InetAddress.getByName("2001:db8:1:3::1"), 0L), "another /64");
    }

    @Test
    public void theOldestLoginIsForgottenPastTheLimitTest() throws Exception {
        final KnownSources known = new KnownSources();
        for (int i = 0; i <= KnownSources.MAX_SOURCES; i++) {
            known.remember(InetAddress.getByName("192.0.2." + i));
        }

        assertFalse(known.tryTake(InetAddress.getByName("192.0.2.0"), 0L));
        assertTrue(known.tryTake(InetAddress.getByName("192.0.2.1"), 0L));
        assertTrue(known.tryTake(InetAddress.getByName("192.0.2." + KnownSources.MAX_SOURCES), 0L));
    }

    @Test
    public void rememberingAgainMakesASourceTheNewestTest() throws Exception {
        final KnownSources known = new KnownSources();
        for (int i = 0; i < KnownSources.MAX_SOURCES; i++) {
            known.remember(InetAddress.getByName("192.0.2." + i));
        }

        known.remember(InetAddress.getByName("192.0.2.0"));
        known.remember(InetAddress.getByName("198.51.100.1"));
        assertTrue(known.tryTake(InetAddress.getByName("192.0.2.0"), 0L));
        assertFalse(known.tryTake(InetAddress.getByName("192.0.2.1"), 0L), "the oldest now");
    }

}
