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

import static espresso.engine.ike.sa.KeyExchangeLimiter.Outcome.CEILING_REFUSED;
import static espresso.engine.ike.sa.KeyExchangeLimiter.Outcome.GRANTED;
import static espresso.engine.ike.sa.KeyExchangeLimiter.Outcome.NETWORK_REFUSED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class KeyExchangeLimiterTest {

    private static final InetAddress HOST = InetAddress.getLoopbackAddress();

    @Test
    public void busyOncePerSecondIsSpentUntilTheNextSecondTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(3, 1, new KnownSources());
        for (int i = 0; i < 3; i++) {
            assertFalse(limiter.isBusy(100L));
            assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("192.0.2." + (i + 1)), false, 100L));
        }

        assertTrue(limiter.isBusy(100L));
        assertTrue(limiter.isBusy(1_099L));
        assertFalse(limiter.isBusy(1_100L), "a new second");
    }

    @Test
    public void onlyCookieVerifiedRequestsAreHeldToThePerAddressRateTest() {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(100, 2, new KnownSources());
        // Without a COOKIE the address isn't limited (a spoofed one would be someone else's)...
        for (int i = 0; i < 5; i++) {
            assertEquals(GRANTED, limiter.tryAcquire(HOST, false, 0L));
        }

        // ...nor do those count against it, or spoofing an address would lock its real host out...
        assertEquals(GRANTED, limiter.tryAcquire(HOST, true, 0L));
        assertEquals(GRANTED, limiter.tryAcquire(HOST, true, 0L));
        // ...but with a COOKIE it is limited.
        assertEquals(NETWORK_REFUSED, limiter.tryAcquire(HOST, true, 0L));
        assertEquals(GRANTED, limiter.tryAcquire(HOST, true, 1_000L), "a new second");
        assertEquals(GRANTED, limiter.tryAcquire(HOST, true, 1_000L));
        assertEquals(NETWORK_REFUSED, limiter.tryAcquire(HOST, true, 1_000L));
    }

    @Test
    public void addressesInOneNetworkShareItsAllowanceTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(100, 2, new KnownSources());
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("198.51.100.1"), true, 0L));
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("198.51.100.2"), true, 0L));
        assertEquals(NETWORK_REFUSED, limiter.tryAcquire(InetAddress.getByName("198.51.100.3"), true, 0L),
                "the same /24");
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("198.51.101.1"), true, 0L), "another /24");

        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("2001:db8:1:2::1"), true, 0L));
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("2001:db8:1:2::ffff"), true, 0L));
        assertEquals(NETWORK_REFUSED, limiter.tryAcquire(InetAddress.getByName("2001:db8:1:2:1:2:3:4"), true, 0L),
                "the same /64");
    }

    /**
     * Many networks, each within its own allowance, used to have no limit together: echoing a COOKIE
     * proves a source real, not that it should have a key exchange. Past the ceiling only the
     * reserve is left, and only for a network that has been quiet.
     */
    @Test
    public void cookieVerifiedRequestsAreHeldToTheCeilingTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(3, 1, new KnownSources());
        final int ceiling = 3 * KeyExchangeLimiter.CEILING_FACTOR;
        for (int i = 0; i < ceiling; i++) {
            assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("198.51." + i + ".1"), true, 0L));
        }

        assertEquals(CEILING_REFUSED, limiter.tryAcquire(InetAddress.getByName("198.51.0.1"), true, 0L),
                "a network granted one just now, past the ceiling");
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(InetAddress.getByName("203.0.113.1"), false, 0L),
                "nor without a COOKIE");
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("203.0.113.1"), true, 0L),
                "a quiet network, from the reserve (half of 3: 1)");
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(InetAddress.getByName("192.0.2.1"), true, 0L),
                "the reserve is used up");
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("203.0.113.1"), true, 1_000L), "a new second");
    }

    /**
     * A storm holding the ceiling every second used to keep every new device out.
     */
    @Test
    public void devicesStillGetInWhileAStormHoldsTheCeilingTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(4, 100, new KnownSources());
        final InetAddress storm = InetAddress.getByName("198.51.100.1");
        final InetAddress device = InetAddress.getByName("203.0.113.1");
        for (long second = 0; second < 12; second++) {
            final long now = second * 1_000L;
            // The ceiling, from spoofable requests (no COOKIE) and the storm's own network.
            for (int i = 0; i < 4; i++) {
                assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("192.0.2." + (i + 1)), false, now));
            }

            for (int i = 0; i < 4; i++) {
                assertEquals(GRANTED, limiter.tryAcquire(storm, true, now));
            }

            assertEquals(CEILING_REFUSED, limiter.tryAcquire(storm, true, now), "the storm's network is recent");
        }

        // A device's network that hasn't connected in the last 10 seconds still gets in, once.
        assertEquals(GRANTED, limiter.tryAcquire(device, true, 11_000L));
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(device, true, 11_000L));
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(InetAddress.getByName("203.0.113.200"), true, 11_000L),
                "its whole /24 is recent now, though the reserve (half of 4: 2) has one left");
    }

    /**
     * A storm from many networks: each takes at most one from the reserve every 10 seconds, so
     * using it up takes ten times as many networks as the reserve has a second.
     */
    @Test
    public void stormNetworksTakeFromTheReserveOnceEachTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(4, 100, new KnownSources());
        final InetAddress first = InetAddress.getByName("198.51.100.1");
        final InetAddress second = InetAddress.getByName("198.51.101.1");
        fillTheCeiling(limiter, 0L);
        assertEquals(GRANTED, limiter.tryAcquire(first, true, 0L));
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(first, true, 0L));
        assertEquals(GRANTED, limiter.tryAcquire(second, true, 0L));

        fillTheCeiling(limiter, 1_000L);
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(first, true, 1_000L));
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(second, true, 1_000L));
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("198.51.102.1"), true, 1_000L));
    }

    @Test
    public void networksAreQuietAgainAfterTenSecondsTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(2, 100, new KnownSources());
        final InetAddress device = InetAddress.getByName("203.0.113.1");
        fillTheCeiling(limiter, 0L);
        assertEquals(GRANTED, limiter.tryAcquire(device, true, 0L), "from the reserve");

        fillTheCeiling(limiter, 9_999L);
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(device, true, 9_999L), "still recent");

        fillTheCeiling(limiter, 11_000L);
        assertEquals(GRANTED, limiter.tryAcquire(device, true, 11_000L), "quiet again");
    }

    /**
     * Requests that echoed no COOKIE may name any source: granted, they mustn't make its network
     * recent, or spoofing a device's network would keep the device out of the reserve.
     */
    @Test
    public void grantsWithoutACookieDontMakeANetworkRecentTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(2, 100, new KnownSources());
        final InetAddress device = InetAddress.getByName("203.0.113.1");
        assertEquals(GRANTED, limiter.tryAcquire(device, false, 0L), "spoofed");
        assertEquals(GRANTED, limiter.tryAcquire(device, false, 0L), "spoofed");
        fillTheCeiling(limiter, 0L);
        assertEquals(GRANTED, limiter.tryAcquire(device, true, 0L), "the device itself, from the reserve");
    }

    /**
     * One host may hold a whole IPv6 /48, hundreds of /64s: each took from the reserve once, enough
     * alone to use it up. The reserve's recency is per /48.
     */
    @Test
    public void ipv6NetworksOfOneSiteAreRecentTogetherTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(4, 100, new KnownSources());
        fillTheCeiling(limiter, 0L);
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("2001:db8:1:1::1"), true, 0L));
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(InetAddress.getByName("2001:db8:1:2::1"), true, 0L),
                "another /64 of the same /48");
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("2001:db8:2:1::1"), true, 0L),
                "another /48");
    }

    /**
     * A family behind one address got a device in every ten seconds during a storm, through the
     * reserve. An address a device has logged in from takes from a pool of its own instead, five
     * in ten seconds.
     */
    @Test
    public void devicesBehindAKnownAddressGetInTogetherDuringAStormTest() throws Exception {
        final KnownSources known = new KnownSources();
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(20, 100, known);
        final InetAddress home = InetAddress.getByName("203.0.113.1");
        known.remember(home);
        assertEquals(GRANTED, limiter.tryAcquire(home, true, 0L), "the device that logged in, again");
        fillTheCeiling(limiter, 0L);
        for (int i = 0; i < KnownSources.GRANTS_PER_PERIOD; i++) {
            assertEquals(GRANTED, limiter.tryAcquire(home, true, 0L), "from the pool");
        }

        fillTheCeiling(limiter, 1_000L);
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(home, true, 1_000L),
                "five in ten seconds, and the reserve is for quiet networks");
        fillTheCeiling(limiter, 10_000L);
        assertEquals(GRANTED, limiter.tryAcquire(home, true, 10_000L), "a new ten seconds");
    }

    /**
     * Together, known addresses take a quarter of the rate a second from the pool, and the reserve
     * is still there for quiet networks.
     */
    @Test
    public void thePoolIsAQuarterOfTheRateTest() throws Exception {
        final KnownSources known = new KnownSources();
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(20, 100, known);
        for (int i = 0; i < 8; i++) {
            final InetAddress home = InetAddress.getByName("198.51." + i + ".1");
            known.remember(home);
            // Recent, so none of them can take from the reserve.
            assertEquals(GRANTED, limiter.tryAcquire(home, true, 0L));
        }

        fillTheCeiling(limiter, 0L);
        int granted = 0;
        for (int i = 0; i < 8; i++) {
            if (limiter.tryAcquire(InetAddress.getByName("198.51." + i + ".1"), true, 0L) == GRANTED) {
                granted++;
            }
        }

        assertEquals(5, granted);
        assertEquals(GRANTED, limiter.tryAcquire(InetAddress.getByName("192.0.2.200"), true, 0L),
                "a quiet network, from the reserve");
    }

    /**
     * Only the very address a device logged in from is known, not its /24: a neighbour, or a storm
     * from the same network, gets nothing from the pool. Nor does a request without a COOKIE,
     * which may be spoofed.
     */
    @Test
    public void onlyTheKnownAddressWithACookieTakesFromThePoolTest() throws Exception {
        final KnownSources known = new KnownSources();
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(20, 100, known);
        final InetAddress home = InetAddress.getByName("198.51.100.7");
        final InetAddress neighbour = InetAddress.getByName("198.51.100.8");
        known.remember(home);
        assertEquals(GRANTED, limiter.tryAcquire(neighbour, true, 0L), "makes the /24 recent");
        fillTheCeiling(limiter, 0L);
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(neighbour, true, 0L));
        assertEquals(CEILING_REFUSED, limiter.tryAcquire(home, false, 0L));
        assertEquals(GRANTED, limiter.tryAcquire(home, true, 0L));
    }

    /**
     * Windows start only at a request and last at least a second, so 2 seconds touch at most 3,
     * each with the ceiling, the reserve and the known-source pool.
     */
    @Test
    public void mostWithinCountsEveryWindowASpanCanTouchTest() {
        assertEquals(165L, KeyExchangeLimiter.mostWithin(20, 2_000L));
        assertEquals(6L, KeyExchangeLimiter.mostWithin(1, 2_000L));
        assertEquals(2L, KeyExchangeLimiter.mostWithin(1, 999L));
        assertEquals(8_250L, KeyExchangeLimiter.mostWithin(1_000, 2_000L));
    }

    /**
     * Reaches this second's ceiling with requests that echoed no COOKIE, which never take from the
     * reserve nor make a network recent.
     */
    private static void fillTheCeiling(
            final KeyExchangeLimiter limiter,
            final long now) throws Exception {
        final InetAddress spoofed = InetAddress.getByName("192.0.2.1");
        int granted = 0;
        while (limiter.tryAcquire(spoofed, false, now) == GRANTED) {
            granted++;
        }

        assertTrue(granted > 0, "a new second");
    }

}
