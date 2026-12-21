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

public final class KeyExchangeLimiterTest {

    private static final InetAddress HOST = InetAddress.getLoopbackAddress();

    @Test
    public void busyOncePerSecondIsSpentUntilTheNextSecondTest() throws Exception {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(3, 1);
        for (int i = 0; i < 3; i++) {
            assertFalse(limiter.isBusy(100L));
            assertTrue(limiter.tryAcquire(InetAddress.getByName("192.0.2." + (i + 1)), false, 100L));
        }

        assertTrue(limiter.isBusy(100L));
        assertTrue(limiter.isBusy(1_099L));
        assertFalse(limiter.isBusy(1_100L), "a new second");
    }

    @Test
    public void onlyCookieVerifiedRequestsAreHeldToThePerAddressRateTest() {
        final KeyExchangeLimiter limiter = new KeyExchangeLimiter(100, 2);
        // Without a COOKIE the address isn't limited (a spoofed one would be someone else's)...
        for (int i = 0; i < 5; i++) {
            assertTrue(limiter.tryAcquire(HOST, false, 0L));
        }

        // ...nor do those count against it, or spoofing an address would lock its real host out...
        assertTrue(limiter.tryAcquire(HOST, true, 0L));
        assertTrue(limiter.tryAcquire(HOST, true, 0L));
        // ...but with a COOKIE it is limited.
        assertFalse(limiter.tryAcquire(HOST, true, 0L));
        assertTrue(limiter.tryAcquire(HOST, true, 1_000L), "a new second");
        assertTrue(limiter.tryAcquire(HOST, true, 1_000L));
        assertFalse(limiter.tryAcquire(HOST, true, 1_000L));
    }

}
