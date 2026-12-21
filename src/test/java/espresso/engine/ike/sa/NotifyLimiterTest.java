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

import java.net.InetSocketAddress;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class NotifyLimiterTest {

    @Test
    public void oncePerPeerPerIntervalTest() {
        final NotifyLimiter limiter = new NotifyLimiter(1_000L, 20);
        final InetSocketAddress foo = new InetSocketAddress("192.0.2.1", 4500);
        assertTrue(limiter.tryAcquire(foo, 0L));
        assertFalse(limiter.tryAcquire(foo, 999L));
        assertTrue(limiter.tryAcquire(new InetSocketAddress("192.0.2.1", 4501), 999L));
        assertTrue(limiter.tryAcquire(foo, 1_000L));
    }

    @Test
    public void capsEveryoneTogetherTest() {
        final NotifyLimiter limiter = new NotifyLimiter(1_000L, 3);
        for (int i = 0; i < 3; i++) {
            assertTrue(limiter.tryAcquire(new InetSocketAddress("192.0.2.1", 1_000 + i), 10L));
        }

        assertFalse(limiter.tryAcquire(new InetSocketAddress("192.0.2.2", 500), 500L));
        assertTrue(limiter.tryAcquire(new InetSocketAddress("192.0.2.2", 500), 1_010L));
    }

    @Test
    public void manySpoofedSourcesDoNotGrowItTest() {
        final NotifyLimiter limiter = new NotifyLimiter(1_000L, Integer.MAX_VALUE);
        for (int i = 0; i < 100_000; i++) {
            limiter.tryAcquire(new InetSocketAddress("192.0.2.1", i % 65_536), i);
        }

        // Nothing to assert beyond not running out of memory; the map is cleared at 1,024 peers.
        assertTrue(limiter.tryAcquire(new InetSocketAddress("198.51.100.1", 1), 200_000L));
    }

}
