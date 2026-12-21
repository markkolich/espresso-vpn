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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class RekeyLimiterTest {

    private static final long MINUTE = 60_000L;

    @Test
    public void allowsABurstThenOneAnIntervalTest() {
        final RekeyLimiter limiter = new RekeyLimiter(3, MINUTE);
        for (int i = 0; i < 3; i++) {
            assertTrue(limiter.tryAcquire("alice", 0L), "rekey " + i);
        }

        assertFalse(limiter.tryAcquire("alice", 0L));
        assertFalse(limiter.tryAcquire("alice", MINUTE - 1L));
        assertTrue(limiter.tryAcquire("alice", MINUTE));
        assertFalse(limiter.tryAcquire("alice", MINUTE));
    }

    @Test
    public void refillsUpToTheBurstAndNoFurtherTest() {
        final RekeyLimiter limiter = new RekeyLimiter(3, MINUTE);
        assertTrue(limiter.tryAcquire("alice", 0L));
        // An hour idle earns back the burst, not sixty.
        final long later = 60L * MINUTE;
        for (int i = 0; i < 3; i++) {
            assertTrue(limiter.tryAcquire("alice", later), "rekey " + i);
        }

        assertFalse(limiter.tryAcquire("alice", later));
    }

    @Test
    public void countsEachDeviceOnItsOwnTest() {
        final RekeyLimiter limiter = new RekeyLimiter(1, MINUTE);
        assertTrue(limiter.tryAcquire("alice", 0L));
        assertFalse(limiter.tryAcquire("alice", 0L));
        assertTrue(limiter.tryAcquire("bob", 0L));
    }

}
