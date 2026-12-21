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

import com.google.common.collect.Maps;

import java.util.Map;

/**
 * Rations the CREATE_CHILD_SA requests each device may make, any of which may cost the responder
 * a Diffie-Hellman: {@code burst} at once, then one every {@code intervalMillis}. Without
 * it, an authenticated device could rekey in a loop (a Child SA rekey and a Delete of the old one,
 * or IKE SA rekeys, whose oldest SAs are closed rather than refused), reusing one public value at no
 * cost to itself, while the loop that carries every device's traffic did a key exchange for each.
 *
 * <p>Per identity, not per SA: an IKE rekey makes a new SA, and a device may hold four. Only
 * authenticated identities are counted, so the map holds at most one entry per configured client.
 *
 * <p>Confined to the event loop.
 */
public final class RekeyLimiter {

    private final long intervalMillis_;
    // How far ahead of now an identity's next allowance may be and still let it rekey.
    private final long toleranceMillis_;
    // When each identity has its next allowance: each rekey moves it on by one interval.
    private final Map<String, Long> next_;

    public RekeyLimiter(
            final int burst,
            final long intervalMillis) {
        next_ = Maps.newHashMap();

        intervalMillis_ = intervalMillis;
        toleranceMillis_ = (burst - 1L) * intervalMillis;
    }

    /**
     * Counts a request from {@code identity}, if it may make one now.
     */
    public boolean tryAcquire(
            final String identity,
            final long now) {
        final long next = Math.max(next_.getOrDefault(identity, now), now);
        if (next - now > toleranceMillis_) {
            return false;
        }

        next_.put(identity, next + intervalMillis_);
        return true;
    }

}
