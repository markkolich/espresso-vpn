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

import java.net.InetAddress;
import java.util.Map;

/**
 * Rations the Diffie-Hellman key exchanges IKE_SA_INIT costs, the one expensive thing anyone may
 * ask of the responder before authenticating. It counts them in one-second windows:
 *
 * <ul>
 *   <li>overall: past {@code perSecond} in a second, the responder is busy, and every new client
 *       must first echo a COOKIE (RFC 7296 2.6), which a spoofed source never sees;</li>
 *   <li>per source address, for requests that did echo a COOKIE: one real host that answers
 *       COOKIEs still gets only {@code perAddressPerSecond}, however fast it cycles through
 *       IKE_SA_INIT and a failing IKE_AUTH.</li>
 * </ul>
 *
 * <p>Confined to the event loop.
 */
public final class KeyExchangeLimiter {

    private static final long SECOND_MILLIS = 1_000L;

    /**
     * Addresses remembered in one window; past it the counts start over, so a flood of sources
     * can't grow the map (and those sources are spoofed, held off by the COOKIEs anyway).
     */
    private static final int MAX_ADDRESSES = 1_024;

    private final int perSecond_;
    private final int perAddressPerSecond_;

    private final Map<InetAddress, Integer> perAddress_;
    private long windowStart_;
    private int inWindow_;

    public KeyExchangeLimiter(
            final int perSecond,
            final int perAddressPerSecond) {
        perAddress_ = Maps.newHashMap();
        windowStart_ = Long.MIN_VALUE;

        perSecond_ = perSecond;
        perAddressPerSecond_ = perAddressPerSecond;
    }

    /**
     * Whether this second's allowance is used up, so new clients must echo a COOKIE first.
     */
    public boolean isBusy(
            final long now) {
        roll(now);
        return inWindow_ >= perSecond_;
    }

    /**
     * Counts a key exchange, if it may have one now: always, unless {@code cookieVerified} and
     * {@code address} has had {@code perAddressPerSecond} this second. Only requests that echoed a
     * COOKIE count against their address: a request that didn't may have a spoofed source, and
     * counted there, spoofed requests used up the allowance of the address they named, so the
     * real host was refused once it answered its COOKIE.
     */
    public boolean tryAcquire(
            final InetAddress address,
            final boolean cookieVerified,
            final long now) {
        roll(now);
        if (cookieVerified) {
            final int count = perAddress_.getOrDefault(address, 0);
            if (count >= perAddressPerSecond_) {
                return false;
            }

            if (perAddress_.size() >= MAX_ADDRESSES && count == 0) {
                perAddress_.clear();
            }

            perAddress_.put(address, count + 1);
        }

        inWindow_++;
        return true;
    }

    private void roll(
            final long now) {
        if (windowStart_ == Long.MIN_VALUE || now - windowStart_ >= SECOND_MILLIS) {
            windowStart_ = now;
            inWindow_ = 0;
            perAddress_.clear();
        }
    }

}
