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
import java.util.Iterator;
import java.util.Map;

/**
 * Rations the Diffie-Hellman key exchanges IKE_SA_INIT costs, the one expensive thing anyone may
 * ask of the responder before authenticating. It counts them in one-second windows:
 *
 * <ul>
 *   <li>overall: past {@code perSecond} in a second, the responder is busy, and every new client
 *       must first echo a COOKIE (RFC 7296 2.6), which a spoofed source never sees;</li>
 *   <li>per source network ({@link SourcePrefix}: a /24 or a /64), for requests that did echo a
 *       COOKIE: hosts that answer COOKIEs still get only {@code perAddressPerSecond} a network,
 *       however fast they cycle through IKE_SA_INIT and a failing IKE_AUTH;</li>
 *   <li>a ceiling of {@value #CEILING_FACTOR} times {@code perSecond} in all, COOKIE or not:
 *       echoing a COOKIE proves only that a source is real, and many real sources, each within
 *       its own allowance, otherwise had no limit together. Each key exchange runs on the event
 *       loop that also carries every tunnel, so the ceiling keeps them from crowding it out;</li>
 *   <li>past the ceiling, a reserve of half {@code perSecond}, only for requests that echoed a
 *       COOKIE from a site ({@link SourcePrefix#siteOf}: a /24 or a /48) granted none that did in
 *       the last {@value #QUIET_MILLIS} ms. A storm from enough networks used to hold the ceiling
 *       every second, so no new device could connect: now each of its sites takes at most one
 *       from the reserve in that time, so it needs ten times the reserve in sites of its own to
 *       use it up. Only COOKIE-verified grants make a site recent, or spoofed requests naming a
 *       device's network would keep the device out of the reserve. Recency is per /48, not per
 *       /64: one host holding a /48 or a /56 had hundreds of quiet /64s;</li>
 *   <li>past the ceiling too, a pool of a quarter of {@code perSecond}, before the reserve, only
 *       for requests that echoed a COOKIE from a source a device has logged in from ({@link
 *       KnownSources}), each at most {@value KnownSources#GRANTS_PER_PERIOD} in {@value
 *       KnownSources#PERIOD_MILLIS} ms: a family behind one address got a device in about every
 *       eleven seconds through the reserve during a storm. Using it takes a COOKIE-verified
 *       request from an address a device has logged in from, which a storm can neither add nor
 *       push out (only logins do); anyone else sharing that address, behind carrier NAT or on the
 *       same Wi-Fi, shares its five. The reserve is the same for everyone else.</li>
 * </ul>
 *
 * <p>Confined to the event loop.
 */
public final class KeyExchangeLimiter {

    /**
     * What {@link #tryAcquire} decided.
     */
    public enum Outcome {

        /**
         * A key exchange, counted.
         */
        GRANTED,

        /**
         * Refused: the request's network has had its allowance this second.
         */
        NETWORK_REFUSED,

        /**
         * Refused: this second's ceiling is reached, and the reserve isn't the request's to have.
         */
        CEILING_REFUSED

    }

    private static final long SECOND_MILLIS = 1_000L;

    /**
     * The most key exchanges in a second, as a multiple of {@code perSecond}: room for clients
     * that echo a COOKIE once the uncookied allowance is spent.
     */
    /* package */ static final int CEILING_FACTOR = 2;

    /**
     * How long a site that was granted a COOKIE-verified key exchange stays out of the reserve.
     */
    /* package */ static final long QUIET_MILLIS = 10_000L;

    /**
     * Networks remembered in one window; past it the counts start over, so the map can't grow.
     * The ceiling keeps it far smaller than this anyway: each key exchange adds at most one.
     */
    private static final int MAX_ADDRESSES = 1_024;

    private final int perSecond_;
    private final int perAddressPerSecond_;
    private final int ceiling_;
    private final int reserve_;
    private final int knownPool_;
    private final KnownSources known_;

    private final Map<InetAddress, Integer> perAddress_;

    /**
     * When each site was last granted a COOKIE-verified key exchange, oldest first: at most the
     * grants of {@link #QUIET_MILLIS}, since older ones are dropped as new ones come.
     */
    private final Map<InetAddress, Long> recent_;
    private long windowStart_;
    private int inWindow_;
    private int reserveInWindow_;
    private int knownInWindow_;

    /**
     * {@code known}: the sources devices have logged in from, which IKE_AUTH adds to.
     */
    /* package */ KeyExchangeLimiter(
            final int perSecond,
            final int perAddressPerSecond,
            final KnownSources known) {
        perAddress_ = Maps.newHashMap();
        recent_ = Maps.newLinkedHashMap();
        windowStart_ = Long.MIN_VALUE;

        perSecond_ = perSecond;
        perAddressPerSecond_ = perAddressPerSecond;
        ceiling_ = Math.multiplyExact(perSecond, CEILING_FACTOR);
        reserve_ = reserveFor(perSecond);
        knownPool_ = knownPoolFor(perSecond);
        known_ = known;
    }

    /**
     * The most key exchanges allowed in any span of {@code millis}, at {@code perSecond}: the
     * ceiling, the reserve and the known-source pool for each window the span can touch. Windows
     * last at least a second and start only at a request, so a span touches at most one more than
     * the whole seconds in it.
     */
    public static long mostWithin(
            final int perSecond,
            final long millis) {
        final long perWindow = (long) perSecond * CEILING_FACTOR + reserveFor(perSecond)
                + knownPoolFor(perSecond);

        return perWindow * (millis / SECOND_MILLIS + 1);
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
     * Counts a key exchange, if it may have one now. Below the ceiling: unless {@code
     * cookieVerified} and {@code address}'s network has had {@code perAddressPerSecond} this
     * second. Only requests that echoed a COOKIE count against their network: a request that
     * didn't may have a spoofed source, and counted there, spoofed requests used up the allowance
     * of the address they named, so the real host was refused once it answered its COOKIE. At the
     * ceiling, if {@code cookieVerified}: from the known-source pool, if a device has logged in
     * from the source, else from the reserve, if the site has been quiet.
     */
    public Outcome tryAcquire(
            final InetAddress address,
            final boolean cookieVerified,
            final long now) {
        roll(now);
        if (inWindow_ >= ceiling_) {
            return tryReserve(address, cookieVerified, now);
        }

        if (cookieVerified) {
            final InetAddress network = SourcePrefix.of(address);
            final int count = perAddress_.getOrDefault(network, 0);
            if (count >= perAddressPerSecond_) {
                return Outcome.NETWORK_REFUSED;
            }

            if (perAddress_.size() >= MAX_ADDRESSES && count == 0) {
                perAddress_.clear();
            }

            perAddress_.put(network, count + 1);
            markRecent(SourcePrefix.siteOf(address), now);
        }

        inWindow_++;
        return Outcome.GRANTED;
    }

    private Outcome tryReserve(
            final InetAddress address,
            final boolean cookieVerified,
            final long now) {
        if (!cookieVerified) {
            return Outcome.CEILING_REFUSED;
        }

        if (knownInWindow_ < knownPool_ && known_.tryTake(address, now)) {
            knownInWindow_++;
            return Outcome.GRANTED;
        }

        if (reserveInWindow_ >= reserve_) {
            return Outcome.CEILING_REFUSED;
        }

        final InetAddress site = SourcePrefix.siteOf(address);
        final Long last = recent_.get(site);
        if (last != null && now - last < QUIET_MILLIS) {
            return Outcome.CEILING_REFUSED;
        }

        reserveInWindow_++;
        markRecent(site, now);

        return Outcome.GRANTED;
    }

    private void markRecent(
            final InetAddress site,
            final long now) {
        recent_.remove(site);
        recent_.put(site, now);
        final Iterator<Long> oldest = recent_.values().iterator();
        while (oldest.hasNext() && now - oldest.next() >= QUIET_MILLIS) {
            oldest.remove();
        }
    }

    private void roll(
            final long now) {
        if (windowStart_ == Long.MIN_VALUE || now - windowStart_ >= SECOND_MILLIS) {
            windowStart_ = now;
            inWindow_ = 0;
            reserveInWindow_ = 0;
            knownInWindow_ = 0;
            perAddress_.clear();
        }
    }

    private static int reserveFor(
            final int perSecond) {
        return perSecond / 2;
    }

    private static int knownPoolFor(
            final int perSecond) {
        return perSecond / 4;
    }

}
