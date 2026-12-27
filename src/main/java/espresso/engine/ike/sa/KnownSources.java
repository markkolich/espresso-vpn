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

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Iterator;
import java.util.Map;

/**
 * The sources devices have logged in from, for {@link KeyExchangeLimiter}'s known-source pool: a
 * key exchange storm holding the ceiling let a family behind one address in a device at a time,
 * about eleven seconds apart, through the reserve, which allows a site one in ten seconds. A
 * source is the exact address for IPv4, not its /24, so a neighbour on the same network can't use
 * it, and the /64 for IPv6, which one host usually has to itself. Only an IKE_AUTH that
 * authenticated remembers one, so a storm can neither add sources nor push them out. A source is
 * an address, not a device: anyone else sharing it (carrier NAT, a hotel's Wi-Fi, guests at home)
 * shares its grants.
 *
 * <p>Memory only: after a restart the first device in, through the reserve, remembers its source,
 * and the rest of the household follows at once. Confined to the event loop.
 */
/* package */ final class KnownSources {

    /**
     * Sources remembered, the most recently logged in from; past it the oldest is forgotten.
     */
    /* package */ static final int MAX_SOURCES = 64;

    /**
     * Key exchanges one source may take from the pool in {@link #PERIOD_MILLIS}.
     */
    /* package */ static final int GRANTS_PER_PERIOD = 5;

    /* package */ static final long PERIOD_MILLIS = 10_000L;

    /**
     * Each source's grants in its current period, oldest login first.
     */
    private final Map<InetAddress, Grants> sources_;

    /* package */ KnownSources() {
        sources_ = Maps.newLinkedHashMap();
    }

    /**
     * A device authenticated from {@code address}: remember its source, or move it to the newest.
     */
    /* package */ void remember(
            final InetAddress address) {
        final InetAddress source = sourceOf(address);
        final Grants grants = sources_.remove(source);
        sources_.put(source, grants != null ? grants : new Grants(Long.MIN_VALUE, 0));
        if (sources_.size() > MAX_SOURCES) {
            final Iterator<InetAddress> oldest = sources_.keySet().iterator();
            oldest.next();
            oldest.remove();
        }
    }

    /**
     * Counts a key exchange for {@code address}, if its source is known and hasn't had {@value
     * #GRANTS_PER_PERIOD} in this period.
     */
    /* package */ boolean tryTake(
            final InetAddress address,
            final long now) {
        final InetAddress source = sourceOf(address);
        final Grants grants = sources_.get(source);
        if (grants == null) {
            return false;
        }

        final Grants current = grants.start() == Long.MIN_VALUE || now - grants.start() >= PERIOD_MILLIS
                ? new Grants(now, 0)
                : grants;
        if (current.count() >= GRANTS_PER_PERIOD) {
            return false;
        }

        sources_.put(source, new Grants(current.start(), current.count() + 1));

        return true;
    }

    private static InetAddress sourceOf(
            final InetAddress address) {
        return address instanceof Inet4Address ? address : SourcePrefix.of(address);
    }

    /**
     * A source's grants since {@code start}, or none yet if {@code start} is {@link Long#MIN_VALUE}.
     */
    private record Grants(
            long start,
            int count) {
    }

}
