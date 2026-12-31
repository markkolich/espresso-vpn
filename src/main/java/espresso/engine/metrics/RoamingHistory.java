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

package espresso.engine.metrics;

import java.net.InetSocketAddress;
import java.util.Objects;

/**
 * How well a client's tunnel kept up as it moved, over the last 24 hours: the times it switched
 * networks and the tunnel followed (MOBIKE), and the times it had to log in again instead, by how
 * long the tunnel it left behind had been silent. A long silence is a client that was cut off, or
 * merely idle; one of a few seconds is a client that gave up on a working tunnel.
 *
 * <p>Confined to the event loop.
 */
public final class RoamingHistory {

    /**
     * The series of {@link #snapshot}: switches between networks, then new logins by silence.
     */
    public static final int SWITCHES = 0;
    public static final int LOGINS_AT_ONCE = 1;
    public static final int LOGINS_SOON = 2;
    public static final int LOGINS_LATE = 3;

    /**
     * Silences shorter than this are {@link #LOGINS_AT_ONCE}.
     */
    public static final long AT_ONCE_MILLIS = 10_000L;

    /**
     * Silences shorter than this, but not at once, are {@link #LOGINS_SOON}: the rest are what a
     * device checking its tunnel every minute (DeadPeerDetectionRate "High") might have cut short.
     */
    public static final long SOON_MILLIS = 60_000L;

    private static final int SERIES = 4;

    private final CounterHistory counts_;

    /* package */ RoamingHistory(
            final long now) {
        counts_ = new CounterHistory(SERIES, now);
    }

    /**
     * The client moved with MOBIKE. Only a new address counts: a new port at the same one is its
     * NAT's doing, or the same network again.
     */
    /* package */ void moved(
            final long now,
            final InetSocketAddress from,
            final InetSocketAddress to) {
        if (!Objects.equals(from.getAddress(), to.getAddress())) {
            counts_.add(now, SWITCHES, 1L);
        }
    }

    /**
     * The client logged in again, replacing a tunnel last heard from {@code silentMillis} ago.
     */
    /* package */ void replaced(
            final long now,
            final long silentMillis) {
        final int series;
        if (silentMillis < AT_ONCE_MILLIS) {
            series = LOGINS_AT_ONCE;
        } else {
            series = silentMillis < SOON_MILLIS ? LOGINS_SOON : LOGINS_LATE;
        }

        counts_.add(now, series, 1L);
    }

    /* package */ CounterHistory.Snapshot snapshot(
            final long now) {
        return counts_.snapshot(now);
    }

    /* package */ void restore(
            final CounterHistory.Snapshot saved,
            final long now,
            final long elapsedMinutes) {
        counts_.restore(saved, now, elapsedMinutes);
    }

}
