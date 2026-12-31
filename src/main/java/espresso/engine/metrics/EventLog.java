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
import java.time.Instant;
import java.util.Deque;

/**
 * Adds to {@link Activity}'s logs, each bounded to its newest {@link Activity#MAX_EVENTS}.
 */
final class EventLog {

    private static final long MILLIS_PER_SECOND = 1_000L;
    private static final long SECONDS_PER_MINUTE = 60L;
    private static final long MINUTES_FROM_SECONDS = 120L;

    private EventLog() {
        // Statics only.
    }

    /**
     * Adds an event at {@code wallMillis}. {@code peer}: the client's address, or null for none.
     */
    /* package */ static void add(
            final Deque<Activity.Event> events,
            final long wallMillis,
            final String client,
            final Activity.Kind kind,
            final InetSocketAddress peer,
            final String detail) {
        if (events.size() == Activity.MAX_EVENTS) {
            events.removeFirst();
        }

        final Instant time = Instant.ofEpochMilli(wallMillis);
        events.addLast(new Activity.Event(time, client, kind, address(peer), detail));
    }

    /**
     * An address as {@code host:port}, or "-" for none.
     */
    /* package */ static String address(
            final InetSocketAddress address) {
        if (address == null) {
            return "-";
        }

        final String host = address.getAddress() != null
                ? address.getAddress().getHostAddress() : address.getHostString();
        return host + ":" + address.getPort();
    }

    /**
     * How long ago a tunnel was last heard from: "last heard from 42s ago", or in minutes from two.
     */
    /* package */ static String silence(
            final long silentMillis) {
        final long seconds = Math.max(0L, silentMillis) / MILLIS_PER_SECOND;
        final String ago = seconds < MINUTES_FROM_SECONDS ? seconds + "s" : seconds / SECONDS_PER_MINUTE + "m";

        return "last heard from " + ago + " ago";
    }

}
