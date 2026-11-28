/*
 * Copyright (c) 2026 Mark S. Kolich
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

import com.google.common.collect.ImmutableList;
import espresso.engine.ike.sa.IkeResponder;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.loop.Scheduler;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ActivityTest {

    private static final InetSocketAddress PEER = new InetSocketAddress("192.0.2.7", 4500);

    private final AtomicLong now_ = new AtomicLong();
    private final AtomicLong wallClock_ = new AtomicLong(1_000_000L);
    private final Activity activity_ = new Activity(ImmutableList.of("foo", "bar"), new Scheduler() {
        @Override
        public Cancellable schedule(
                final long delayMillis,
                final Runnable task) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long now() {
            return now_.get();
        }
    }, wallClock_::incrementAndGet);

    @Test
    public void recordsRoundTripsForConfiguredClientsOnly() {
        activity_.roundTrip("foo", 40_000L);
        activity_.roundTrip("foo", 35_000L);
        activity_.roundTrip("nobody", 1L);
        activity_.roundTrip(null, 1L);
        assertEquals(OptionalLong.of(35_000L), activity_.snapshot("foo").orElseThrow().latency().recent(1));
        assertEquals(OptionalLong.empty(), activity_.snapshot("bar").orElseThrow().latency().recent(1));
    }

    @Test
    public void countsTrafficPerClient() {
        activity_.received("foo", 100);
        activity_.received("foo", 50);
        activity_.sent("foo", 1_000);
        activity_.sent("nobody", 1_000);
        activity_.received(null, 1);
        final Activity.ClientSnapshot foo = activity_.snapshot("foo").orElseThrow();
        assertEquals(150L, foo.bytesReceived());
        assertEquals(2L, foo.packetsReceived());
        assertEquals(1_000L, foo.bytesSent());
        assertEquals(1L, foo.packetsSent());
        assertEquals(150L, foo.traffic().received().get(foo.traffic().received().size() - 1));
        assertEquals(0L, activity_.snapshot("bar").orElseThrow().bytesSent());
        assertTrue(activity_.snapshot("nobody").isEmpty());
    }

    @Test
    public void logsConnectionsNewestFirst() {
        final IkeSa sa = sa("foo");
        activity_.connected(sa);
        activity_.moved(sa, new InetSocketAddress("198.51.100.1", 4500));
        activity_.closed(sa, IkeResponder.Closed.TIMED_OUT);
        final Activity.ClientSnapshot foo = activity_.snapshot("foo").orElseThrow();
        assertEquals(1L, foo.connections());
        assertEquals(ImmutableList.of(Activity.Kind.TIMED_OUT, Activity.Kind.MOVED, Activity.Kind.CONNECTED),
                foo.events().stream().map(Activity.Event::kind).collect(ImmutableList.toImmutableList()));
        assertEquals("virtual IP 10.77.0.2", foo.events().get(2).detail());
        assertEquals("192.0.2.7:4500", foo.events().get(2).peer());
        assertEquals("from 198.51.100.1:4500", foo.events().get(1).detail());
    }

    @Test
    public void unknownIdentitiesShareOneBoundedLog() {
        activity_.authenticationFailed("foo", PEER);
        for (int i = 0; i < 3 * Activity.MAX_EVENTS; i++) {
            activity_.authenticationFailed("mallory-" + i + "\n", PEER);
        }
        assertEquals(1L, activity_.snapshot("foo").orElseThrow().authFailures());
        assertEquals(3L * Activity.MAX_EVENTS, activity_.getUnknownAuthFailures());
        assertEquals(2, activity_.snapshot().size());
        final List<Activity.Event> recent = activity_.recentEvents(Integer.MAX_VALUE);
        assertEquals(Activity.MAX_EVENTS + 1, recent.size());
        // Newest first, and peer-supplied identities are made safe to show.
        assertEquals("mallory-299?", recent.get(0).client());
        assertEquals("foo", recent.get(recent.size() - 1).client());
        assertEquals(5, activity_.recentEvents(5).size());
    }

    @Test
    public void eachClientKeepsItsNewestEvents() {
        final IkeSa sa = sa("bar");
        for (int i = 0; i < Activity.MAX_EVENTS + 10; i++) {
            activity_.connected(sa);
        }
        final Activity.ClientSnapshot bar = activity_.snapshot("bar").orElseThrow();
        assertEquals(Activity.MAX_EVENTS, bar.events().size());
        assertEquals(Activity.MAX_EVENTS + 10L, bar.connections());
    }

    private static IkeSa sa(
            final String identity) {
        final IkeSa sa = new IkeSa(1L, 2L, null, null, new byte[0], new byte[0], new byte[0], new byte[0], PEER,
                true, IkeSa.State.ESTABLISHED, 0L);
        sa.setIdentity(identity);
        sa.setVirtualIp(Ipv4.parse("10.77.0.2"));
        return sa;
    }

}
