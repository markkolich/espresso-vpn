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
import espresso.engine.net.NetStack;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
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
        final NetStack.Meter foo = activity_.meter("foo");
        foo.roundTrip(40_000L);
        foo.roundTrip(35_000L);
        foo.internetRoundTrip(18_000L);
        foo.internetRoundTrip(21_000L);
        assertSame(NetStack.Meter.NONE, activity_.meter("nobody"));
        assertSame(NetStack.Meter.NONE, activity_.meter(null));
        final Activity.ClientSnapshot snapshot = activity_.snapshot("foo").orElseThrow();
        assertEquals(OptionalLong.of(35_000L), snapshot.latency().recent(1));
        assertEquals(OptionalLong.of(18_000L), snapshot.internetLatency().recent(1));
        assertEquals(OptionalLong.empty(), activity_.snapshot("bar").orElseThrow().latency().recent(1));
    }

    @Test
    public void countsRetransmissionsAndConnections() {
        final NetStack.Meter foo = activity_.meter("foo");
        foo.segments(10, 0);
        foo.segments(5, 2);
        foo.opened();
        foo.opened();
        foo.opened();
        foo.closed();
        now_.set(2 * TrafficHistory.BUCKET_MILLIS);
        foo.closed();
        final Activity.ClientSnapshot snapshot = activity_.snapshot("foo").orElseThrow();
        assertEquals(15L, snapshot.segments().day(Activity.SEGMENTS));
        assertEquals(2L, snapshot.segments().day(Activity.RETRANSMITTED));
        assertEquals(3L, snapshot.connectionsOpened().totals().get(0));
        assertEquals(1L, snapshot.connectionsOpen().current());
        final List<Long> peaks = snapshot.connectionsOpen().peaks();
        // Three open in the first minute; two held through the quiet one; then one.
        assertEquals(ImmutableList.of(3L, 2L, 2L), peaks.subList(peaks.size() - 3, peaks.size()));
    }

    @Test
    public void countsTrafficPerClient() {
        activity_.received("foo", 100, Protocol.TCP);
        activity_.received("foo", 50, Protocol.QUIC);
        activity_.sent("foo", 1_000, Protocol.QUIC);
        activity_.sent("nobody", 1_000, Protocol.TCP);
        activity_.received(null, 1, Protocol.UDP);
        final Activity.ClientSnapshot foo = activity_.snapshot("foo").orElseThrow();
        assertEquals(150L, foo.bytesReceived());
        assertEquals(2L, foo.packetsReceived());
        assertEquals(1_000L, foo.bytesSent());
        assertEquals(1L, foo.packetsSent());
        assertEquals(150L, foo.traffic().received().get(foo.traffic().received().size() - 1));
        assertEquals(100L, foo.mix().day(Protocol.TCP.ordinal()));
        assertEquals(1_050L, foo.mix().day(Protocol.QUIC.ordinal()));
        assertEquals(0L, foo.mix().day(Protocol.UDP.ordinal()));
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

    @Test
    public void keepsTheLastFiftyKindsOfRefusedPacketNewestFirst() {
        final NetStack.Meter foo = activity_.meter("foo");
        final NetStack.Refusal mdns = new NetStack.Refusal("UDP", Ipv4.parse("224.0.0.251"), 5353, null,
                "multicast, which isn't relayed");
        foo.refused(mdns);
        for (int i = 0; i < Activity.MAX_REFUSED; i++) {
            foo.refused(new NetStack.Refusal("UDP", Ipv4.parse("10.99.0.3"), 1_000 + i, "foobar.example",
                    "another VPN address"));
        }
        List<Activity.Refused> refused = activity_.refused("foo");
        assertEquals(Activity.MAX_REFUSED, refused.size());
        assertEquals(1_049, refused.get(0).refusal().port(), "newest first");
        assertTrue(refused.stream().noneMatch(r -> r.refusal().port() == 5353), "the oldest went");

        // A repeat moves to the front and counts, keeping the name it had.
        final NetStack.Refusal again = new NetStack.Refusal("UDP", Ipv4.parse("10.99.0.3"), 1_000, null,
                "another VPN address");
        foo.refused(again);
        foo.refused(again);
        refused = activity_.refused("foo");
        assertEquals(Activity.MAX_REFUSED, refused.size());
        assertEquals(1_000, refused.get(0).refusal().port());
        assertEquals(3L, refused.get(0).count());
        assertEquals("foobar.example", refused.get(0).refusal().host());
        assertTrue(refused.get(0).last().isAfter(refused.get(0).first()));
        assertTrue(activity_.refused("bar").isEmpty());
        assertTrue(activity_.refused("nobody").isEmpty());
    }

}
