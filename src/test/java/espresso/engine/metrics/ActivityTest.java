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

import com.google.common.collect.ImmutableList;
import espresso.engine.ike.sa.IkeResponder;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.loop.Scheduler;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ActivityTest {

    private static final InetSocketAddress PEER = new InetSocketAddress("192.0.2.7", 4500);

    private final AtomicLong now_;
    private final AtomicLong wallClock_;
    private final Activity activity_;

    public ActivityTest() {
        now_ = new AtomicLong();
        wallClock_ = new AtomicLong(1_000_000L);
        activity_ = new Activity(ImmutableList.of("foo", "bar"), new Scheduler() {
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
    }

    @Test
    public void recordsRoundTripsForConfiguredClientsOnlyTest() {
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
    public void countsRetransmissionsAndConnectionsTest() {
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
    public void countsTrafficPerClientTest() {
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
    public void logsConnectionsNewestFirstTest() {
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

    /**
     * A switch is a new address, not a new port; a login that replaces a tunnel counts by how
     * long that had been silent, and its event says so.
     */
    @Test
    public void countsNetworkSwitchesAndNewLoginsBySilenceTest() {
        final IkeSa sa = sa("foo");
        activity_.moved(sa, new InetSocketAddress("198.51.100.1", 4500));
        activity_.moved(sa, new InetSocketAddress("192.0.2.7", 4501));
        for (final long silent : new long[] {9_999L, 10_000L, 59_999L, 60_000L, 150_000L, 1_800_000L}) {
            now_.set(silent);
            activity_.closed(sa, IkeResponder.Closed.REPLACED);
        }

        activity_.closed(sa, IkeResponder.Closed.DISCONNECTED);
        final Activity.ClientSnapshot foo = activity_.snapshot("foo").orElseThrow();
        assertEquals(1L, foo.roaming().day(RoamingHistory.SWITCHES));
        assertEquals(1L, foo.roaming().day(RoamingHistory.LOGINS_AT_ONCE));
        assertEquals(2L, foo.roaming().day(RoamingHistory.LOGINS_SOON));
        assertEquals(3L, foo.roaming().day(RoamingHistory.LOGINS_LATE));
        assertEquals("", foo.events().get(0).detail());
        assertEquals("last heard from 30m ago", foo.events().get(1).detail());
        assertEquals("last heard from 2m ago", foo.events().get(2).detail());
        assertEquals("last heard from 60s ago", foo.events().get(3).detail());
        assertEquals("last heard from 9s ago", foo.events().get(6).detail());
    }

    /**
     * Disabling is one event, saying whether it cut a connection (the close itself logs nothing);
     * a wrong key while disabled is a failed login, logged and counted as ever.
     */
    @Test
    public void logsDisablingOnceAndWrongKeysWhileDisabledTest() {
        final IkeSa sa = sa("foo");
        activity_.connected(sa);
        activity_.closed(sa, IkeResponder.Closed.DISABLED);
        activity_.disabled("foo", 1);
        activity_.authenticationFailed("foo", PEER);
        activity_.enabled("foo");
        activity_.disabled("nobody", 0);
        activity_.enabled("nobody");

        final Activity.ClientSnapshot foo = activity_.snapshot("foo").orElseThrow();
        final List<Activity.Kind> expected = ImmutableList.of(Activity.Kind.ENABLED, Activity.Kind.AUTH_FAILED,
                Activity.Kind.DISABLED, Activity.Kind.CONNECTED);
        assertEquals(expected,
                foo.events().stream().map(Activity.Event::kind).collect(ImmutableList.toImmutableList()));
        assertEquals("wrong key", foo.events().get(1).detail());
        assertEquals("disconnected", foo.events().get(2).detail());
        assertEquals("-", foo.events().get(2).peer());
        assertEquals(1L, foo.authFailures());
        assertEquals(0L, activity_.getUnknownAuthFailures());
        assertEquals(4, activity_.recentEvents(Integer.MAX_VALUE).size());
    }

    @Test
    public void disablingADeviceNotConnectedSaysNothingMoreTest() {
        activity_.disabled("foo", 0);
        assertEquals("", activity_.snapshot("foo").orElseThrow().events().get(0).detail());
    }

    @Test
    public void unknownIdentitiesShareOneBoundedLogTest() {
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
    public void eachClientKeepsItsNewestEventsTest() {
        final IkeSa sa = sa("bar");
        for (int i = 0; i < Activity.MAX_EVENTS + 10; i++) {
            activity_.connected(sa);
        }

        final Activity.ClientSnapshot bar = activity_.snapshot("bar").orElseThrow();
        assertEquals(Activity.MAX_EVENTS, bar.events().size());
        assertEquals(Activity.MAX_EVENTS + 10L, bar.connections());
    }

    @Test
    public void keepsTheLastFiftyKindsOfRefusedPacketNewestFirstTest() {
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

        final Instant firstRefused = refused.get(0).first();
        assertTrue(refused.get(0).last().isAfter(firstRefused));
        assertTrue(activity_.refused("bar").isEmpty());
        assertTrue(activity_.refused("nobody").isEmpty());
    }

    @Test
    public void restoresWhatItSavedMovedOnByTheMinutesDownTest() {
        now_.set(1_000L);
        activity_.received("foo", 100, Protocol.TCP);
        activity_.sent("foo", 200, Protocol.UDP);
        final NetStack.Meter foo = activity_.meter("foo");
        foo.roundTrip(40_000L);
        foo.internetRoundTrip(20_000L);
        foo.segments(10, 1);
        foo.opened();
        foo.refused(new NetStack.Refusal("UDP", Ipv4.parse("224.0.0.251"), 5353, null, "multicast"));
        activity_.connected(sa("foo"));
        activity_.moved(sa("foo"), new InetSocketAddress("198.51.100.1", 4500));
        activity_.authenticationFailed("mallory", PEER);

        final Activity.Saved saved = activity_.save();

        // A new process, its clock elsewhere, 3 minutes later by the wall clock.
        final long later = 9_000_000L;
        final Activity restored = activityAt(ImmutableList.of("foo", "bar"), later);
        assertEquals(2, restored.restore(saved, 3L));
        final Activity.ClientSnapshot snapshot = restored.snapshot("foo").orElseThrow();
        final int then = TrafficHistory.BUCKETS - 1 - 3;
        assertEquals(100L, snapshot.bytesReceived());
        assertEquals(200L, snapshot.bytesSent());
        assertEquals(1L, snapshot.connections());
        assertEquals(Activity.Kind.MOVED, snapshot.events().get(0).kind());
        assertEquals(1L, snapshot.roaming().series(RoamingHistory.SWITCHES).get(then));
        assertEquals(100L, snapshot.traffic().received().get(then));
        assertEquals(200L, snapshot.traffic().sent().get(then));
        assertEquals(40_000L, snapshot.latency().lowestMicros().get(then));
        assertEquals(20_000L, snapshot.internetLatency().lowestMicros().get(then));
        assertEquals(ImmutableList.of(10L, 1L), snapshot.segments().totals());
        assertEquals(1L, snapshot.segments().series(Activity.RETRANSMITTED).get(then));
        assertEquals(1L, snapshot.connectionsOpened().series(0).get(then));
        assertEquals(1L, snapshot.connectionsOpen().peaks().get(then));
        assertEquals(0L, snapshot.connectionsOpen().current(), "a restart closes every connection");
        assertEquals(100L, snapshot.mix().series(Protocol.TCP.ordinal()).get(then));
        assertEquals(1, restored.refused("foo").size());
        assertEquals(1L, restored.getUnknownAuthFailures());
        assertTrue(restored.recentEvents(10).stream().anyMatch(e -> "mallory".equals(e.client())));

        // A device no longer configured is left out.
        assertEquals(1, activityAt(ImmutableList.of("bar"), later).restore(saved, 3L));
    }

    private static IkeSa sa(
            final String identity) {
        final IkeSa sa = new IkeSa(1L, 2L, null, null, new byte[0], new byte[0], new byte[0], new byte[0], PEER,
                true, IkeSa.State.ESTABLISHED, 0L);
        sa.setIdentity(identity);
        sa.setVirtualIp(Ipv4.parse("10.77.0.2"));

        return sa;
    }

    private static Activity activityAt(
            final List<String> clients,
            final long now) {
        return new Activity(clients, new Scheduler() {
            @Override
            public Cancellable schedule(
                    final long delayMillis,
                    final Runnable task) {
                throw new UnsupportedOperationException();
            }

            @Override
            public long now() {
                return now;
            }
        }, () -> 2_000_000L);
    }

}
