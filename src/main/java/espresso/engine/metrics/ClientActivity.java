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
import espresso.engine.loop.Scheduler;
import espresso.engine.net.NetStack;

import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.function.LongSupplier;

/**
 * One configured client's activity, for {@link Activity}; the totals are kept here because Child
 * SAs (and their counters) come and go with every rekey and reconnection. It is also the meter
 * the client's TCP flows report to. Confined to the event loop.
 */
final class ClientActivity implements NetStack.Meter {

    private final Scheduler scheduler_;
    private final LongSupplier wallClock_;
    private final String id_;
    private final TrafficHistory traffic_;
    private final LatencyHistory latency_;
    private final LatencyHistory internetLatency_;
    private final CounterHistory segments_;
    private final CounterHistory connectionsOpened_;
    private final GaugeHistory connectionsOpen_;
    private final CounterHistory mix_;
    private final RoamingHistory roaming_;
    private final Deque<Activity.Event> events_;
    private final Deque<Activity.Refused> refused_;
    private long bytesReceived_;
    private long bytesSent_;
    private long packetsReceived_;
    private long packetsSent_;
    private long connections_;
    private long authFailures_;
    private long open_;

    /* package */ ClientActivity(
            final String id,
            final long now,
            final Scheduler scheduler,
            final LongSupplier wallClock) {
        events_ = new ArrayDeque<>(Activity.MAX_EVENTS);
        refused_ = new ArrayDeque<>(Activity.MAX_REFUSED);

        scheduler_ = scheduler;
        wallClock_ = wallClock;
        id_ = id;
        traffic_ = new TrafficHistory(now);
        latency_ = new LatencyHistory(now);
        internetLatency_ = new LatencyHistory(now);
        segments_ = new CounterHistory(2, now);
        connectionsOpened_ = new CounterHistory(1, now);
        connectionsOpen_ = new GaugeHistory(now);
        mix_ = new CounterHistory(Protocol.values().length, now);
        roaming_ = new RoamingHistory(now);
    }

    @Override
    public void roundTrip(
            final long micros) {
        latency_.add(scheduler_.now(), micros);
    }

    @Override
    public void internetRoundTrip(
            final long micros) {
        internetLatency_.add(scheduler_.now(), micros);
    }

    @Override
    public void segments(
            final int segments,
            final int retransmitted) {
        final long now = scheduler_.now();
        segments_.add(now, Activity.SEGMENTS, segments);
        if (retransmitted > 0) {
            segments_.add(now, Activity.RETRANSMITTED, retransmitted);
        }
    }

    @Override
    public void opened() {
        final long now = scheduler_.now();
        connectionsOpened_.add(now, 0, 1L);
        connectionsOpen_.set(now, ++open_);
    }

    @Override
    public void closed() {
        open_ = Math.max(0L, open_ - 1);
        connectionsOpen_.set(scheduler_.now(), open_);
    }

    /**
     * Newest first. A repeat moves to the front with its count raised (keeping a name the
     * newer one lacks), so a device that keeps sending one thing doesn't push out the rest.
     */
    @Override
    public void refused(
            final NetStack.Refusal refusal) {
        final Instant now = Instant.ofEpochMilli(wallClock_.getAsLong());
        final Iterator<Activity.Refused> it = refused_.iterator();
        while (it.hasNext()) {
            final Activity.Refused seen = it.next();
            if (seen.sameAs(refusal)) {
                it.remove();
                final String host = refusal.host() != null ? refusal.host() : seen.refusal().host();
                final NetStack.Refusal newest = new NetStack.Refusal(refusal.protocol(), refusal.destination(),
                        refusal.port(), host, refusal.reason());
                refused_.addFirst(new Activity.Refused(newest, seen.first(), now, seen.count() + 1));
                return;
            }
        }

        if (refused_.size() == Activity.MAX_REFUSED) {
            refused_.removeLast();
        }

        refused_.addFirst(new Activity.Refused(refusal, now, now, 1));
    }

    /* package */ String getId() {
        return id_;
    }

    /**
     * The log, oldest first; {@link Activity} adds to it.
     */
    /* package */ Deque<Activity.Event> getEvents() {
        return events_;
    }

    /**
     * The packets the client sent that weren't relayed, newest first.
     */
    /* package */ List<Activity.Refused> getRefused() {
        return ImmutableList.copyOf(refused_);
    }

    /* package */ void received(
            final long now,
            final int bytes,
            final Protocol protocol) {
        bytesReceived_ += bytes;
        packetsReceived_++;
        traffic_.add(now, bytes, 0L);
        mix_.add(now, protocol.ordinal(), bytes);
    }

    /* package */ void sent(
            final long now,
            final int bytes,
            final Protocol protocol) {
        bytesSent_ += bytes;
        packetsSent_++;
        traffic_.add(now, 0L, bytes);
        mix_.add(now, protocol.ordinal(), bytes);
    }

    /* package */ void connected() {
        connections_++;
    }

    /**
     * The client moved with MOBIKE.
     */
    /* package */ void moved(
            final InetSocketAddress from,
            final InetSocketAddress to) {
        roaming_.moved(scheduler_.now(), from, to);
    }

    /**
     * The client logged in again, replacing a tunnel last heard from {@code silentMillis} ago.
     */
    /* package */ void replaced(
            final long silentMillis) {
        roaming_.replaced(scheduler_.now(), silentMillis);
    }

    /* package */ void authenticationFailed() {
        authFailures_++;
    }

    /**
     * Puts back the client's activity from {@code snapshot}, and its {@code refused} packets
     * (newest first, or null for none), {@code elapsedMinutes} after they were saved.
     */
    /* package */ void restore(
            final Activity.ClientSnapshot snapshot,
            final List<Activity.Refused> refused,
            final long now,
            final long elapsedMinutes) {
        bytesReceived_ = snapshot.bytesReceived();
        bytesSent_ = snapshot.bytesSent();
        packetsReceived_ = snapshot.packetsReceived();
        packetsSent_ = snapshot.packetsSent();
        connections_ = snapshot.connections();
        authFailures_ = snapshot.authFailures();
        events_.clear();
        // Newest first in a snapshot; the log keeps the oldest first.
        Activity.orEmpty(snapshot.events()).reversed().stream()
                .skip(Math.max(0, Activity.orEmpty(snapshot.events()).size() - Activity.MAX_EVENTS))
                .forEach(events_::addLast);
        if (snapshot.traffic() != null) {
            traffic_.restore(snapshot.traffic(), now, elapsedMinutes);
        }

        if (snapshot.latency() != null) {
            latency_.restore(snapshot.latency(), now, elapsedMinutes);
        }

        if (snapshot.internetLatency() != null) {
            internetLatency_.restore(snapshot.internetLatency(), now, elapsedMinutes);
        }

        if (snapshot.segments() != null) {
            segments_.restore(snapshot.segments(), now, elapsedMinutes);
        }

        if (snapshot.connectionsOpened() != null) {
            connectionsOpened_.restore(snapshot.connectionsOpened(), now, elapsedMinutes);
        }

        if (snapshot.connectionsOpen() != null) {
            connectionsOpen_.restore(snapshot.connectionsOpen(), now, elapsedMinutes);
        }

        if (snapshot.mix() != null) {
            mix_.restore(snapshot.mix(), now, elapsedMinutes);
        }

        if (snapshot.roaming() != null) {
            roaming_.restore(snapshot.roaming(), now, elapsedMinutes);
        }

        refused_.clear();
        Activity.orEmpty(refused).stream().limit(Activity.MAX_REFUSED).forEach(refused_::addLast);
    }

    /* package */ Activity.ClientSnapshot snapshot(
            final long now) {
        return new Activity.ClientSnapshot(id_, bytesReceived_, bytesSent_, packetsReceived_,
                packetsSent_, connections_, authFailures_,
                ImmutableList.copyOf(events_).reverse(), traffic_.snapshot(now),
                latency_.snapshot(now), internetLatency_.snapshot(now), segments_.snapshot(now),
                connectionsOpened_.snapshot(now), connectionsOpen_.snapshot(now),
                mix_.snapshot(now), roaming_.snapshot(now));
    }

}
