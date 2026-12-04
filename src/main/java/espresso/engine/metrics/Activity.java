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
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import espresso.engine.ike.sa.IkeResponder;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.loop.Scheduler;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import espresso.util.Logs;

import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * What each configured client has done since startup: traffic totals and history, its traffic
 * mix, round-trip times to the device and to the internet, TCP retransmissions and connections,
 * and a log of its connections and failed authentications. Everything is in memory and bounded,
 * and is lost, deliberately, when the server restarts.
 *
 * <p>Only configured clients get an entry, created up front. Failed authentications for any
 * other identity share one log of their own, so a stranger trying identities cannot make this
 * grow.
 *
 * <p>Confined to the event loop; {@link #snapshot} and {@link #recentEvents} copy out immutable
 * views for other threads.
 */
public final class Activity implements IkeResponder.Listener {

    /**
     * Events kept per client, and for unknown identities.
     */
    public static final int MAX_EVENTS = 100;

    /**
     * Refusals kept per client: different ones, since a repeat only counts again.
     */
    public static final int MAX_REFUSED = 50;

    /**
     * The series of {@link ClientSnapshot#segments()}: data segments sent to the device, and how
     * many of those were retransmissions.
     */
    public static final int SEGMENTS = 0;
    public static final int RETRANSMITTED = 1;

    private final Scheduler scheduler_;
    private final LongSupplier wallClock_;
    private final Map<String, Client> clients_;
    private final ThroughputMeter throughput_;
    private final Deque<Event> unknown_ = new ArrayDeque<>(MAX_EVENTS);
    private long unknownAuthFailures_;

    /**
     * What happened.
     */
    public enum Kind {
        CONNECTED,
        DISCONNECTED,
        TIMED_OUT,
        REPLACED,
        MOVED,
        AUTH_FAILED,
        DISABLED,
        ENABLED
    }

    /**
     * One entry in a client's log.
     *
     * @param time when it happened
     * @param client the client identity, made safe to display if it is not a configured one
     * @param kind what happened
     * @param peer the client's address, as {@code host:port}
     * @param detail more about it, e.g. the virtual IP; may be empty
     */
    public record Event(
            Instant time,
            String client,
            Kind kind,
            String peer,
            String detail) {

    }

    /**
     * Packets of one kind that a client sent and Espresso didn't relay: the same protocol,
     * destination, port and reason.
     *
     * @param refusal the newest one
     * @param first when the first was refused
     * @param last when the newest was
     * @param count how many
     */
    public record Refused(
            NetStack.Refusal refusal,
            Instant first,
            Instant last,
            long count) {

        private boolean sameAs(
                final NetStack.Refusal other) {
            return refusal.destination() == other.destination() && refusal.port() == other.port()
                    && refusal.protocol().equals(other.protocol()) && refusal.reason().equals(other.reason());
        }

    }

    /**
     * One client's activity, copied out of the event loop.
     *
     * @param id the client identity
     * @param bytesReceived inner bytes received from the client since startup
     * @param bytesSent inner bytes sent to the client since startup
     * @param packetsReceived packets received from the client since startup
     * @param packetsSent packets sent to the client since startup
     * @param connections successful connections since startup
     * @param authFailures failed authentications with this identity since startup
     * @param events the log, newest first
     * @param traffic the last 24 hours of traffic
     * @param latency the last 24 hours of round-trip times to the device
     * @param internetLatency the last 24 hours of round-trip times from this server to the
     *     internet, timed by the TCP connects made for the device
     * @param segments the last 24 hours of TCP data segments sent to the device: series
     *     {@link #SEGMENTS} and {@link #RETRANSMITTED}
     * @param connectionsOpened the last 24 hours of TCP connections the device opened
     * @param connectionsOpen the last 24 hours of the device's open TCP connections
     * @param mix the last 24 hours of the device's traffic, both ways, by {@link Protocol}
     *     (its ordinal is the series)
     */
    public record ClientSnapshot(
            String id,
            long bytesReceived,
            long bytesSent,
            long packetsReceived,
            long packetsSent,
            long connections,
            long authFailures,
            List<Event> events,
            TrafficHistory.Snapshot traffic,
            LatencyHistory.Snapshot latency,
            LatencyHistory.Snapshot internetLatency,
            CounterHistory.Snapshot segments,
            CounterHistory.Snapshot connectionsOpened,
            GaugeHistory.Snapshot connectionsOpen,
            CounterHistory.Snapshot mix) {

    }

    /**
     * Everything kept here, for saving across a restart and {@link #restore} after it.
     *
     * @param clients each configured client's activity, as {@link #snapshot()} gives it
     * @param refused each client's refused packets, newest first, by client identity
     * @param unknown the log of identities that aren't configured, oldest first
     * @param unknownAuthFailures failed authentications with those identities
     * @param peaks the last 24 hours' peak rates, every client together
     */
    public record Saved(
            List<ClientSnapshot> clients,
            Map<String, List<Refused>> refused,
            List<Event> unknown,
            long unknownAuthFailures,
            ThroughputMeter.Peaks peaks) {

    }

    /**
     * Per-client state; the totals are kept here because Child SAs (and their counters) come
     * and go with every rekey and reconnection.
     */
    private final class Client implements NetStack.Meter {

        private final String id_;
        private final TrafficHistory traffic_;
        private final LatencyHistory latency_;
        private final LatencyHistory internetLatency_;
        private final CounterHistory segments_;
        private final CounterHistory connectionsOpened_;
        private final GaugeHistory connectionsOpen_;
        private final CounterHistory mix_;
        private final Deque<Event> events_ = new ArrayDeque<>(MAX_EVENTS);
        private final Deque<Refused> refused_ = new ArrayDeque<>(MAX_REFUSED);
        private long bytesReceived_;
        private long bytesSent_;
        private long packetsReceived_;
        private long packetsSent_;
        private long connections_;
        private long authFailures_;
        private long open_;

        private Client(
                final String id,
                final long now) {
            id_ = id;
            traffic_ = new TrafficHistory(now);
            latency_ = new LatencyHistory(now);
            internetLatency_ = new LatencyHistory(now);
            segments_ = new CounterHistory(2, now);
            connectionsOpened_ = new CounterHistory(1, now);
            connectionsOpen_ = new GaugeHistory(now);
            mix_ = new CounterHistory(Protocol.values().length, now);
        }

        // NetStack.Meter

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
            segments_.add(now, SEGMENTS, segments);
            if (retransmitted > 0) {
                segments_.add(now, RETRANSMITTED, retransmitted);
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
            final Iterator<Refused> it = refused_.iterator();
            while (it.hasNext()) {
                final Refused seen = it.next();
                if (seen.sameAs(refusal)) {
                    it.remove();
                    final String host = refusal.host() != null ? refusal.host() : seen.refusal().host();
                    final NetStack.Refusal newest = new NetStack.Refusal(refusal.protocol(), refusal.destination(),
                            refusal.port(), host, refusal.reason());
                    refused_.addFirst(new Refused(newest, seen.first(), now, seen.count() + 1));
                    return;
                }
            }
            if (refused_.size() == MAX_REFUSED) {
                refused_.removeLast();
            }
            refused_.addFirst(new Refused(refusal, now, now, 1));
        }

    }

    public Activity(
            final Collection<String> clientIds,
            final Scheduler scheduler,
            final LongSupplier wallClock) {
        scheduler_ = scheduler;
        wallClock_ = wallClock;
        final long now = scheduler.now();
        throughput_ = new ThroughputMeter(now);
        final ImmutableMap.Builder<String, Client> clients = ImmutableMap.builder();
        clientIds.forEach(id -> clients.put(id, new Client(id, now)));
        clients_ = clients.buildKeepingLast();
    }

    // Traffic, on the packet path: one map lookup and a few additions.

    public void received(
            final String identity,
            final int bytes,
            final Protocol protocol) {
        final Client client = identity != null ? clients_.get(identity) : null;
        if (client != null) {
            final long now = scheduler_.now();
            client.bytesReceived_ += bytes;
            client.packetsReceived_++;
            client.traffic_.add(now, bytes, 0L);
            client.mix_.add(now, protocol.ordinal(), bytes);
            throughput_.add(now, 0L, bytes);
        }
    }

    public void sent(
            final String identity,
            final int bytes,
            final Protocol protocol) {
        final Client client = identity != null ? clients_.get(identity) : null;
        if (client != null) {
            final long now = scheduler_.now();
            client.bytesSent_ += bytes;
            client.packetsSent_++;
            client.traffic_.add(now, 0L, bytes);
            client.mix_.add(now, protocol.ordinal(), bytes);
            throughput_.add(now, bytes, 0L);
        }
    }

    /**
     * What a client's TCP flows measure goes here: round trips, retransmissions, connections.
     *
     * @param identity the client's identity; null or not a configured client for none
     */
    public NetStack.Meter meter(
            final String identity) {
        final Client client = identity != null ? clients_.get(identity) : null;
        return client != null ? client : NetStack.Meter.NONE;
    }

    // IkeResponder.Listener

    @Override
    public void connected(
            final IkeSa sa) {
        final Client client = clients_.get(sa.getIdentity());
        if (client != null) {
            client.connections_++;
            final String address = sa.getVirtualIp() != 0 ? "virtual IP " + Ipv4.format(sa.getVirtualIp()) : "";
            log(client.events_, client.id_, Kind.CONNECTED, sa.getPeer(),
                    address + (sa.isPpk() ? ", post-quantum PPK" : ""));
        }
    }

    @Override
    public void authenticationFailed(
            final String identity,
            final InetSocketAddress peer) {
        final Client client = clients_.get(identity);
        if (client != null) {
            // Logged even while it is disabled: a wrong key is usually someone else, not the device's
            // own retries (those are refused before they get here), and worth seeing.
            client.authFailures_++;
            log(client.events_, client.id_, Kind.AUTH_FAILED, peer, "wrong key");
        } else {
            unknownAuthFailures_++;
            log(unknown_, Logs.safe(identity), Kind.AUTH_FAILED, peer, "unknown identity");
        }
    }

    @Override
    public void closed(
            final IkeSa sa,
            final IkeResponder.Closed reason) {
        final Client client = clients_.get(sa.getIdentity());
        if (client != null) {
            final Kind kind = switch (reason) {
                case DISCONNECTED -> Kind.DISCONNECTED;
                case TIMED_OUT -> Kind.TIMED_OUT;
                case REPLACED -> Kind.REPLACED;
                // Its DISABLED event says so (see disabled).
                case DISABLED -> null;
            };
            if (kind != null) {
                log(client.events_, client.id_, kind, sa.getPeer(), "");
            }
        }
    }

    /**
     * A client was disabled from its page: one DISABLED event. Its own tries to connect while it
     * is disabled are refused before they reach here, so they log nothing; failed logins with its
     * identity (a wrong key) are logged as ever.
     *
     * @param disconnected how many of its IKE SAs disabling it closed
     */
    public void disabled(
            final String identity,
            final int disconnected) {
        final Client client = clients_.get(identity);
        if (client != null) {
            log(client.events_, client.id_, Kind.DISABLED, null, disconnected > 0 ? "disconnected" : "");
        }
    }

    /**
     * A client was enabled again from its page.
     */
    public void enabled(
            final String identity) {
        final Client client = clients_.get(identity);
        if (client != null) {
            log(client.events_, client.id_, Kind.ENABLED, null, "");
        }
    }

    @Override
    public void moved(
            final IkeSa sa,
            final InetSocketAddress from) {
        final Client client = clients_.get(sa.getIdentity());
        if (client != null) {
            log(client.events_, client.id_, Kind.MOVED, sa.getPeer(), "from " + address(from));
        }
    }

    // Saving and restoring, across a restart

    public Saved save() {
        final ImmutableMap.Builder<String, List<Refused>> refused = ImmutableMap.builder();
        clients_.values().forEach(client -> refused.put(client.id_, ImmutableList.copyOf(client.refused_)));
        return new Saved(snapshot(), refused.build(), ImmutableList.copyOf(unknown_), unknownAuthFailures_,
                throughput_.peaks(scheduler_.now()));
    }

    /**
     * Puts back what {@link #save} gave, {@code elapsedMinutes} ago by the wall clock: totals,
     * logs and refusals as they were, the 24-hour histories moved on by that much. Clients no
     * longer configured are left out; none has connections open, since a restart closes them.
     *
     * @return how many clients were put back
     */
    public int restore(
            final Saved saved,
            final long elapsedMinutes) {
        final long now = scheduler_.now();
        int restored = 0;
        for (final ClientSnapshot snapshot : orEmpty(saved.clients())) {
            final Client client = clients_.get(snapshot.id());
            if (client == null) {
                continue;
            }
            client.bytesReceived_ = snapshot.bytesReceived();
            client.bytesSent_ = snapshot.bytesSent();
            client.packetsReceived_ = snapshot.packetsReceived();
            client.packetsSent_ = snapshot.packetsSent();
            client.connections_ = snapshot.connections();
            client.authFailures_ = snapshot.authFailures();
            client.events_.clear();
            // Newest first in a snapshot; the log keeps the oldest first.
            orEmpty(snapshot.events()).reversed().stream()
                    .skip(Math.max(0, orEmpty(snapshot.events()).size() - MAX_EVENTS))
                    .forEach(client.events_::addLast);
            if (snapshot.traffic() != null) {
                client.traffic_.restore(snapshot.traffic(), now, elapsedMinutes);
            }
            if (snapshot.latency() != null) {
                client.latency_.restore(snapshot.latency(), now, elapsedMinutes);
            }
            if (snapshot.internetLatency() != null) {
                client.internetLatency_.restore(snapshot.internetLatency(), now, elapsedMinutes);
            }
            if (snapshot.segments() != null) {
                client.segments_.restore(snapshot.segments(), now, elapsedMinutes);
            }
            if (snapshot.connectionsOpened() != null) {
                client.connectionsOpened_.restore(snapshot.connectionsOpened(), now, elapsedMinutes);
            }
            if (snapshot.connectionsOpen() != null) {
                client.connectionsOpen_.restore(snapshot.connectionsOpen(), now, elapsedMinutes);
            }
            if (snapshot.mix() != null) {
                client.mix_.restore(snapshot.mix(), now, elapsedMinutes);
            }
            client.refused_.clear();
            final List<Refused> refused = saved.refused() != null ? saved.refused().get(snapshot.id()) : null;
            orEmpty(refused).stream().limit(MAX_REFUSED).forEach(client.refused_::addLast);
            restored++;
        }
        unknown_.clear();
        final List<Event> unknown = orEmpty(saved.unknown());
        unknown.stream().skip(Math.max(0, unknown.size() - MAX_EVENTS)).forEach(unknown_::addLast);
        unknownAuthFailures_ = saved.unknownAuthFailures();
        if (saved.peaks() != null) {
            throughput_.restore(saved.peaks(), now, elapsedMinutes);
        }
        return restored;
    }

    private static <T> List<T> orEmpty(
            final List<T> values) {
        return values != null ? values : ImmutableList.of();
    }

    // Reading

    public List<ClientSnapshot> snapshot() {
        return clients_.values().stream()
                .map(this::toSnapshot)
                .collect(ImmutableList.toImmutableList());
    }

    public Optional<ClientSnapshot> snapshot(
            final String id) {
        return Optional.ofNullable(clients_.get(id)).map(this::toSnapshot);
    }

    /**
     * The packets a client sent that weren't relayed, newest first; empty for an unknown client.
     */
    public List<Refused> refused(
            final String id) {
        final Client client = clients_.get(id);
        return client != null ? ImmutableList.copyOf(client.refused_) : ImmutableList.of();
    }

    /**
     * Every device's traffic together, as rates: now and the 24-hour peak.
     */
    public ThroughputMeter.Snapshot throughput() {
        return throughput_.snapshot(scheduler_.now());
    }

    /**
     * Every device's traffic together, each second of the last minute.
     */
    public ThroughputMeter.Live liveThroughput() {
        return throughput_.live(scheduler_.now());
    }

    /**
     * Failed authentications with identities that are not configured clients, since startup.
     */
    public long getUnknownAuthFailures() {
        return unknownAuthFailures_;
    }

    /**
     * The newest {@code limit} events of every client, and of unknown identities, newest first.
     */
    public List<Event> recentEvents(
            final int limit) {
        final List<Event> all = Lists.newArrayList(unknown_);
        clients_.values().forEach(client -> all.addAll(client.events_));
        return all.stream()
                .sorted(Comparator.comparing(Event::time).reversed())
                .limit(limit)
                .collect(ImmutableList.toImmutableList());
    }

    private ClientSnapshot toSnapshot(
            final Client client) {
        final long now = scheduler_.now();
        return new ClientSnapshot(client.id_, client.bytesReceived_, client.bytesSent_, client.packetsReceived_,
                client.packetsSent_, client.connections_, client.authFailures_,
                ImmutableList.copyOf(client.events_).reverse(), client.traffic_.snapshot(now),
                client.latency_.snapshot(now), client.internetLatency_.snapshot(now), client.segments_.snapshot(now),
                client.connectionsOpened_.snapshot(now), client.connectionsOpen_.snapshot(now),
                client.mix_.snapshot(now));
    }

    private void log(
            final Deque<Event> events,
            final String client,
            final Kind kind,
            final InetSocketAddress peer,
            final String detail) {
        if (events.size() == MAX_EVENTS) {
            events.removeFirst();
        }
        events.addLast(new Event(Instant.ofEpochMilli(wallClock_.getAsLong()), client, kind, address(peer), detail));
    }

    private static String address(
            final InetSocketAddress address) {
        if (address == null) {
            return "-";
        }
        final String host = address.getAddress() != null
                ? address.getAddress().getHostAddress() : address.getHostString();
        return host + ":" + address.getPort();
    }

}
