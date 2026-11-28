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
import espresso.util.Logs;

import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * What each configured client has done since startup: traffic totals and history, round-trip
 * times, and a log of its connections and failed authentications. Everything is in memory and bounded, and is lost,
 * deliberately, when the server restarts.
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
        AUTH_FAILED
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
            LatencyHistory.Snapshot latency) {

    }

    /**
     * Per-client state; the totals are kept here because Child SAs (and their counters) come
     * and go with every rekey and reconnection.
     */
    private static final class Client {

        private final String id_;
        private final TrafficHistory traffic_;
        private final LatencyHistory latency_;
        private final Deque<Event> events_ = new ArrayDeque<>(MAX_EVENTS);
        private long bytesReceived_;
        private long bytesSent_;
        private long packetsReceived_;
        private long packetsSent_;
        private long connections_;
        private long authFailures_;

        private Client(
                final String id,
                final long now) {
            id_ = id;
            traffic_ = new TrafficHistory(now);
            latency_ = new LatencyHistory(now);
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
            final int bytes) {
        final Client client = identity != null ? clients_.get(identity) : null;
        if (client != null) {
            final long now = scheduler_.now();
            client.bytesReceived_ += bytes;
            client.packetsReceived_++;
            client.traffic_.add(now, bytes, 0L);
            throughput_.add(now, 0L, bytes);
        }
    }

    public void sent(
            final String identity,
            final int bytes) {
        final Client client = identity != null ? clients_.get(identity) : null;
        if (client != null) {
            final long now = scheduler_.now();
            client.bytesSent_ += bytes;
            client.packetsSent_++;
            client.traffic_.add(now, 0L, bytes);
            throughput_.add(now, bytes, 0L);
        }
    }

    /**
     * A TCP round trip to the client, measured by the network stack: about one per round trip
     * per busy flow.
     */
    public void roundTrip(
            final String identity,
            final long micros) {
        final Client client = identity != null ? clients_.get(identity) : null;
        if (client != null) {
            client.latency_.add(scheduler_.now(), micros);
        }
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
            };
            log(client.events_, client.id_, kind, sa.getPeer(), "");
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
     * Every device's traffic together, as rates: now and the 24-hour peak.
     */
    public ThroughputMeter.Snapshot throughput() {
        return throughput_.snapshot(scheduler_.now());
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
        return new ClientSnapshot(client.id_, client.bytesReceived_, client.bytesSent_, client.packetsReceived_,
                client.packetsSent_, client.connections_, client.authFailures_,
                ImmutableList.copyOf(client.events_).reverse(), client.traffic_.snapshot(scheduler_.now()),
                client.latency_.snapshot(scheduler_.now()));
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
