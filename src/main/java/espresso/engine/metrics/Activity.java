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
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import espresso.engine.ike.sa.IkeResponder;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.loop.Scheduler;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import espresso.util.Logs;

import javax.annotation.Nullable;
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

import static com.google.common.base.Preconditions.checkNotNull;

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
    private final Map<String, ClientActivity> clients_;
    private final ThroughputMeter throughput_;
    private final Deque<Event> unknown_;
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
     * <p>{@code time}: when it happened. {@code client}: the client identity, made safe to display
     * if it is not a configured one. {@code kind}: what happened. {@code peer}: the client's
     * address, as {@code host:port}. {@code detail}: more about it, e.g. the virtual IP; may be
     * empty.
     */
    public record Event(
            Instant time,
            String client,
            Kind kind,
            String peer,
            String detail) {

        public Event {
            checkNotNull(time, "Time cannot be null.");
            checkNotNull(client, "Client cannot be null.");
            checkNotNull(kind, "Kind cannot be null.");
            checkNotNull(peer, "Peer cannot be null.");
            checkNotNull(detail, "Detail cannot be null.");
        }

    }

    /**
     * Packets of one kind that a client sent and Espresso didn't relay: the same protocol,
     * destination, port and reason.
     *
     * <p>{@code refusal}: the newest one. {@code first}: when the first was refused. {@code last}:
     * when the newest was. {@code count}: how many.
     */
    public record Refused(
            NetStack.Refusal refusal,
            Instant first,
            Instant last,
            long count) {

        public Refused {
            checkNotNull(refusal, "Refusal cannot be null.");
            checkNotNull(first, "First cannot be null.");
            checkNotNull(last, "Last cannot be null.");
        }

        /* package */ boolean sameAs(
                final NetStack.Refusal other) {
            return refusal.destination() == other.destination() && refusal.port() == other.port()
                    && refusal.protocol().equals(other.protocol()) && refusal.reason().equals(other.reason());
        }

    }

    /**
     * One client's activity, copied out of the event loop.
     *
     * <p>{@code id}: the client identity. {@code bytesReceived}: inner bytes received from the
     * client since startup. {@code bytesSent}: inner bytes sent to the client since startup.
     * {@code packetsReceived}: packets received from the client since startup. {@code packetsSent}:
     * packets sent to the client since startup. {@code connections}: successful connections since
     * startup. {@code authFailures}: failed authentications with this identity since startup.
     * {@code events}: the log, newest first. {@code traffic}: the last 24 hours of traffic.
     * {@code latency}: the last 24 hours of round-trip times to the device.
     * {@code internetLatency}: the last 24 hours of round-trip times from this server to the
     * internet, timed by the TCP connects made for the device. {@code segments}: the last 24 hours
     * of TCP data segments sent to the device: series {@link #SEGMENTS} and {@link #RETRANSMITTED}.
     * {@code connectionsOpened}: the last 24 hours of TCP connections the device opened.
     * {@code connectionsOpen}: the last 24 hours of the device's open TCP connections. {@code mix}:
     * the last 24 hours of the device's traffic, both ways, by {@link Protocol} (its ordinal is the
     * series). {@code roaming}: the last 24 hours of network switches and new logins, the series of
     * {@link RoamingHistory}.
     */
    public record ClientSnapshot(
            String id,
            long bytesReceived,
            long bytesSent,
            long packetsReceived,
            long packetsSent,
            long connections,
            long authFailures,
            @Nullable List<Event> events,
            @Nullable TrafficHistory.Snapshot traffic,
            @Nullable LatencyHistory.Snapshot latency,
            @Nullable LatencyHistory.Snapshot internetLatency,
            @Nullable CounterHistory.Snapshot segments,
            @Nullable CounterHistory.Snapshot connectionsOpened,
            @Nullable GaugeHistory.Snapshot connectionsOpen,
            @Nullable CounterHistory.Snapshot mix,
            @Nullable CounterHistory.Snapshot roaming) {

        public ClientSnapshot {
            checkNotNull(id, "ID cannot be null.");
        }

    }

    /**
     * Everything kept here, for saving across a restart and {@link #restore} after it.
     *
     * <p>{@code clients}: each configured client's activity, as {@link #snapshot()} gives it.
     * {@code refused}: each client's refused packets, newest first, by client identity.
     * {@code unknown}: the log of identities that aren't configured, oldest first.
     * {@code unknownAuthFailures}: failed authentications with those identities. {@code peaks}: the
     * last 24 hours' peak rates, every client together.
     */
    public record Saved(
            @Nullable List<ClientSnapshot> clients,
            @Nullable Map<String, List<Refused>> refused,
            @Nullable List<Event> unknown,
            long unknownAuthFailures,
            @Nullable ThroughputMeter.Peaks peaks) {

    }

    public Activity(
            final Collection<String> clientIds,
            final Scheduler scheduler,
            final LongSupplier wallClock) {
        unknown_ = new ArrayDeque<>(MAX_EVENTS);

        scheduler_ = scheduler;
        wallClock_ = wallClock;
        final long now = scheduler.now();
        throughput_ = new ThroughputMeter(now);
        final ImmutableMap.Builder<String, ClientActivity> clients = ImmutableMap.builder();
        clientIds.forEach(id -> clients.put(id, new ClientActivity(id, now, scheduler, wallClock)));

        clients_ = clients.buildKeepingLast();
    }

    // Traffic, on the packet path: one map lookup and a few additions.

    public void received(
            final String identity,
            final int bytes,
            final Protocol protocol) {
        final ClientActivity client = identity != null ? clients_.get(identity) : null;
        if (client != null) {
            final long now = scheduler_.now();
            client.received(now, bytes, protocol);
            throughput_.add(now, 0L, bytes);
        }
    }

    public void sent(
            final String identity,
            final int bytes,
            final Protocol protocol) {
        final ClientActivity client = identity != null ? clients_.get(identity) : null;
        if (client != null) {
            final long now = scheduler_.now();
            client.sent(now, bytes, protocol);
            throughput_.add(now, bytes, 0L);
        }
    }

    /**
     * What a client's TCP flows measure goes here: round trips, retransmissions, connections.
     *
     * <p>{@code identity}: the client's identity; null or not a configured client for none.
     */
    public NetStack.Meter meter(
            final String identity) {
        final ClientActivity client = identity != null ? clients_.get(identity) : null;
        return client != null ? client : NetStack.Meter.NONE;
    }

    // IkeResponder.Listener

    @Override
    public void connected(
            final IkeSa sa) {
        final ClientActivity client = clients_.get(sa.getIdentity());
        if (client != null) {
            client.connected();
            final String address = sa.getVirtualIp() != 0 ? "virtual IP " + Ipv4.format(sa.getVirtualIp()) : "";
            log(client.getEvents(), client.getId(), Kind.CONNECTED, sa.getPeer(),
                    address + (sa.isPpk() ? ", post-quantum PPK" : ""));
        }
    }

    @Override
    public void authenticationFailed(
            final String identity,
            final InetSocketAddress peer) {
        final ClientActivity client = clients_.get(identity);
        if (client != null) {
            // Logged even while it is disabled: a wrong key is usually someone else, not the device's
            // own retries (those are refused before they get here), and worth seeing.
            client.authenticationFailed();
            log(client.getEvents(), client.getId(), Kind.AUTH_FAILED, peer, "wrong key");
        } else {
            unknownAuthFailures_++;
            log(unknown_, Logs.safe(identity), Kind.AUTH_FAILED, peer, "unknown identity");
        }
    }

    @Override
    public void closed(
            final IkeSa sa,
            final IkeResponder.Closed reason) {
        final ClientActivity client = clients_.get(sa.getIdentity());
        if (client != null) {
            final Kind kind = switch (reason) {
                case DISCONNECTED -> Kind.DISCONNECTED;
                case TIMED_OUT -> Kind.TIMED_OUT;
                case REPLACED -> Kind.REPLACED;
                // Its DISABLED event says so (see disabled).
                case DISABLED -> null;
            };
            if (kind == Kind.REPLACED) {
                final long silent = scheduler_.now() - sa.getLastSeen();
                client.replaced(silent);
                log(client.getEvents(), client.getId(), kind, sa.getPeer(), EventLog.silence(silent));
            } else if (kind != null) {
                log(client.getEvents(), client.getId(), kind, sa.getPeer(), "");
            }
        }
    }

    /**
     * A client was disabled from its page: one DISABLED event. Its own tries to connect while it
     * is disabled are refused before they reach here, so they log nothing; failed logins with its
     * identity (a wrong key) are logged as ever.
     *
     * <p>{@code disconnected}: how many of its IKE SAs disabling it closed.
     */
    public void disabled(
            final String identity,
            final int disconnected) {
        final ClientActivity client = clients_.get(identity);
        if (client != null) {
            log(client.getEvents(), client.getId(), Kind.DISABLED, null, disconnected > 0 ? "disconnected" : "");
        }
    }

    /**
     * A client was enabled again from its page.
     */
    public void enabled(
            final String identity) {
        final ClientActivity client = clients_.get(identity);
        if (client != null) {
            log(client.getEvents(), client.getId(), Kind.ENABLED, null, "");
        }
    }

    @Override
    public void moved(
            final IkeSa sa,
            final InetSocketAddress from) {
        final ClientActivity client = clients_.get(sa.getIdentity());
        if (client != null) {
            client.moved(from, sa.getPeer());
            log(client.getEvents(), client.getId(), Kind.MOVED, sa.getPeer(), "from " + EventLog.address(from));
        }
    }

    // Saving and restoring, across a restart

    public Saved save() {
        final ImmutableMap.Builder<String, List<Refused>> refused = ImmutableMap.builder();
        clients_.values().forEach(client -> refused.put(client.getId(), client.getRefused()));

        return new Saved(snapshot(), refused.build(), ImmutableList.copyOf(unknown_), unknownAuthFailures_,
                throughput_.peaks(scheduler_.now()));
    }

    /**
     * Puts back what {@link #save} gave, {@code elapsedMinutes} ago by the wall clock: totals,
     * logs and refusals as they were, the 24-hour histories moved on by that much. Clients no
     * longer configured are left out; none has connections open, since a restart closes them.
     *
     * <p>Returns how many clients were put back.
     */
    public int restore(
            final Saved saved,
            final long elapsedMinutes) {
        final long now = scheduler_.now();
        int restored = 0;
        for (final ClientSnapshot snapshot : orEmpty(saved.clients())) {
            final ClientActivity client = clients_.get(snapshot.id());
            if (client == null) {
                continue;
            }

            final List<Refused> refused = saved.refused() != null ? saved.refused().get(snapshot.id()) : null;
            client.restore(snapshot, refused, now, elapsedMinutes);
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
        final ClientActivity client = clients_.get(id);
        return client != null ? client.getRefused() : ImmutableList.of();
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
        clients_.values().forEach(client -> all.addAll(client.getEvents()));

        return all.stream()
                .sorted(Comparator.comparing(Event::time).reversed())
                .limit(limit)
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * {@code values}, or empty for null: what was saved may lack any of its parts.
     */
    /* package */ static <T> List<T> orEmpty(
            final List<T> values) {
        return values != null ? values : ImmutableList.of();
    }

    private ClientSnapshot toSnapshot(
            final ClientActivity client) {
        return client.snapshot(scheduler_.now());
    }

    private void log(
            final Deque<Event> events,
            final String client,
            final Kind kind,
            final InetSocketAddress peer,
            final String detail) {
        EventLog.add(events, wallClock_.getAsLong(), client, kind, peer, detail);
    }

}
