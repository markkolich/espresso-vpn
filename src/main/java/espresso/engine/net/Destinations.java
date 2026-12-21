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

package espresso.engine.net;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Maps;

import javax.annotation.Nullable;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntFunction;
import java.util.stream.Collectors;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * Where the packets clients send a {@link NetStack} may go, and what their destinations are
 * called. The gateway (the first address of the pool) serves DNS, the admin API and the
 * forwards; destinations on loopback, link-local, in the client pool, multicast and other
 * reserved ranges are refused; anything else goes to the internet. Each forward's use is counted
 * here. Confined to the event loop.
 */
final class Destinations {

    /* package */ static final int DNS_PORT = 53;
    private static final int HTTP_PORT = 80;

    private static final Blocked[] BLOCKED = {
        new Blocked(Cidr.parse("0.0.0.0/8"), "\"this network\" (0.0.0.0/8), which isn't routable"),
        new Blocked(Cidr.parse("127.0.0.0/8"), "loopback"),
        // Link-local, which includes cloud metadata services (169.254.169.254): a VPN client must
        // not be able to read the host's credentials.
        new Blocked(Cidr.parse("169.254.0.0/16"), "link-local"),
        new Blocked(Cidr.parse("224.0.0.0/4"), "multicast, which isn't relayed"),
        new Blocked(Cidr.parse("240.0.0.0/4"), "reserved (240.0.0.0/4)"),
    };

    /**
     * Destinations on a local network, home or carrier: a connect to them says nothing about the
     * internet, and their sub-millisecond round trips would hide every real one.
     */
    private static final Cidr[] LOCAL = {
        Cidr.parse("10.0.0.0/8"),
        Cidr.parse("100.64.0.0/10"),
        Cidr.parse("172.16.0.0/12"),
        Cidr.parse("192.168.0.0/16"),
    };

    private final NetStack.Settings settings_;
    private final int gateway_;
    private final IntFunction<String> identities_;
    private final Hostnames hostnames_;
    private final Map<Integer, NetStack.Forward> forwards_;
    private final Map<Integer, Integer> forwardIndex_;
    private final long[] forwardOpened_;
    private final long[] forwardRefused_;

    /* package */ Destinations(
            final NetStack.Settings settings,
            final IntFunction<String> identities,
            final Hostnames hostnames) {
        settings_ = settings;
        identities_ = identities;
        hostnames_ = hostnames;
        gateway_ = settings.pool().network() + 1;
        final ImmutableMap.Builder<Integer, NetStack.Forward> forwards = ImmutableMap.builder();
        settings.forwards().forEach(forward -> forwards.put(forward.port(), forward));
        forwards_ = forwards.buildOrThrow();
        forwardOpened_ = new long[forwards_.size()];
        forwardRefused_ = new long[forwards_.size()];
        forwardIndex_ = Maps.newHashMap();
        settings.forwards().forEach(forward -> forwardIndex_.put(forward.port(), forwardIndex_.size()));
    }

    /**
     * The gateway's address: the first address of the pool.
     */
    /* package */ int getGateway() {
        return gateway_;
    }

    /**
     * Each forward's use, in the order configured. Loop confined.
     */
    /* package */ List<NetStack.ForwardStats> forwardStats(
            final Set<FlowKey> tcpFlows) {
        return settings_.forwards().stream()
                .map(forward -> {
                    final int index = forwardIndex_.get(forward.port());
                    final int open = (int) tcpFlows.stream()
                            .filter(key -> key.remoteIp() == gateway_ && key.remotePort() == forward.port())
                            .count();
                    return new NetStack.ForwardStats(forward, open, forwardOpened_[index], forwardRefused_[index]);
                })
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * Whether a connect to {@code address} measures a round trip to the internet: not the
     * gateway, whose DNS and admin API are on this host, and not a local network.
     */
    /* package */ boolean isInternet(
            final int address) {
        if (address == gateway_) {
            return false;
        }

        for (final Cidr local : LOCAL) {
            if (local.contains(address)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The name a flow's destination goes by: this server's own services, or what the client's
     * DNS said; null if unknown.
     */
    @Nullable
    /* package */ String nameOf(
            final FlowKey key) {
        if (key.remoteIp() == gateway_) {
            if (key.remotePort() == HTTP_PORT) {
                return "Espresso admin";
            }

            if (key.remotePort() == DNS_PORT) {
                return "Espresso DNS";
            }

            final NetStack.Forward forward = forwards_.get(key.remotePort());
            if (forward == null) {
                return null;
            }

            final InetSocketAddress target = forward.target();
            return forward.name() != null ? forward.name()
                    : "forwarded to " + target.getAddress().getHostAddress() + ":" + target.getPort();
        }

        return hostnames_.lookup(key.clientIp(), key.remoteIp());
    }

    /**
     * Where a client's packet to {@code address:port} really goes, or null to refuse it.
     */
    @Nullable
    /* package */ InetSocketAddress upstreamFor(
            final int clientIp,
            final int address,
            final int port,
            final boolean tcp) {
        if (address == gateway_) {
            if (port == DNS_PORT) {
                return settings_.dnsUpstream();
            }

            // The admin API, which listens on this host's loopback: reachable through the tunnel
            // only by this one mapping, over TCP, never as a destination of its own.
            if (tcp && port == HTTP_PORT) {
                return settings_.admin() != null ? settings_.admin().get() : null;
            }

            // A forward: a fixed destination from the configuration, for the devices it allows.
            final NetStack.Forward forward = tcp ? forwards_.get(port) : null;
            return forward != null && forward.allows(identities_.apply(clientIp)) ? forward.target() : null;
        }

        if (settings_.pool().contains(address) || address == -1) {
            return null;
        }

        for (final Blocked blocked : BLOCKED) {
            if (blocked.range().contains(address)) {
                return null;
            }
        }

        return new InetSocketAddress(Ipv4.toInetAddress(address), port);
    }

    /**
     * Why {@link #upstreamFor} has no upstream for a destination.
     */
    /* package */ String refusalReason(
            final int address,
            final int port,
            final boolean tcp) {
        if (address == gateway_) {
            if (port == HTTP_PORT) {
                return tcp ? "the admin API isn't reachable over the tunnel" : "the admin API is TCP only";
            }

            if (tcp && forwards_.containsKey(port)) {
                return "the gateway's port " + port + " isn't forwarded for this device";
            }

            return forwards_.isEmpty() ? "the gateway only serves DNS (53) and the admin API (80)"
                    : "the gateway only serves DNS (53), the admin API (80) and its forwards (TCP "
                    + forwards_.keySet().stream().sorted().map(String::valueOf).collect(Collectors.joining(", "))
                    + ")";
        }

        if (address == -1) {
            return "broadcast, which isn't relayed";
        }

        if (settings_.pool().contains(address)) {
            return "another VPN address";
        }

        for (final Blocked blocked : BLOCKED) {
            if (blocked.range().contains(address)) {
                return blocked.reason();
            }
        }

        return "not relayed";
    }

    /* package */ void countForwardOpened(
            final int address,
            final int port) {
        final Integer index = address == gateway_ ? forwardIndex_.get(port) : null;
        if (index != null) {
            forwardOpened_[index]++;
        }
    }

    /* package */ void countForwardRefused(
            final int address,
            final int port) {
        final Integer index = address == gateway_ ? forwardIndex_.get(port) : null;
        if (index != null) {
            forwardRefused_[index]++;
        }
    }

    /**
     * A destination range never relayed, and why, as the device page says it.
     */
    private record Blocked(
            Cidr range,
            String reason) {

        private Blocked {
            checkNotNull(range, "Range cannot be null.");
            checkNotNull(reason, "Reason cannot be null.");
        }

    }

}
