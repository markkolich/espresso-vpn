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

package espresso.components.network;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import com.google.common.collect.Sets;
import com.google.common.net.HostAndPort;
import com.typesafe.config.Config;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.config.EspressoConfig;
import espresso.engine.net.Cidr;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import espresso.exceptions.EspressoException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nullable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Reads {@code espresso.network}, resolving {@code dns = "system"} to the first IPv4
 * nameserver in {@code /etc/resolv.conf}.
 */
@Component
public final class EspressoNetworkConfig implements NetworkConfig {

    private static final Logger LOG = LoggerFactory.getLogger(EspressoNetworkConfig.class);

    private static final String SYSTEM_DNS = "system";
    private static final Path RESOLV_CONF = Path.of("/etc/resolv.conf");
    private static final String FALLBACK_DNS = "1.1.1.1";
    private static final int DNS_PORT = 53;

    /**
     * ESP over UDP over IPv4 adds up to about 73 bytes; 1360 leaves room on a 1500 byte path
     * and on the smaller tunnel MTU iOS uses.
     */
    private static final int MAX_MSS = 1460;
    private static final int MIN_MSS = 536;

    /**
     * Each route becomes a traffic selector, and a TS payload holds at most 255.
     */
    private static final int MAX_ROUTES = 32;
    private static final int MAX_THREADS = 64;

    /**
     * The smallest buffer budget: under one round of reads and a few segments, TCP would crawl.
     */
    private static final long MIN_BUFFERED_BYTES = 64L * 1024L;

    private static final int MAX_PORT = 0xFFFF;
    private static final int HTTP_PORT = 80;
    private static final String FORWARD_PORT = "port";
    private static final String FORWARD_TO = "to";
    private static final String FORWARD_CLIENTS = "clients";
    private static final String FORWARD_NAME = "name";
    private static final String FORWARD_PATH = "path";
    private static final String FORWARD_HTTPS = "https";

    /**
     * Where a forward may go: this host's loopback, or a private network (RFC 1918).
     */
    private static final List<Cidr> FORWARD_TARGETS = ImmutableList.of(Cidr.parse("127.0.0.0/8"),
            Cidr.parse("10.0.0.0/8"), Cidr.parse("172.16.0.0/12"), Cidr.parse("192.168.0.0/16"));

    private final Cidr pool_;
    private final InetSocketAddress dnsUpstream_;
    private final int tcpMss_;
    private final int maxFlowsPerClient_;
    private final int maxTcpFlows_;
    private final double maxTcpFlowsShare_;
    private final Duration connectTimeout_;
    private final Duration tcpIdleTimeout_;
    private final Duration udpIdleTimeout_;
    private final Duration dnsIdleTimeout_;
    private final long maxBufferedBytes_;
    private final long maxBufferedBytesPerDevice_;
    private final boolean dnsClientSubnet_;
    private final List<Cidr> routes_;
    private final boolean adminEnabled_;
    private final List<NetStack.Forward> forwards_;
    private final int threads_;
    private final boolean nativeTransport_;

    @Injectable
    public EspressoNetworkConfig(
            final EspressoConfig espressoConfig) {
        final Config config = espressoConfig.getEspressoConfig().getConfig(NETWORK_CONFIG_PATH);
        try {
            pool_ = Cidr.parse(config.getString(POOL_PROP));
        } catch (final IllegalArgumentException e) {
            throw new EspressoException("'espresso.network.pool' is not a valid IPv4 CIDR", e);
        }

        if (pool_.prefixLength() > 29) {
            throw new EspressoException("'espresso.network.pool' must be a /29 or larger: " + pool_);
        }

        dnsUpstream_ = resolveDns(config.getString(DNS_PROP));
        tcpMss_ = config.getInt(TCP_MSS_PROP);
        if (tcpMss_ < MIN_MSS || tcpMss_ > MAX_MSS) {
            throw new EspressoException("'espresso.network.tcp-mss' must be between " + MIN_MSS + " and "
                    + MAX_MSS);
        }

        maxFlowsPerClient_ = config.getInt(MAX_FLOWS_PER_CLIENT_PROP);
        maxTcpFlows_ = config.getInt(MAX_TCP_FLOWS_PROP);
        if (maxFlowsPerClient_ < 1 || maxTcpFlows_ < 1) {
            throw new EspressoException("'espresso.network.max-flows-per-client' and 'max-tcp-flows' must be at least"
                    + " 1");
        }

        maxTcpFlowsShare_ = config.getDouble(MAX_TCP_FLOWS_SHARE_PROP);
        checkTcpFlowsShare(maxTcpFlowsShare_);

        connectTimeout_ = config.getDuration(CONNECT_TIMEOUT_PROP);
        tcpIdleTimeout_ = config.getDuration(TCP_IDLE_TIMEOUT_PROP);
        udpIdleTimeout_ = config.getDuration(UDP_IDLE_TIMEOUT_PROP);
        dnsIdleTimeout_ = config.getDuration(DNS_IDLE_TIMEOUT_PROP);
        maxBufferedBytes_ = config.getBytes(MAX_BUFFERED_BYTES_PROP);
        maxBufferedBytesPerDevice_ = config.getBytes(MAX_BUFFERED_BYTES_PER_DEVICE_PROP);
        checkBufferedBytes(maxBufferedBytes_, maxBufferedBytesPerDevice_);
        dnsClientSubnet_ = config.getBoolean(DNS_CLIENT_SUBNET_PROP);
        routes_ = parseRoutes(config.getStringList(ROUTES_PROP));
        adminEnabled_ = config.getBoolean(ADMIN_ENABLED_PROP);
        forwards_ = parseForwards(config.getConfigList(FORWARDS_PROP), pool_);
        threads_ = config.getInt(THREADS_PROP);
        if (threads_ < 1 || threads_ > MAX_THREADS) {
            throw new EspressoException("'espresso.network.threads' must be between 1 and " + MAX_THREADS + ": "
                    + threads_);
        }

        nativeTransport_ = parseTransport(config.getString(TRANSPORT_PROP));
        final int processors = Runtime.getRuntime().availableProcessors();
        if (threads_ > processors) {
            LOG.warn("'espresso.network.threads' is {}, but this machine has {} CPUs; more threads than CPUs "
                    + "only adds overhead", threads_, processors);
        }
    }

    /**
     * Parses {@code espresso.network.forwards}: each a gateway port (not 53 or 80, each once) and
     * a destination, an IPv4 {@code address:port} on loopback or a private network outside the
     * client pool (never the internet, link-local, multicast or another device on the VPN), with
     * optionally the devices it's for, a name and a path for the pages, and whether the pages link
     * to it over HTTPS.
     */
    /* package */ static List<NetStack.Forward> parseForwards(
            final List<? extends Config> forwards,
            final Cidr pool) {
        final ImmutableList.Builder<NetStack.Forward> parsed = ImmutableList.builder();
        final Set<Integer> ports = Sets.newHashSet();
        for (final Config forward : forwards) {
            final String where = "'espresso.network.forwards' entry " + (ports.size() + 1);
            if (!forward.hasPath(FORWARD_PORT) || !forward.hasPath(FORWARD_TO)) {
                throw new EspressoException(where + " needs a port and a to");
            }

            final int port = forward.getInt(FORWARD_PORT);
            if (port < 1 || port > MAX_PORT || port == DNS_PORT || port == HTTP_PORT) {
                throw new EspressoException(where + ": port " + port + " isn't one the gateway can forward (1-65535,"
                        + " not 53 or 80)");
            }

            if (!ports.add(port)) {
                throw new EspressoException(where + ": port " + port + " is forwarded twice");
            }

            final Set<String> clients = forward.hasPath(FORWARD_CLIENTS)
                    ? ImmutableSet.copyOf(forward.getStringList(FORWARD_CLIENTS)) : ImmutableSet.of();
            parsed.add(new NetStack.Forward(port, forwardTarget(where, forward.getString(FORWARD_TO), pool), clients,
                    forward.hasPath(FORWARD_NAME) ? forward.getString(FORWARD_NAME) : null,
                    forwardPath(where, forward), forward.hasPath(FORWARD_HTTPS) && forward.getBoolean(FORWARD_HTTPS)));
        }

        return parsed.build();
    }

    /**
     * Parses {@code espresso.network.routes}: one to {@link #MAX_ROUTES} IPv4 networks.
     */
    /* package */ static List<Cidr> parseRoutes(
            final List<String> values) {
        if (values.isEmpty() || values.size() > MAX_ROUTES) {
            throw new EspressoException("'espresso.network.routes' must list 1 to " + MAX_ROUTES
                    + " networks, e.g. [\"0.0.0.0/0\"] for everything");
        }

        final ImmutableList.Builder<Cidr> routes = ImmutableList.builder();
        for (final String value : values) {
            try {
                routes.add(Cidr.parse(value.trim()));
            } catch (final IllegalArgumentException e) {
                throw new EspressoException("'espresso.network.routes' has an invalid IPv4 CIDR: " + value, e);
            }
        }

        return routes.build();
    }

    @Override
    public Cidr getPool() {
        return pool_;
    }

    @Override
    public List<NetStack.Forward> getForwards() {
        return forwards_;
    }

    @Override
    public List<Cidr> getRoutes() {
        return routes_;
    }

    @Override
    public boolean isAdminEnabled() {
        return adminEnabled_;
    }

    @Override
    public int getThreads() {
        return threads_;
    }

    @Override
    public boolean isNativeTransport() {
        return nativeTransport_;
    }

    /**
     * Parses {@code espresso.network.transport}: "auto" (epoll where available) or "nio".
     */
    /* package */ static boolean parseTransport(
            final String transport) {
        return switch (transport.trim().toLowerCase(Locale.ROOT)) {
            case "auto" -> true;
            case "nio" -> false;
            default -> throw new EspressoException("'espresso.network.transport' must be \"auto\" or \"nio\": "
                    + transport);
        };
    }

    @Override
    public InetSocketAddress getDnsUpstream() {
        return dnsUpstream_;
    }

    @Override
    public int getTcpMss() {
        return tcpMss_;
    }

    @Override
    public int getMaxFlowsPerClient() {
        return maxFlowsPerClient_;
    }

    @Override
    public int getMaxTcpFlows() {
        return maxTcpFlows_;
    }

    @Override
    public double getMaxTcpFlowsShare() {
        return maxTcpFlowsShare_;
    }

    @Override
    public Duration getConnectTimeout() {
        return connectTimeout_;
    }

    @Override
    public Duration getTcpIdleTimeout() {
        return tcpIdleTimeout_;
    }

    @Override
    public Duration getUdpIdleTimeout() {
        return udpIdleTimeout_;
    }

    @Override
    public Duration getDnsIdleTimeout() {
        return dnsIdleTimeout_;
    }

    /**
     * Refuses a share of the TCP flows that would let a device open none, or more than there are.
     */
    /* package */ static void checkTcpFlowsShare(
            final double share) {
        // Written so that NaN is refused too.
        if (!(share > 0.0 && share <= 1.0)) {
            throw new EspressoException("'espresso.network.max-tcp-flows-share' must be more than 0 and at most 1: "
                    + share);
        }
    }

    /**
     * Refuses buffer budgets too small for TCP to work with.
     */
    /* package */ static void checkBufferedBytes(
            final long total,
            final long perDevice) {
        if (total < MIN_BUFFERED_BYTES || perDevice < MIN_BUFFERED_BYTES) {
            throw new EspressoException("'espresso.network.max-buffered-bytes' and "
                    + "'espresso.network.max-buffered-bytes-per-device' must each be at least 64k");
        }
    }

    @Override
    public long getMaxBufferedBytes() {
        return maxBufferedBytes_;
    }

    @Override
    public long getMaxBufferedBytesPerDevice() {
        return maxBufferedBytesPerDevice_;
    }

    @Override
    public boolean isDnsClientSubnet() {
        return dnsClientSubnet_;
    }

    private static InetSocketAddress forwardTarget(
            final String where,
            final String to,
            final Cidr pool) {
        final HostAndPort hostAndPort;
        final int address;
        try {
            hostAndPort = HostAndPort.fromString(to.trim());
            address = Ipv4.parse(hostAndPort.getHost());
        } catch (final IllegalArgumentException e) {
            throw new EspressoException(where + ": '" + to + "' isn't an IPv4 address and port", e);
        }

        if (!hostAndPort.hasPort()) {
            throw new EspressoException(where + ": '" + to + "' has no port");
        }

        final boolean allowed = FORWARD_TARGETS.stream().anyMatch(range -> range.contains(address))
                && !pool.contains(address);
        if (!allowed) {
            throw new EspressoException(where + ": " + to + " isn't on loopback or a private network outside the VPN"
                    + " pool, which is all a forward may go to");
        }

        return new InetSocketAddress(Ipv4.toInetAddress(address), hostAndPort.getPort());
    }

    @Nullable
    private static String forwardPath(
            final String where,
            final Config forward) {
        if (!forward.hasPath(FORWARD_PATH)) {
            return null;
        }

        final String path = forward.getString(FORWARD_PATH).trim();
        if (!path.startsWith("/")) {
            throw new EspressoException(where + ": path '" + path + "' must start with /");
        }

        return path;
    }

    private static InetSocketAddress resolveDns(
            final String value) {
        if (!SYSTEM_DNS.equals(value)) {
            final HostAndPort hostAndPort = HostAndPort.fromString(value).withDefaultPort(DNS_PORT);
            return new InetSocketAddress(Ipv4.toInetAddress(Ipv4.parse(hostAndPort.getHost())),
                    hostAndPort.getPort());
        }

        final String nameserver = systemNameserver().orElseGet(() -> {
            LOG.warn("No IPv4 nameserver in {}; forwarding DNS to {}", RESOLV_CONF, FALLBACK_DNS);
            return FALLBACK_DNS;
        });
        return new InetSocketAddress(Ipv4.toInetAddress(Ipv4.parse(nameserver)), DNS_PORT);
    }

    private static Optional<String> systemNameserver() {
        try {
            final List<String> lines = Files.readAllLines(RESOLV_CONF, StandardCharsets.UTF_8);
            return lines.stream()
                    .map(String::trim)
                    .filter(line -> line.startsWith("nameserver"))
                    .map(line -> line.substring("nameserver".length()).trim())
                    .filter(address -> address.matches("\\d{1,3}(\\.\\d{1,3}){3}"))
                    .findFirst();
        } catch (final IOException e) {
            return Optional.empty();
        }
    }

}
