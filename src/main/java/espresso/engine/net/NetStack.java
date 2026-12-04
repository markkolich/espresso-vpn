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

package espresso.engine.net;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Maps;
import espresso.engine.loop.NettyLoop;
import espresso.engine.loop.Scheduler.Cancellable;
import espresso.util.Logs;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelOption;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.WriteBufferWaterMark;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Consumer;
import java.util.function.IntFunction;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * The userspace network stack: turns the IPv4 packets VPN clients send through the tunnel into
 * ordinary sockets from this server, and the replies back into IPv4 packets. No TUN device,
 * routing table or NAT rules are involved, and it needs no privileges.
 *
 * <ul>
 *   <li><b>TCP</b> flows are terminated here ({@link TcpFlow}) and relayed over a socket.</li>
 *   <li><b>UDP</b> flows each get a socket ({@link UdpFlow}).</li>
 *   <li>The <b>gateway</b> address (the first address of the pool) answers ICMP echo, and
 *   forwards DNS (UDP and TCP port 53) to the configured upstream resolver. With the admin API
 *   enabled for the tunnel, it also relays its TCP port 80 to the admin API.</li>
 * </ul>
 *
 * <p>Destinations on loopback, link-local, in the client pool, multicast and other reserved
 * ranges are refused, so a client cannot reach services bound to the server's localhost (other
 * than the admin API through the gateway), a cloud host's metadata service, or other clients.
 * Confined to the event loop.
 */
public final class NetStack {

    private static final Logger LOG = LoggerFactory.getLogger(NetStack.class);

    private static final int DNS_PORT = 53;
    private static final int HTTP_PORT = 80;
    private static final long MILLIS_PER_SECOND = 1_000L;
    private static final long FLOW_LIMIT_LOG_INTERVAL_MILLIS = 60_000L;
    private static final int ICMP_ECHO_REPLY = 0;
    private static final int ICMP_ECHO_REQUEST = 8;
    private static final int ICMP_HEADER_LENGTH = 8;
    private static final int UDP_HEADER_LENGTH = 8;
    private static final int PROTOCOL_IGMP = 2;
    private static final int PROTOCOL_GRE = 47;
    private static final int PROTOCOL_ESP = 50;
    private static final String TOO_MANY_FLOWS = "too many open flows (network.max-flows-per-client)";
    private static final int MAX_DATAGRAM = 65_535;

    /**
     * How much client data an upstream socket may queue: with window scaling, this is what the
     * client may have in flight on an upload.
     */
    private static final int UPSTREAM_LOW_WATER_MARK = 256 * 1024;
    private static final int UPSTREAM_HIGH_WATER_MARK = 1024 * 1024;

    /**
     * The receive buffer each upstream UDP socket asks for. The OS default (about 208 KB on
     * Linux) overflows when an HTTP/3 download bursts faster than the loop drains it, and every
     * datagram dropped there is loss the QUIC connection has to recover from. This is a cap, not
     * an allocation: the kernel only uses it while datagrams wait. On Linux, {@code
     * net.core.rmem_max} must be at least this to get all of it.
     */
    private static final int UPSTREAM_UDP_RECEIVE_BUFFER = 1024 * 1024;

    private static final long REAP_INTERVAL_MILLIS = 15_000L;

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

    private final NettyLoop loop_;
    private final Settings settings_;
    private final ClientSink sink_;
    private final Meters meters_;
    private final int gateway_;
    private final IntFunction<String> identities_;
    private final Map<Integer, Forward> forwards_;
    private final Map<Integer, Integer> forwardIndex_;
    private final long[] forwardOpened_;
    private final long[] forwardRefused_;
    private final Stats stats_ = new Stats();

    private final Map<FlowKey, TcpFlow> tcp_ = Maps.newHashMap();
    private final Map<FlowKey, UdpFlow> udp_ = Maps.newHashMap();
    // When each device at its flow limit was last logged, and how many it had refused since: a
    // device at the limit can send thousands of refused packets a second.
    private final Map<String, FlowLimitLog> flowLimitLogged_ = Maps.newHashMap();
    private final Hostnames hostnames_ = new Hostnames();

    /**
     * Each device's open flows, and the TCP data held right now across every flow: unacknowledged
     * data for clients plus data accepted from clients that the upstream sockets have not written
     * yet.
     */
    private final BufferBudget budget_;

    private int ipId_;
    private Cancellable reaper_;

    /**
     * Where packets for clients go: into the client's ESP tunnel.
     */
    @FunctionalInterface
    public interface ClientSink {

        void toClient(
                int clientIp,
                byte[] packet);

    }

    /**
     * What one client's TCP flows measure, for its activity. Each flow asks for its client's meter
     * once, when it opens, and keeps it: the per-segment calls need no lookup, and a flow closed
     * after its client's tunnel is gone is still counted against that client.
     */
    public interface Meter {

        /**
         * A meter that counts nothing, for a client nobody keeps activity for.
         */
        Meter NONE = new Meter() {
        };

        /**
         * A round trip to the device.
         *
         * @param micros the time from sending a segment to the client to its ACK, in microseconds
         */
        default void roundTrip(
                final long micros) {
        }

        /**
         * A round trip to the internet: how long an upstream TCP connect took, which is about one
         * round trip from this server to the remote one.
         *
         * @param micros the connect time, in microseconds
         */
        default void internetRoundTrip(
                final long micros) {
        }

        /**
         * Data segments sent to the client.
         *
         * @param segments how many, retransmissions included
         * @param retransmitted how many of those were retransmissions
         */
        default void segments(
                final int segments,
                final int retransmitted) {
        }

        /**
         * A TCP flow opened.
         */
        default void opened() {
        }

        /**
         * A TCP flow closed; every {@link #opened()} is matched by one.
         */
        default void closed() {
        }

        /**
         * A packet from the client that was not relayed.
         */
        default void refused(
                final Refusal refusal) {
        }

    }

    /**
     * A packet from a client that was not relayed, and why: for its device page, since nothing
     * else can see inside the tunnel.
     *
     * @param protocol "TCP", "UDP", "ICMP", "IGMP" and so on, or "IP protocol N"
     * @param destination where it was going
     * @param port its destination port; -1 when it has none (ICMP, other protocols)
     * @param host the destination's name, if the client looked it up in DNS; null otherwise
     * @param reason why, in a few words
     */
    public record Refusal(
            String protocol,
            int destination,
            int port,
            String host,
            String reason) {

    }

    /**
     * Where each client's {@link Meter} comes from.
     */
    @FunctionalInterface
    public interface Meters {

        /**
         * The meter for a client.
         *
         * @param clientIp the client's virtual IP
         * @return its meter, or {@link Meter#NONE}
         */
        Meter forClient(
                int clientIp);

    }

    /**
     * One of a client's open flows, for its live connections view.
     *
     * @param protocol "TCP", "UDP" or "QUIC" (UDP to port 443)
     * @param state "connecting", "open", "closing" (one side has closed) or "closed" (lingering
     *     for a retransmitted FIN); UDP flows are always "open"
     * @param clientPort the client's port
     * @param remoteIp where it goes
     * @param remotePort the port it goes to
     * @param host the server's name, or empty if unknown: from TLS, else from the client's DNS
     * @param hostSource where {@code host} came from: {@link #FROM_TLS}, {@link #FROM_DNS}, or
     *     empty
     * @param bytesFromClient bytes the client sent on it
     * @param bytesToClient bytes sent to the client on it
     * @param lowestRttMicros its lowest round trip to the device, or -1 if none was measured
     * @param connectMicros how long the upstream connect took, a round trip to the server, or -1
     * @param segments data segments sent to the client (TCP)
     * @param retransmitted how many of those were sent again
     * @param ageMillis how long ago it opened
     * @param idleMillis how long since it last carried anything
     */
    public record Connection(
            String protocol,
            String state,
            int clientPort,
            int remoteIp,
            int remotePort,
            String host,
            String hostSource,
            long bytesFromClient,
            long bytesToClient,
            long lowestRttMicros,
            long connectMicros,
            long segments,
            long retransmitted,
            long ageMillis,
            long idleMillis) {

        public static final String FROM_TLS = "tls";
        public static final String FROM_DNS = "dns";

    }

    /**
     * Network stack settings.
     *
     * @param pool the client address pool, whose first host address is the gateway
     * @param dnsUpstream where DNS sent to the gateway is forwarded
     * @param mss the TCP MSS advertised to clients; sized so segments fit the tunnel MTU
     * @param maxFlowsPerClient the most TCP plus UDP flows one device may have open, across all
     *     of its virtual IPs
     * @param connectTimeoutMillis how long an upstream TCP connect may take
     * @param tcpIdleTimeoutMillis how long an established TCP flow may be idle
     * @param udpIdleTimeoutMillis how long a UDP flow may be idle
     * @param dnsIdleTimeoutMillis how long a UDP flow to port 53 may be idle
     * @param maxBufferedBytes the most TCP data held for all clients together, both directions
     * @param maxBufferedBytesPerDevice the most TCP data held for one device, both directions
     * @param dnsClientSubnet whether DNS to the gateway names its device, by VPN address, in an EDNS
     *     Client Subnet option (RFC 7871), so a resolver that reads it can tell devices apart
     * @param admin where the admin API listens, to relay the gateway's port 80 to; null (or
     *     returning null, before it has started) to refuse those connections
     * @param forwards the gateway's other TCP ports, each relayed to a fixed destination
     */
    public record Settings(
            Cidr pool,
            InetSocketAddress dnsUpstream,
            int mss,
            int maxFlowsPerClient,
            int connectTimeoutMillis,
            long tcpIdleTimeoutMillis,
            long udpIdleTimeoutMillis,
            long dnsIdleTimeoutMillis,
            long maxBufferedBytes,
            long maxBufferedBytesPerDevice,
            boolean dnsClientSubnet,
            Supplier<InetSocketAddress> admin,
            List<Forward> forwards) {

    }

    /**
     * One of the gateway's TCP ports, relayed to a fixed destination ({@code
     * espresso.network.forwards}): how a device on the VPN reaches a service that listens on this
     * host's loopback, or on the local network, at {@code gateway:port}. Bytes are relayed as
     * they are, so TLS runs end to end.
     *
     * @param port the gateway's port
     * @param target where its connections go: on loopback or a private network, never chosen by
     *     the client
     * @param clients the devices that may use it, by identity; empty for every device
     * @param name what the pages call it, e.g. "Kona"; null for none
     * @param path a path to link to on the pages, e.g. "/kona/"; null for none
     * @param https whether the pages link to it as https:// (its target speaks TLS), not http://
     */
    public record Forward(
            int port,
            InetSocketAddress target,
            Set<String> clients,
            String name,
            String path,
            boolean https) {

        public boolean allows(
                final String identity) {
            return clients.isEmpty() || identity != null && clients.contains(identity);
        }

    }

    /**
     * A forward's use since startup.
     *
     * @param forward the forward
     * @param open its connections open now
     * @param opened its connections opened since startup
     * @param refused connections to it refused, from devices it isn't for
     */
    public record ForwardStats(
            Forward forward,
            int open,
            long opened,
            long refused) {

    }

    /**
     * Counters, read by the status API from any thread.
     */
    public static final class Stats {

        private final LongAdder packetsFromClients_ = new LongAdder();
        private final LongAdder packetsToClients_ = new LongAdder();
        private final LongAdder refused_ = new LongAdder();
        private final LongAdder tcpFlowsOpened_ = new LongAdder();
        private final LongAdder udpFlowsOpened_ = new LongAdder();
        private volatile int tcpFlows_;
        private volatile int udpFlows_;

        public long getPacketsFromClients() {
            return packetsFromClients_.sum();
        }

        public long getPacketsToClients() {
            return packetsToClients_.sum();
        }

        public long getRefused() {
            return refused_.sum();
        }

        public long getTcpFlowsOpened() {
            return tcpFlowsOpened_.sum();
        }

        public long getUdpFlowsOpened() {
            return udpFlowsOpened_.sum();
        }

        public int getTcpFlows() {
            return tcpFlows_;
        }

        public int getUdpFlows() {
            return udpFlows_;
        }

    }

    public NetStack(
            final NettyLoop loop,
            final Settings settings,
            final ClientSink sink,
            final Meters meters,
            final IntFunction<String> identities) {
        loop_ = loop;
        settings_ = settings;
        sink_ = sink;
        meters_ = meters;
        identities_ = identities;
        gateway_ = settings.pool().network() + 1;
        budget_ = new BufferBudget(settings.maxBufferedBytes(), settings.maxBufferedBytesPerDevice(),
                settings.maxFlowsPerClient());
        final ImmutableMap.Builder<Integer, Forward> forwards = ImmutableMap.builder();
        settings.forwards().forEach(forward -> forwards.put(forward.port(), forward));
        forwards_ = forwards.buildOrThrow();
        forwardOpened_ = new long[forwards_.size()];
        forwardRefused_ = new long[forwards_.size()];
        forwardIndex_ = Maps.newHashMap();
        settings.forwards().forEach(forward -> forwardIndex_.put(forward.port(), forwardIndex_.size()));
    }

    /**
     * Each forward's use, in the order configured. Loop confined.
     */
    public List<ForwardStats> forwardStats() {
        return settings_.forwards().stream()
                .map(forward -> {
                    final int index = forwardIndex_.get(forward.port());
                    final int open = (int) tcp_.keySet().stream()
                            .filter(key -> key.remoteIp() == gateway_ && key.remotePort() == forward.port())
                            .count();
                    return new ForwardStats(forward, open, forwardOpened_[index], forwardRefused_[index]);
                })
                .collect(ImmutableList.toImmutableList());
    }

    public Stats getStats() {
        return stats_;
    }

    public void start() {
        reaper_ = loop_.schedule(REAP_INTERVAL_MILLIS, this::reapIdleFlows);
    }

    public void stop() {
        if (reaper_ != null) {
            reaper_.cancel();
        }
        ImmutableList.copyOf(tcp_.values()).forEach(flow -> flow.close(true));
        ImmutableList.copyOf(udp_.values()).forEach(UdpFlow::close);
    }

    /**
     * Handles an IPv4 packet from a client. The caller has checked that its source address is
     * the client's virtual IP.
     */
    public void onPacket(
            final int clientIp,
            final byte[] packet) {
        stats_.packetsFromClients_.increment();
        final Ipv4.Header ip = Ipv4.parseHeader(packet);
        if (ip == null) {
            refuse(clientIp, "IP", 0, -1, "malformed IPv4 header");
            return;
        }
        if (ip.source() != clientIp) {
            refuse(clientIp, protocolName(ip.protocol()), ip.destination(), -1,
                    "its source isn't the device's VPN address");
            return;
        }
        if (ip.fragment()) {
            refuse(clientIp, protocolName(ip.protocol()), ip.destination(), -1,
                    "an IP fragment: fragments aren't reassembled");
            return;
        }
        switch (ip.protocol()) {
            case Ipv4.PROTOCOL_TCP -> onTcp(packet, ip);
            case Ipv4.PROTOCOL_UDP -> onUdp(packet, ip);
            case Ipv4.PROTOCOL_ICMP -> onIcmp(packet, ip);
            default -> refuse(clientIp, protocolName(ip.protocol()), ip.destination(), -1,
                    "only TCP, UDP and ping are relayed");
        }
    }

    /**
     * Drops every flow of a client whose tunnel is gone.
     */
    public void clientGone(
            final int clientIp) {
        ImmutableList.copyOf(tcp_.values()).stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp)
                .forEach(flow -> flow.close(true));
        ImmutableList.copyOf(udp_.values()).stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp)
                .forEach(UdpFlow::close);
        hostnames_.forget(clientIp);
    }

    /**
     * A client's open flows, TCP then UDP, for its live connections view. DNS lookups are left
     * out: each is a flow of its own, lasting a few seconds.
     */
    public List<Connection> connections(
            final int clientIp) {
        final long now = now();
        final ImmutableList.Builder<Connection> connections = ImmutableList.builder();
        tcp_.values().stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp)
                .forEach(flow -> connections.add(flow.connection(now, nameOf(flow.getKey()))));
        udp_.values().stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp && !flow.isDns())
                .forEach(flow -> connections.add(flow.connection(now, nameOf(flow.getKey()))));
        return connections.build();
    }

    /**
     * How many DNS lookups a client has in flight.
     */
    public int dnsLookups(
            final int clientIp) {
        return (int) udp_.values().stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp && flow.isDns())
                .count();
    }

    /**
     * The name a flow's destination goes by: this server's own services, or what the client's
     * DNS said; null if unknown.
     */
    private String nameOf(
            final FlowKey key) {
        if (key.remoteIp() == gateway_) {
            if (key.remotePort() == HTTP_PORT) {
                return "Espresso admin";
            }
            if (key.remotePort() == DNS_PORT) {
                return "Espresso DNS";
            }
            final Forward forward = forwards_.get(key.remotePort());
            if (forward == null) {
                return null;
            }
            final InetSocketAddress target = forward.target();
            return forward.name() != null ? forward.name()
                    : "forwarded to " + target.getAddress().getHostAddress() + ":" + target.getPort();
        }
        return hostnames_.lookup(key.clientIp(), key.remoteIp());
    }

    /* package */ void learnHostnames(
            final int clientIp,
            final byte[] response) {
        hostnames_.learn(clientIp, response);
    }

    // TCP

    private void onTcp(
            final byte[] packet,
            final Ipv4.Header ip) {
        final TcpSegment segment = TcpSegment.parse(packet, ip);
        if (segment == null) {
            refuse(ip.source(), "TCP", ip.destination(), -1, "malformed TCP segment");
            return;
        }
        final FlowKey key = new FlowKey(ip.source(), segment.sourcePort(), ip.destination(),
                segment.destinationPort());
        final TcpFlow existing = tcp_.get(key);
        if (existing != null) {
            existing.onSegment(segment);
            return;
        }
        if (!segment.has(TcpSegment.SYN) || segment.has(TcpSegment.ACK)) {
            // Nothing knows this connection: reset it (RFC 9293 3.10.7.1), unless it is a reset.
            if (!segment.has(TcpSegment.RST)) {
                sendReset(key, segment);
            }
            return;
        }
        final InetSocketAddress upstream = upstreamFor(key.clientIp(), key.remoteIp(), key.remotePort(), true);
        final BufferBudget.Device device = deviceOf(key.clientIp());
        if (upstream == null || !reserveFlow(device, key.clientIp())) {
            if (upstream == null) {
                countForwardRefused(key.remoteIp(), key.remotePort());
            }
            refuse(key.clientIp(), "TCP", key.remoteIp(), key.remotePort(), upstream == null
                    ? refusalReason(key.remoteIp(), key.remotePort(), true) : TOO_MANY_FLOWS);
            sendReset(key, segment);
            return;
        }
        final TcpFlow flow = new TcpFlow(this, key, device, upstream, segment, meters_.forClient(key.clientIp()),
                isInternet(key.remoteIp()));
        tcp_.put(key, flow);
        countForwardOpened(key.remoteIp(), key.remotePort());
        flow.getMeter().opened();
        stats_.tcpFlowsOpened_.increment();
        stats_.tcpFlows_ = tcp_.size();
        flow.connect();
    }

    private void sendReset(
            final FlowKey key,
            final TcpSegment segment) {
        final int payload = segment.payload().length
                + (segment.has(TcpSegment.SYN) ? 1 : 0) + (segment.has(TcpSegment.FIN) ? 1 : 0);
        // RFC 9293 3.10.7.1: answer an ACK with a bare RST at its ack number; anything else with
        // RST|ACK acknowledging it.
        final boolean ack = segment.has(TcpSegment.ACK);
        final int seq = ack ? segment.acknowledgment() : 0;
        final int ackNumber = ack ? 0 : segment.sequence() + payload;
        final int flags = ack ? TcpSegment.RST : TcpSegment.RST | TcpSegment.ACK;
        final byte[] reset = TcpSegment.build(key.remoteIp(), key.remotePort(), key.clientIp(), key.clientPort(),
                seq, ackNumber, flags, 0, -1, new byte[0], nextIpId());
        toClient(key.clientIp(), reset);
    }

    // UDP

    private void onUdp(
            final byte[] packet,
            final Ipv4.Header ip) {
        if (ip.payloadLength() < UDP_HEADER_LENGTH) {
            refuse(ip.source(), "UDP", ip.destination(), -1, "malformed UDP header");
            return;
        }
        final ByteBuffer buffer = ByteBuffer.wrap(packet, ip.headerLength(), ip.payloadLength());
        final int sourcePort = Short.toUnsignedInt(buffer.getShort());
        final int destinationPort = Short.toUnsignedInt(buffer.getShort());
        final int length = Short.toUnsignedInt(buffer.getShort());
        if (length < UDP_HEADER_LENGTH || length > ip.payloadLength()) {
            refuse(ip.source(), "UDP", ip.destination(), destinationPort, "malformed UDP length");
            return;
        }
        final byte[] payload = new byte[length - UDP_HEADER_LENGTH];
        System.arraycopy(packet, ip.headerLength() + UDP_HEADER_LENGTH, payload, 0, payload.length);

        final FlowKey key = new FlowKey(ip.source(), sourcePort, ip.destination(), destinationPort);
        UdpFlow flow = udp_.get(key);
        if (flow == null) {
            final InetSocketAddress upstream = upstreamFor(key.clientIp(), key.remoteIp(), key.remotePort(), false);
            final BufferBudget.Device device = deviceOf(key.clientIp());
            if (upstream == null || !reserveFlow(device, key.clientIp())) {
                refuse(key.clientIp(), "UDP", key.remoteIp(), key.remotePort(), upstream == null
                        ? refusalReason(key.remoteIp(), key.remotePort(), false) : TOO_MANY_FLOWS);
                return;
            }
            final long idle = destinationPort == DNS_PORT
                    ? settings_.dnsIdleTimeoutMillis() : settings_.udpIdleTimeoutMillis();
            // Only DNS to the gateway is named, never DNS to a resolver of the device's own choosing.
            final boolean clientSubnet = settings_.dnsClientSubnet() && key.remoteIp() == gateway_
                    && destinationPort == DNS_PORT;
            flow = new UdpFlow(this, key, device, upstream, idle, clientSubnet);
            udp_.put(key, flow);
            stats_.udpFlowsOpened_.increment();
            stats_.udpFlows_ = udp_.size();
            flow.open();
        }
        flow.send(payload);
    }

    // ICMP

    private void onIcmp(
            final byte[] packet,
            final Ipv4.Header ip) {
        final int offset = ip.headerLength();
        if (ip.payloadLength() < ICMP_HEADER_LENGTH) {
            refuse(ip.source(), "ICMP", ip.destination(), -1, "malformed ICMP header");
            return;
        }
        final int type = Byte.toUnsignedInt(packet[offset]);
        if (ip.destination() != gateway_ || type != ICMP_ECHO_REQUEST) {
            // Only the gateway answers ping: a userspace stack cannot send ICMP elsewhere.
            refuse(ip.source(), "ICMP", ip.destination(), -1, type != ICMP_ECHO_REQUEST
                    ? "ICMP type " + type + ": only ping is answered" : "only the gateway answers ping");
            return;
        }
        final byte[] reply = new byte[ip.payloadLength()];
        System.arraycopy(packet, offset, reply, 0, reply.length);
        reply[0] = (byte) ICMP_ECHO_REPLY;
        reply[2] = 0;
        reply[3] = 0;
        final int checksum = Ipv4.checksum(reply, 0, reply.length, 0);
        reply[2] = (byte) (checksum >>> 8);
        reply[3] = (byte) checksum;
        toClient(ip.source(), Ipv4.build(Ipv4.PROTOCOL_ICMP, gateway_, ip.source(), nextIpId(), reply));
    }

    // Policy

    /**
     * Where a client's packet to {@code address:port} really goes, or null to refuse it.
     */
    private InetSocketAddress upstreamFor(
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
            final Forward forward = tcp ? forwards_.get(port) : null;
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
    private String refusalReason(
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

    /**
     * Counts a refused packet, and tells the client's meter why.
     */
    private void refuse(
            final int clientIp,
            final String protocol,
            final int destination,
            final int port,
            final String reason) {
        stats_.refused_.increment();
        meters_.forClient(clientIp).refused(new Refusal(protocol, destination, port,
                hostnames_.lookup(clientIp, destination), reason));
    }

    private static String protocolName(
            final int protocol) {
        return switch (protocol) {
            case Ipv4.PROTOCOL_ICMP -> "ICMP";
            case Ipv4.PROTOCOL_TCP -> "TCP";
            case Ipv4.PROTOCOL_UDP -> "UDP";
            case PROTOCOL_IGMP -> "IGMP";
            case PROTOCOL_GRE -> "GRE";
            case PROTOCOL_ESP -> "ESP";
            default -> "IP protocol " + protocol;
        };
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

    private void countForwardOpened(
            final int address,
            final int port) {
        final Integer index = address == gateway_ ? forwardIndex_.get(port) : null;
        if (index != null) {
            forwardOpened_[index]++;
        }
    }

    private void countForwardRefused(
            final int address,
            final int port) {
        final Integer index = address == gateway_ ? forwardIndex_.get(port) : null;
        if (index != null) {
            forwardRefused_[index]++;
        }
    }

    /**
     * The device a virtual IP belongs to, whose limits its flows count against: its identity, so
     * a device's IKE SAs (up to 4, each with its own virtual IP) share one set of limits. An
     * address with no identity counts as a device of its own.
     */
    private BufferBudget.Device deviceOf(
            final int clientIp) {
        final String identity = identities_.apply(clientIp);
        return budget_.device(identity != null ? identity : "[" + Ipv4.format(clientIp) + "]");
    }

    private boolean reserveFlow(
            final BufferBudget.Device device,
            final int clientIp) {
        if (!budget_.openFlow(device)) {
            logFlowLimit(device, clientIp);
            return false;
        }
        return true;
    }

    /**
     * Logs that a device is at its flow limit at most once a minute, with how many flows it had
     * refused since: each refusal is also counted with its reason (see {@link #refuse}).
     */
    private void logFlowLimit(
            final BufferBudget.Device device,
            final int clientIp) {
        final long now = now();
        final FlowLimitLog last = flowLimitLogged_.get(device.getName());
        if (last != null && now - last.loggedAt() < FLOW_LIMIT_LOG_INTERVAL_MILLIS) {
            flowLimitLogged_.put(device.getName(), new FlowLimitLog(last.loggedAt(), last.refusedSince() + 1));
            return;
        }
        if (last == null) {
            LOG.warn("{} ({}) has {} open flows; refusing more", Logs.safe(device.getName()),
                    Ipv4.format(clientIp), device.getFlows());
        } else {
            LOG.warn("{} ({}) has {} open flows; refusing more ({} refused in the last {}s)",
                    Logs.safe(device.getName()), Ipv4.format(clientIp), device.getFlows(), last.refusedSince(),
                    (now - last.loggedAt()) / MILLIS_PER_SECOND);
        }
        // Entries past the interval would log anew anyway: drop them, so the map holds only
        // devices at their limit this minute.
        flowLimitLogged_.values().removeIf(log -> now - log.loggedAt() >= FLOW_LIMIT_LOG_INTERVAL_MILLIS);
        flowLimitLogged_.put(device.getName(), new FlowLimitLog(now, 0));
    }

    private void reapIdleFlows() {
        final long now = now();
        for (final TcpFlow flow : ImmutableList.copyOf(tcp_.values())) {
            final long limit = flow.isHalfClosed() ? Math.min(settings_.tcpIdleTimeoutMillis(),
                    settings_.udpIdleTimeoutMillis()) : settings_.tcpIdleTimeoutMillis();
            if (now - flow.getLastActivity() > limit) {
                flow.abort();
            } else {
                // Gives back send buffer a flow no longer needs, below the floor it keeps in use.
                flow.trimSendBuffer();
            }
        }
        for (final UdpFlow flow : ImmutableList.copyOf(udp_.values())) {
            if (now - flow.getLastActivity() > flow.getIdleTimeoutMillis()) {
                flow.close();
            }
        }
        reaper_ = loop_.schedule(REAP_INTERVAL_MILLIS, this::reapIdleFlows);
    }

    // Buffer budget: without it one client opening many flows to fast servers, and never
    // acknowledging, could make the stack hold more than the heap; without each device's share,
    // one device could stall every other device's TCP.

    /* package */ long remainingBufferBudget(
            final BufferBudget.Device device) {
        return budget_.remaining(device);
    }

    /* package */ BufferBudget getBufferBudget() {
        return budget_;
    }

    public long getBufferedBytes() {
        return budget_.getBuffered();
    }

    /* package */ void reserveBuffered(
            final BufferBudget.Device device,
            final long bytes) {
        budget_.reserve(device, bytes);
    }

    /* package */ void releaseBuffered(
            final BufferBudget.Device device,
            final long bytes) {
        budget_.release(device, bytes);
    }

    /* package */ void waitForBufferBudget(
            final TcpFlow flow) {
        budget_.await(flow.getDevice(), flow);
    }

    // Plumbing for flows

    /* package */ long now() {
        return loop_.now();
    }

    /**
     * The monotonic clock in nanoseconds, finer than {@link #now()}: a round trip over home Wi-Fi
     * is a few milliseconds.
     */
    /* package */ long nanoTime() {
        return System.nanoTime();
    }

    /* package */ Cancellable schedule(
            final long delayMillis,
            final Runnable task) {
        return loop_.schedule(delayMillis, task);
    }

    /* package */ int getMss() {
        return settings_.mss();
    }

    /* package */ int nextIpId() {
        ipId_ = (ipId_ + 1) & 0xFFFF;
        return ipId_;
    }

    /* package */ void toClient(
            final int clientIp,
            final byte[] packet) {
        stats_.packetsToClients_.increment();
        sink_.toClient(clientIp, packet);
    }

    /**
     * Runs {@code listener} on the loop once a bootstrap's {@code future} completes, even one that
     * failed before its socket existed ({@link NettyLoop#onLoop}).
     */
    /* package */ void onLoop(
            final ChannelFuture future,
            final Consumer<ChannelFuture> listener) {
        loop_.onLoop(future, listener);
    }

    /**
     * A bootstrap for an upstream TCP socket.
     *
     * @param handler the socket's handler
     * @param readAllowance how much more the flow may read now: each read is sized to it
     */
    /* package */ Bootstrap tcpBootstrap(
            final ChannelHandler handler,
            final LongSupplier readAllowance) {
        return new Bootstrap()
                .group(loop_.getGroup())
                .channel(loop_.getSocketChannel())
                .option(ChannelOption.AUTO_READ, false)
                .option(ChannelOption.ALLOW_HALF_CLOSURE, true)
                .option(ChannelOption.TCP_NODELAY, true)
                .option(ChannelOption.SO_KEEPALIVE, true)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, settings_.connectTimeoutMillis())
                .option(ChannelOption.WRITE_BUFFER_WATER_MARK,
                        new WriteBufferWaterMark(UPSTREAM_LOW_WATER_MARK, UPSTREAM_HIGH_WATER_MARK))
                .option(ChannelOption.RECVBUF_ALLOCATOR, new BudgetedRecvAllocator(readAllowance))
                .handler(handler);
    }

    /* package */ Bootstrap udpBootstrap(
            final ChannelHandler handler) {
        return new Bootstrap()
                .group(loop_.getGroup())
                .channel(loop_.getDatagramChannel())
                .option(ChannelOption.RECVBUF_ALLOCATOR, new FixedRecvByteBufAllocator(MAX_DATAGRAM))
                .option(ChannelOption.SO_RCVBUF, UPSTREAM_UDP_RECEIVE_BUFFER)
                .handler(handler);
    }

    /* package */ void removeTcp(
            final TcpFlow flow) {
        budget_.forget(flow.getDevice(), flow);
        if (tcp_.remove(flow.getKey(), flow)) {
            flow.getMeter().closed();
            budget_.closeFlow(flow.getDevice());
            stats_.tcpFlows_ = tcp_.size();
        }
    }

    /* package */ void removeUdp(
            final UdpFlow flow) {
        if (udp_.remove(flow.getKey(), flow)) {
            budget_.closeFlow(flow.getDevice());
            stats_.udpFlows_ = udp_.size();
        }
    }

    /**
     * When a client at its flow limit was last logged, and how many flows it refused since.
     */
    private record FlowLimitLog(
            long loggedAt,
            int refusedSince) {

    }

    /**
     * A destination range never relayed, and why, as the device page says it.
     */
    private record Blocked(
            Cidr range,
            String reason) {

    }

}
