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

import espresso.engine.loop.NettyLoop;

import javax.annotation.Nullable;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.IntFunction;
import java.util.function.Supplier;

import static com.google.common.base.Preconditions.checkNotNull;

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

    private final Stats stats_;
    private final Destinations destinations_;
    private final FlowManager flows_;
    private final PacketDispatcher dispatcher_;

    /**
     * Where packets for clients go: into the client's ESP tunnel.
     */
    @FunctionalInterface
    public interface ClientSink {

        void toClient(
                final int clientIp,
                final byte[] packet);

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
         * <p>{@code micros}: the time from sending a segment to the client to its ACK, in
         * microseconds.
         */
        default void roundTrip(
                final long micros) {
        }

        /**
         * A round trip to the internet: how long an upstream TCP connect took, which is about one
         * round trip from this server to the remote one.
         *
         * <p>{@code micros}: the connect time, in microseconds.
         */
        default void internetRoundTrip(
                final long micros) {
        }

        /**
         * Data segments sent to the client.
         *
         * <p>{@code segments}: how many, retransmissions included. {@code retransmitted}: how many
         * of those were retransmissions.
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
     * <p>{@code protocol}: "TCP", "UDP", "ICMP", "IGMP" and so on, or "IP protocol N".
     * {@code destination}: where it was going. {@code port}: its destination port; -1 when it has
     * none (ICMP, other protocols). {@code host}: the destination's name, if the client looked it
     * up in DNS; null otherwise. {@code reason}: why, in a few words.
     */
    public record Refusal(
            String protocol,
            int destination,
            int port,
            @Nullable String host,
            String reason) {

        public Refusal {
            checkNotNull(protocol, "Protocol cannot be null.");
            checkNotNull(reason, "Reason cannot be null.");
        }

    }

    /**
     * Where each client's {@link Meter} comes from.
     */
    @FunctionalInterface
    public interface Meters {

        /**
         * The meter for a client.
         *
         * <p>{@code clientIp}: the client's virtual IP. Returns its meter, or {@link Meter#NONE}.
         */
        Meter forClient(
                final int clientIp);

    }

    /**
     * One of a client's open flows, for its live connections view.
     *
     * <p>{@code protocol}: "TCP", "UDP" or "QUIC" (UDP to port 443). {@code state}: "connecting",
     * "open", "closing" (one side has closed) or "closed" (lingering for a retransmitted FIN); UDP
     * flows are always "open". {@code clientPort}: the client's port. {@code remoteIp}: where it
     * goes. {@code remotePort}: the port it goes to. {@code host}: the server's name, or empty if
     * unknown: from TLS, else from the client's DNS. {@code hostSource}: where {@code host} came
     * from: {@link #FROM_TLS}, {@link #FROM_DNS}, or empty. {@code bytesFromClient}: bytes the
     * client sent on it. {@code bytesToClient}: bytes sent to the client on it.
     * {@code lowestRttMicros}: its lowest round trip to the device, or -1 if none was measured.
     * {@code connectMicros}: how long the upstream connect took, a round trip to the server, or -1.
     * {@code segments}: data segments sent to the client (TCP). {@code retransmitted}: how many of
     * those were sent again. {@code ageMillis}: how long ago it opened. {@code idleMillis}: how
     * long since it last carried anything.
     */
    public record Connection(
            String protocol,
            String state,
            int clientPort,
            int remoteIp,
            int remotePort,
            @Nullable String host,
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

        public Connection {
            checkNotNull(protocol, "Protocol cannot be null.");
            checkNotNull(state, "State cannot be null.");
            checkNotNull(hostSource, "Host source cannot be null.");
        }

    }

    /**
     * Network stack settings.
     *
     * <p>{@code pool}: the client address pool, whose first host address is the gateway.
     * {@code dnsUpstream}: where DNS sent to the gateway is forwarded. {@code mss}: the TCP MSS
     * advertised to clients; sized so segments fit the tunnel MTU. {@code maxFlowsPerClient}: the
     * most TCP plus UDP flows one device may have open, across all of its virtual IPs.
     * {@code maxTcpFlows}: the most TCP flows every device together may have open.
     * {@code connectTimeoutMillis}: how long an upstream TCP connect may take.
     * {@code tcpIdleTimeoutMillis}: how long an established TCP flow may be idle.
     * {@code udpIdleTimeoutMillis}: how long a UDP flow may be idle. {@code dnsIdleTimeoutMillis}:
     * how long a UDP flow to port 53 may be idle. {@code maxBufferedBytes}: the most TCP data held
     * for all clients together, both directions. {@code maxBufferedBytesPerDevice}: the most TCP
     * data held for one device, both directions. {@code dnsClientSubnet}: whether DNS to the
     * gateway names its device, by VPN address, in an EDNS Client Subnet option (RFC 7871), so a
     * resolver that reads it can tell devices apart. {@code admin}: where the admin API listens, to
     * relay the gateway's port 80 to; null (or returning null, before it has started) to refuse
     * those connections. {@code forwards}: the gateway's other TCP ports, each relayed to a fixed
     * destination.
     */
    public record Settings(
            Cidr pool,
            InetSocketAddress dnsUpstream,
            int mss,
            int maxFlowsPerClient,
            int maxTcpFlows,
            int connectTimeoutMillis,
            long tcpIdleTimeoutMillis,
            long udpIdleTimeoutMillis,
            long dnsIdleTimeoutMillis,
            long maxBufferedBytes,
            long maxBufferedBytesPerDevice,
            boolean dnsClientSubnet,
            @Nullable Supplier<InetSocketAddress> admin,
            List<Forward> forwards) {

        public Settings {
            checkNotNull(pool, "Pool cannot be null.");
            checkNotNull(dnsUpstream, "DNS upstream cannot be null.");
            checkNotNull(forwards, "Forwards cannot be null.");
        }

    }

    /**
     * One of the gateway's TCP ports, relayed to a fixed destination ({@code
     * espresso.network.forwards}): how a device on the VPN reaches a service that listens on this
     * host's loopback, or on the local network, at {@code gateway:port}. Bytes are relayed as
     * they are, so TLS runs end to end.
     *
     * <p>{@code port}: the gateway's port. {@code target}: where its connections go: on loopback or
     * a private network, never chosen by the client. {@code clients}: the devices that may use it,
     * by identity; empty for every device. {@code name}: what the pages call it, e.g. "Foobar";
     * null for none. {@code path}: a path to link to on the pages, e.g. "/foobar/"; null for none.
     * {@code https}: whether the pages link to it as https:// (its target speaks TLS), not http://.
     */
    public record Forward(
            int port,
            InetSocketAddress target,
            Set<String> clients,
            @Nullable String name,
            @Nullable String path,
            boolean https) {

        public Forward {
            checkNotNull(target, "Target cannot be null.");
            checkNotNull(clients, "Clients cannot be null.");
        }

        public boolean allows(
                final String identity) {
            return clients.isEmpty() || identity != null && clients.contains(identity);
        }

    }

    /**
     * A forward's use since startup.
     *
     * <p>{@code open}: its connections open now. {@code opened}: its connections opened since
     * startup. {@code refused}: connections to it refused, from devices it isn't for.
     */
    public record ForwardStats(
            Forward forward,
            int open,
            long opened,
            long refused) {

        public ForwardStats {
            checkNotNull(forward, "Forward cannot be null.");
        }

    }

    /**
     * Counters, read by the status API from any thread.
     */
    public static final class Stats {

        private final LongAdder packetsFromClients_;
        private final LongAdder packetsToClients_;
        private final LongAdder refused_;
        private final LongAdder tcpFlowsOpened_;
        private final LongAdder udpFlowsOpened_;
        private volatile int tcpFlows_;
        private volatile int udpFlows_;

        public Stats() {
            packetsFromClients_ = new LongAdder();
            packetsToClients_ = new LongAdder();
            refused_ = new LongAdder();
            tcpFlowsOpened_ = new LongAdder();
            udpFlowsOpened_ = new LongAdder();
        }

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

        /* package */ void countPacketFromClient() {
            packetsFromClients_.increment();
        }

        /* package */ void countPacketToClient() {
            packetsToClients_.increment();
        }

        /* package */ void countRefused() {
            refused_.increment();
        }

        /* package */ void countTcpFlowOpened() {
            tcpFlowsOpened_.increment();
        }

        /* package */ void countUdpFlowOpened() {
            udpFlowsOpened_.increment();
        }

        /* package */ void setTcpFlows(
                final int flows) {
            tcpFlows_ = flows;
        }

        /* package */ void setUdpFlows(
                final int flows) {
            udpFlows_ = flows;
        }

    }

    public NetStack(
            final NettyLoop loop,
            final Settings settings,
            final ClientSink sink,
            final Meters meters,
            final IntFunction<String> identities) {
        stats_ = new Stats();
        final Hostnames hostnames = new Hostnames();

        destinations_ = new Destinations(settings, identities, hostnames);
        flows_ = new FlowManager(loop, settings, sink, stats_, destinations_, hostnames);
        dispatcher_ = new PacketDispatcher(settings, flows_, destinations_, hostnames, meters, identities, stats_);
    }

    /**
     * Each forward's use, in the order configured. Loop confined.
     */
    public List<ForwardStats> forwardStats() {
        return destinations_.forwardStats(flows_.getTcpFlowKeys());
    }

    public Stats getStats() {
        return stats_;
    }

    public void start() {
        flows_.start();
    }

    public void stop() {
        flows_.stop();
    }

    /**
     * Handles an IPv4 packet from a client. The caller has checked that its source address is
     * the client's virtual IP.
     */
    public void onPacket(
            final int clientIp,
            final byte[] packet) {
        dispatcher_.onPacket(clientIp, packet);
    }

    /**
     * Drops every flow of a client whose tunnel is gone.
     */
    public void clientGone(
            final int clientIp) {
        flows_.clientGone(clientIp);
    }

    /**
     * A client's open flows, TCP then UDP, for its live connections view. DNS lookups are left
     * out: each is a flow of its own, lasting a few seconds.
     */
    public List<Connection> connections(
            final int clientIp) {
        return flows_.connections(clientIp);
    }

    /**
     * How many DNS lookups a client has in flight.
     */
    public int dnsLookups(
            final int clientIp) {
        return flows_.dnsLookups(clientIp);
    }

    public long getBufferedBytes() {
        return flows_.getBufferedBytes();
    }

    /**
     * Whether a connect to {@code address} measures a round trip to the internet: not the
     * gateway, whose DNS and admin API are on this host, and not a local network.
     */
    /* package */ boolean isInternet(
            final int address) {
        return destinations_.isInternet(address);
    }

}
