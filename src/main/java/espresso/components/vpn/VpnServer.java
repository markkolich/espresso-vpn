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

package espresso.components.vpn;

import com.google.common.collect.ImmutableList;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import curacao.components.CuracaoComponent;
import espresso.components.clients.ClientsConfig;
import espresso.components.ike.IkeConfig;
import espresso.components.network.NetworkConfig;
import espresso.components.state.StateConfig;
import espresso.engine.ike.sa.IkeResponder;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.ike.sa.SaRegistry;
import espresso.engine.loop.NettyLoop;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.ThroughputMeter;
import espresso.engine.net.AddressPool;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The VPN server: the two UDP listeners (IKE on 500, NAT-T on 4500), the IKE responder, ESP,
 * and the userspace network stack, all on one Netty event loop. With
 * {@code espresso.network.threads} above 1, ESP encryption and decryption move to that many
 * minus one crypto threads, each Child SA pinned to one so its packets stay in order; packets
 * cross between the loop and a crypto thread in batches. Everything else stays on the loop.
 *
 * <pre>
 *   UDP 500  ─────────────▶ IkeResponder
 *   UDP 4500 ─ marker ────▶ IkeResponder
 *            ─ ESP ───────▶ ChildSa.open ─▶ NetStack ─▶ sockets ─▶ internet
 *            ◀─ ESP ─────── ChildSa.seal ◀─ NetStack ◀─ sockets ◀─
 * </pre>
 *
 * <p>The sockets bind when Curacao builds this component, so a port in use fails startup. The
 * loop, and every socket on it, shuts down with the Servlet context in {@link #destroy()}.
 */
@Component
public final class VpnServer implements CuracaoComponent {

    private static final Logger LOG = LoggerFactory.getLogger(VpnServer.class);

    /* package */ static final long CALL_TIMEOUT_MILLIS = 5_000L;

    private final NettyLoop loop_;
    private final SaRegistry registry_;
    private final AddressPool pool_;
    private final NetStack netStack_;
    private final IkeResponder responder_;
    private final Activity activity_;
    private final VpnDatapath datapath_;
    private final StateKeeper state_;

    /**
     * The clients disabled from their pages: refused, however right their keys, until enabled
     * again. Kept in memory only, so a restart enables every client again. Changed only on the
     * event loop (with the disconnect it goes with), read from any thread.
     */
    private final Set<String> disabled_;

    @Injectable
    public VpnServer(
            final IkeConfig ikeConfig,
            final NetworkConfig networkConfig,
            final ClientsConfig clientsConfig,
            final StateConfig stateConfig) throws Exception {
        disabled_ = ConcurrentHashMap.newKeySet();

        loop_ = new NettyLoop("espresso-vpn", networkConfig.isNativeTransport());
        if (networkConfig.isNativeTransport() && !loop_.isNativeTransport()) {
            LOG.info("Sockets use NIO: the native epoll transport is not available here ({})",
                    String.valueOf(NettyLoop.getNativeTransportUnavailability()));
        } else {
            LOG.info("Sockets use the {} transport", getTransport());
        }

        registry_ = new SaRegistry();
        pool_ = new AddressPool(networkConfig.getPool());
        activity_ = new Activity(clientsConfig.getClients().stream().map(ClientsConfig.Client::id)
                .collect(ImmutableList.toImmutableList()), loop_, System::currentTimeMillis);
        datapath_ = new VpnDatapath(loop_, registry_, activity_, networkConfig.getThreads());
        state_ = new StateKeeper(loop_, activity_, stateConfig.getDir());
        // What was kept from before a restart, before any device connects.
        state_.restore();
        netStack_ = new NetStack(loop_, EngineSettings.netStack(networkConfig), datapath_::toClient,
                datapath_::meterFor, datapath_::identityOf);
        EngineSettings.checkForwards(networkConfig, clientsConfig);

        if (networkConfig.isAdminEnabled()) {
            LOG.info("Devices on the VPN reach the admin API at http://{}/espresso/",
                    Ipv4.format(networkConfig.getPool().network() + 1));
        }

        responder_ = new IkeResponder(EngineSettings.ikeResponder(ikeConfig, networkConfig, clientsConfig,
                pool_.getGateway(), disabled_::contains), registry_, pool_, datapath_::sendIke, loop_,
                netStack_::clientGone, activity_);

        try {
            datapath_.listen(responder_, netStack_, ikeConfig);
        } catch (final Exception e) {
            datapath_.stopCryptoThreads();
            loop_.shutdown();
            throw e;
        }

        LOG.info("Server identity {}, {} client(s), pool {} (gateway {}), DNS via {}", ikeConfig.getServerId(),
                clientsConfig.getClients().size(), networkConfig.getPool(), Ipv4.format(pool_.getGateway()),
                networkConfig.getDnsUpstream());
        state_.start(stateConfig.getSaveInterval());
    }

    @Override
    public void initialize() throws Exception {
        loop_.execute(netStack_::start);
        LOG.info("IKE listening on {} (IKE) and {} (NAT-T)", getListenAddress(), getNatTraversalListenAddress());
    }

    @Override
    public void destroy() throws Exception {
        try {
            loop_.call(() -> {
                netStack_.stop();
                datapath_.close();
                return null;
            }, CALL_TIMEOUT_MILLIS);
            // Let a save under way finish, then save what's there now, once no device can connect.
            state_.stop();
        } finally {
            state_.shutdownNow();
            datapath_.stopCryptoThreads();
            loop_.shutdown();
        }
    }

    /**
     * Disables or enables a configured client. Disabled, it is disconnected at once (every IKE
     * SA, Child SA, virtual IP and open connection of it gone) and refused from then on, until
     * enabled again or Espresso restarts. Enabled, it may connect again; it isn't connected by
     * this. Doing either twice changes nothing more.
     *
     * <p>{@code id}: a configured client's identity. Returns whether it is enabled now.
     */
    public boolean setEnabled(
            final String id,
            final boolean enabled) throws Exception {
        return loop_.call(() -> {
            if (enabled) {
                if (disabled_.remove(id)) {
                    activity_.enabled(id);
                    LOG.info("{} enabled: it may connect again", Logs.safe(id));
                }
            } else if (disabled_.add(id)) {
                final int sas = responder_.disconnect(id);
                activity_.disabled(id, sas);
                LOG.info("{} disabled: disconnected {} IKE SA(s), refusing it until enabled or restarted",
                        Logs.safe(id), sas);
            }

            return enabled;
        }, CALL_TIMEOUT_MILLIS);
    }

    /**
     * Whether a client may connect: false once {@link #setEnabled disabled}, until enabled again.
     */
    public boolean isEnabled(
            final String id) {
        return !disabled_.contains(id);
    }

    /**
     * The socket transport in use: "nio", "epoll", or epoll with what it batches.
     */
    public String getTransport() {
        if (!loop_.isNativeTransport()) {
            return loop_.getTransport();
        }

        return loop_.isUdpGsoSupported() ? "epoll (recvmmsg, UDP GSO)" : "epoll (recvmmsg)";
    }

    /**
     * The UDP GSO sends on the ESP socket so far, and the datagrams they carried.
     */
    public long[] getGsoSends() throws Exception {
        return loop_.call(datapath_::getGsoSends, CALL_TIMEOUT_MILLIS);
    }

    public InetSocketAddress getListenAddress() {
        return datapath_.getListenAddress();
    }

    public InetSocketAddress getNatTraversalListenAddress() {
        return datapath_.getNatTraversalListenAddress();
    }

    public Stats getStats() throws Exception {
        final IkeResponder.Stats ike = responder_.getStats();
        final NetStack.Stats net = netStack_.getStats();
        // The live SA counts come from the registry, which only the event loop may read.
        final long[] live = loop_.call(() -> new long[] {countConnected(), registry_.halfOpenCount(), pool_.inUse(),
                netStack_.getBufferedBytes()}, CALL_TIMEOUT_MILLIS);

        return datapath_.stats(live, ike, net);
    }

    /**
     * Each of {@code espresso.network.forwards}, with its use since startup.
     */
    public List<NetStack.ForwardStats> getForwardStats() throws Exception {
        return loop_.call(netStack_::forwardStats, CALL_TIMEOUT_MILLIS);
    }

    /**
     * The gateway's address inside the tunnel, e.g. 10.77.0.1.
     */
    public String getGatewayAddress() {
        return Ipv4.format(pool_.getGateway());
    }

    /**
     * Every configured client's activity since startup, copied off the event loop.
     */
    public List<Activity.ClientSnapshot> getActivity() throws Exception {
        return loop_.call(() -> activity_.snapshot(), CALL_TIMEOUT_MILLIS);
    }

    public Optional<Activity.ClientSnapshot> getActivity(
            final String clientId) throws Exception {
        return loop_.call(() -> activity_.snapshot(clientId), CALL_TIMEOUT_MILLIS);
    }

    public Connections getConnections(
            final String clientId) throws Exception {
        return loop_.call(() -> {
            final List<Integer> virtualIps = registry_.findActive(clientId).stream()
                    .map(IkeSa::getVirtualIp)
                    .filter(ip -> ip != 0)
                    .distinct()
                    .collect(ImmutableList.toImmutableList());
            return new Connections(
                    virtualIps.stream()
                            .flatMap(ip -> netStack_.connections(ip).stream())
                            .collect(ImmutableList.toImmutableList()),
                    virtualIps.stream().mapToInt(netStack_::dnsLookups).sum(),
                    activity_.refused(clientId));
        }, CALL_TIMEOUT_MILLIS);
    }

    /**
     * The newest {@code limit} connection and authentication events, of every client and of
     * unknown identities, newest first.
     */
    public List<Activity.Event> getRecentEvents(
            final int limit) throws Exception {
        return loop_.call(() -> activity_.recentEvents(limit), CALL_TIMEOUT_MILLIS);
    }

    /**
     * Every device's traffic together, as rates: now and the 24-hour peak.
     */
    public ThroughputMeter.Snapshot getThroughput() throws Exception {
        return loop_.call(activity_::throughput, CALL_TIMEOUT_MILLIS);
    }

    /**
     * Every device's traffic together, each second of the last minute.
     */
    public ThroughputMeter.Live getLiveThroughput() throws Exception {
        return loop_.call(activity_::liveThroughput, CALL_TIMEOUT_MILLIS);
    }

    /**
     * Failed authentications with identities that are not configured clients.
     */
    public long getUnknownAuthFailures() throws Exception {
        return loop_.call(activity_::getUnknownAuthFailures, CALL_TIMEOUT_MILLIS);
    }

    /**
     * A consistent snapshot of every IKE SA, taken on the event loop.
     */
    public List<SaView> listSas() throws Exception {
        return loop_.call(() -> {
            final long now = loop_.now();
            final long wallNow = System.currentTimeMillis();
            return registry_.all().stream()
                    .map(sa -> new SaView(
                            sa.getIdentity(),
                            String.valueOf(sa.getPeer()),
                            sa.getVirtualIp() != 0 ? Ipv4.format(sa.getVirtualIp()) : null,
                            sa.getState().name(),
                            sa.getSuite().toString(),
                            sa.isMobike(),
                            sa.isPpk(),
                            Instant.ofEpochMilli(wallNow - (now - sa.getCreatedAt())),
                            (now - sa.getLastSeen()) / 1000L,
                            sa.getChildren().stream()
                                    .map(c -> new SaView.Child(
                                            String.format("%08x", c.getInboundSpi()),
                                            String.format("%08x", c.getOutboundSpi()),
                                            c.getSuite().toString(),
                                            c.isRetired(),
                                            c.getPacketsIn(),
                                            c.getBytesIn(),
                                            c.getPacketsOut(),
                                            c.getBytesOut()))
                                    .collect(ImmutableList.toImmutableList())))
                    .collect(ImmutableList.toImmutableList());
        }, CALL_TIMEOUT_MILLIS);
    }

    private int countConnected() {
        return (int) registry_.all().stream()
                .filter(sa -> sa.getState() == IkeSa.State.ESTABLISHED)
                .count();
    }

    /**
     * A client's open connections right now, over each of its tunnels (a rekey briefly leaves
     * two), its DNS lookups in flight, and the packets it sent that weren't relayed.
     *
     * <p>{@code connections}: the connections, TCP then UDP. {@code dnsLookups}: DNS lookups in
     * flight, which the connections leave out. {@code refused}: the last
     * {@link Activity#MAX_REFUSED} kinds of packet not relayed, newest first.
     */
    public record Connections(
            List<NetStack.Connection> connections,
            int dnsLookups,
            List<Activity.Refused> refused) {

    }

    /**
     * What the server has seen since startup, plus the live SA counts.
     *
     * <p>{@code connected}: clients connected right now (established IKE SAs, excluding ones just
     * replaced by a rekey). {@code halfOpen}: IKE SAs past IKE_SA_INIT but not (yet) authenticated;
     * each expires after {@code espresso.ike.half-open-timeout}. {@code addressesInUse}: virtual
     * IPs allocated from the pool. {@code bufferedBytes}: TCP buffer memory the network stack holds
     * right now, both directions. {@code datagrams}: every datagram received, on either port.
     * {@code ikeMessages}: IKE messages handed to the responder. {@code espPackets}: UDP
     * encapsulated ESP packets. {@code natKeepalives}: NAT-keepalives (RFC 3948).
     * {@code malformed}: datagrams too short, ESP too large, or of no known kind.
     * {@code espAuthFailures}: ESP packets that failed authentication. {@code espReplays}: ESP
     * packets rejected by the replay window. {@code espDropped}: ESP packets for an unknown SPI.
     * {@code espOutsideSelectors}: authentic ESP packets to a destination outside the tunnel's
     * routes (TSr), e.g. past a split tunnel. {@code sendDropped}: packets not sent, because there
     * was no SA or the socket was backed up. {@code cryptoDropped}: packets dropped because a
     * crypto thread had {@link CryptoThread#MAX_CRYPTO_BACKLOG} packets or
     * {@link CryptoThread#MAX_CRYPTO_BACKLOG_BYTES}
     * bytes waiting already. {@code ikeSasEstablished}: IKE SAs authenticated.
     * {@code ikeAuthFailures}: IKE_AUTH requests that failed authentication. {@code ikeDropped}:
     * IKE messages dropped by the responder. {@code rekeys}: IKE and Child SA rekeys.
     * {@code rekeysRefused}: CREATE_CHILD_SA requests refused because their device was rekeying too
     * often. {@code cookiesSent}: COOKIE challenges sent to IKE_SA_INIT requests under load.
     * {@code halfOpenEvicted}: half-open IKE SAs evicted to make room when every slot was taken.
     * {@code unknownSpiNotifies}: INVALID_IKE_SPI and INVALID_SPI hints sent for SAs Espresso
     * doesn't know, e.g. to clients still connected from before a restart. {@code tcpFlows}: open
     * TCP flows. {@code udpFlows}: open UDP flows. {@code tcpFlowsOpened}: TCP flows opened since
     * startup. {@code udpFlowsOpened}: UDP flows opened since startup. {@code netRefused}: client
     * packets the network stack refused.
     */
    public record Stats(
            int connected,
            int halfOpen,
            int addressesInUse,
            long bufferedBytes,
            long datagrams,
            long ikeMessages,
            long espPackets,
            long natKeepalives,
            long malformed,
            long espAuthFailures,
            long espReplays,
            long espDropped,
            long espOutsideSelectors,
            long sendDropped,
            long cryptoDropped,
            long ikeSasEstablished,
            long ikeAuthFailures,
            long ikeDropped,
            long rekeys,
            long rekeysRefused,
            long cookiesSent,
            long halfOpenEvicted,
            long unknownSpiNotifies,
            int tcpFlows,
            int udpFlows,
            long tcpFlowsOpened,
            long udpFlowsOpened,
            long netRefused) {

    }

    /**
     * One IKE SA, for the admin API.
     *
     * <p>{@code identity}: the client identity, once authenticated. {@code peer}: the client's
     * current address. {@code virtualIp}: the client's tunnel address. {@code state}: the SA state.
     * {@code suite}: the negotiated IKE algorithms. {@code mobike}: whether MOBIKE was negotiated.
     * {@code postQuantum}: whether a post-quantum preshared key (RFC 8784) is mixed into its keys.
     * {@code created}: when the SA was created. {@code idleSeconds}: seconds since the client was
     * last heard from. {@code children}: the Child SAs.
     */
    public record SaView(
            String identity,
            String peer,
            String virtualIp,
            String state,
            String suite,
            boolean mobike,
            boolean postQuantum,
            Instant created,
            long idleSeconds,
            List<Child> children) {

        /**
         * One Child SA.
         *
         * <p>{@code inboundSpi}: our SPI. {@code outboundSpi}: the client's SPI. {@code suite}: the
         * negotiated ESP algorithms. {@code retired}: whether a rekey has replaced it.
         * {@code packetsIn}: packets received. {@code bytesIn}: inner bytes received.
         * {@code packetsOut}: packets sent. {@code bytesOut}: inner bytes sent.
         */
        public record Child(
                String inboundSpi,
                String outboundSpi,
                String suite,
                boolean retired,
                long packetsIn,
                long bytesIn,
                long packetsOut,
                long bytesOut) {

        }

    }

}
