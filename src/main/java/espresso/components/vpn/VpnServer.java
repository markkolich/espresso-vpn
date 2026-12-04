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
import com.google.common.collect.Lists;
import com.google.common.util.concurrent.ThreadFactoryBuilder;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import curacao.components.CuracaoComponent;
import espresso.components.clients.ClientsConfig;
import espresso.components.ike.IkeConfig;
import espresso.components.network.NetworkConfig;
import espresso.components.state.StateConfig;
import espresso.engine.crypto.CryptoException;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.UdpEncapsulation;
import espresso.engine.ike.sa.ChildSa;
import espresso.engine.ike.sa.IkeResponder;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.ike.sa.SaRegistry;
import espresso.engine.loop.NettyLoop;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.Protocol;
import espresso.engine.metrics.ThroughputMeter;
import espresso.engine.metrics.TrafficHistory;
import espresso.engine.loop.DatagramBatcher;
import espresso.engine.net.AddressPool;
import espresso.engine.net.Cidr;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import espresso.engine.state.StateFile;
import espresso.exceptions.EspressoException;
import espresso.util.AdminAddress;
import espresso.util.Logs;
import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBufUtil;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOption;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.epoll.EpollChannelOption;
import io.netty.channel.socket.DatagramPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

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

    private static final byte[] NON_ESP_MARKER = new byte[UdpEncapsulation.NON_ESP_MARKER_LENGTH];
    private static final int SEND_LOW_WATER_MARK = 512 * 1024;
    private static final int SEND_HIGH_WATER_MARK = 1024 * 1024;
    private static final long CALL_TIMEOUT_MILLIS = 5_000L;

    /**
     * The most packets waiting on one crypto thread. Past it they are dropped, like a full socket
     * buffer would (TCP inside retransmits), rather than queued without bound.
     */
    private static final int MAX_CRYPTO_BACKLOG = 8_192;

    /**
     * The most bytes waiting on one crypto thread, whatever the packet count: 16 MB, a few
     * seconds of the Pi's crypto at full speed (see {@link CryptoBacklog}).
     */
    private static final long MAX_CRYPTO_BACKLOG_BYTES = 16L * 1024 * 1024;

    /**
     * The largest ESP datagram accepted. A client sends one inner packet, at most its tunnel MTU
     * (iOS: about 1400 bytes), per ESP packet, plus about 60 bytes of ESP; anything far larger is
     * no client's, and decrypting it (or queueing it for a crypto thread) would only cost memory
     * and time. IKE messages on the same socket, which may be bigger, aren't ESP and aren't held
     * to this.
     */
    private static final int MAX_ESP_DATAGRAM = 4_096;

    /**
     * Socket buffers for the IKE/ESP sockets, so a burst of packets is queued rather than dropped
     * (a drop costs a TCP retransmission inside the tunnel). The OS caps these: on Linux raise
     * {@code net.core.rmem_max} and {@code wmem_max} to at least this to get all of it.
     */
    private static final int SOCKET_BUFFER_BYTES = 4 * 1024 * 1024;

    /**
     * Datagrams the ESP socket takes per {@code recvmmsg} under epoll.
     */
    private static final int RECEIVE_BATCH = 16;

    private final NettyLoop loop_;
    private final SaRegistry registry_;
    private final AddressPool pool_;
    private final NetStack netStack_;
    private final IkeResponder responder_;
    private final Activity activity_;
    private final Path stateDir_;
    private final ScheduledExecutorService stateSaver_;
    private final CryptoThread[] cryptoThreads_;
    private final Channel ikeChannel_;
    private final Channel natTraversalChannel_;
    private final DatagramBatcher ikeWriter_;
    private final DatagramBatcher natTraversalWriter_;

    private final Counters counters_ = new Counters();

    /**
     * The clients disabled from their pages: refused, however right their keys, until enabled
     * again. Kept in memory only, so a restart enables every client again. Changed only on the
     * event loop (with the disconnect it goes with), read from any thread.
     */
    private final Set<String> disabled_ = ConcurrentHashMap.newKeySet();

    @Injectable
    public VpnServer(
            final IkeConfig ikeConfig,
            final NetworkConfig networkConfig,
            final ClientsConfig clientsConfig,
            final StateConfig stateConfig) throws Exception {
        loop_ = new NettyLoop("espresso-vpn", networkConfig.isNativeTransport());
        if (networkConfig.isNativeTransport() && !loop_.isNativeTransport()) {
            LOG.info("Sockets use NIO: the native epoll transport is not available here ({})",
                    String.valueOf(NettyLoop.getNativeTransportUnavailability()));
        } else {
            LOG.info("Sockets use the {} transport", getTransport());
        }
        cryptoThreads_ = new CryptoThread[networkConfig.getThreads() - 1];
        for (int i = 0; i < cryptoThreads_.length; i++) {
            cryptoThreads_[i] = new CryptoThread(i);
        }
        registry_ = new SaRegistry();
        pool_ = new AddressPool(networkConfig.getPool());
        activity_ = new Activity(clientsConfig.getClients().stream().map(ClientsConfig.Client::id)
                .collect(ImmutableList.toImmutableList()), loop_, System::currentTimeMillis);
        stateDir_ = stateConfig.getDir();
        // What was kept from before a restart, before any device connects.
        restore();
        netStack_ = new NetStack(loop_, new NetStack.Settings(
                networkConfig.getPool(),
                networkConfig.getDnsUpstream(),
                networkConfig.getTcpMss(),
                networkConfig.getMaxFlowsPerClient(),
                (int) networkConfig.getConnectTimeout().toMillis(),
                networkConfig.getTcpIdleTimeout().toMillis(),
                networkConfig.getUdpIdleTimeout().toMillis(),
                networkConfig.getDnsIdleTimeout().toMillis(),
                networkConfig.getMaxBufferedBytes(),
                networkConfig.getMaxBufferedBytesPerDevice(),
                networkConfig.isDnsClientSubnet(),
                networkConfig.isAdminEnabled() ? AdminAddress::get : null,
                networkConfig.getForwards()), this::toClient, this::meterFor, this::identityOf);
        for (final NetStack.Forward forward : networkConfig.getForwards()) {
            for (final String client : forward.clients()) {
                if (clientsConfig.find(client).isEmpty()) {
                    throw new EspressoException("'espresso.network.forwards' port " + forward.port() + " is for '"
                            + client + "', which isn't in espresso.clients");
                }
            }
            LOG.info("Forwarding the gateway's TCP port {} to {}:{}{}", forward.port(),
                    forward.target().getAddress().getHostAddress(), forward.target().getPort(),
                    forward.clients().isEmpty() ? " for every device" : " for " + String.join(", ", forward.clients()));
        }
        if (networkConfig.isAdminEnabled()) {
            LOG.info("Devices on the VPN reach the admin API at http://{}/espresso/",
                    Ipv4.format(networkConfig.getPool().network() + 1));
        }
        responder_ = new IkeResponder(new IkeResponder.Settings(
                ikeConfig.getServerId(),
                id -> clientsConfig.find(id).map(c -> c.psk().getBytes(StandardCharsets.UTF_8)),
                ikeConfig.isMobike(),
                ikeConfig.getHalfOpenLimit(),
                ikeConfig.getHalfOpenTimeout().toMillis(),
                ikeConfig.getIdleTimeout().toMillis(),
                pool_.getGateway(),
                ikeConfig.getCookieThreshold(),
                ikeConfig.getHalfOpenPerAddress(),
                tunnelRoutes(networkConfig),
                id -> clientsConfig.find(id).flatMap(c -> c.ppkBytes()
                        .map(key -> new IkeResponder.Ppk(key, c.ppkRequired()))),
                clientsConfig.getClients().stream().anyMatch(c -> c.ppk() != null),
                ikeConfig.getKeyExchangeRate(),
                ikeConfig.getKeyExchangeRatePerAddress(),
                disabled_::contains),
                registry_, pool_, this::sendIke, loop_, netStack_::clientGone,
                activity_);

        try {
            ikeChannel_ = bind(ikeConfig.getBindAddress(), false, ikeConfig.getMaxDatagramSize());
            natTraversalChannel_ = bind(ikeConfig.getNatTraversalBindAddress(), true,
                    ikeConfig.getMaxDatagramSize());
        } catch (final Exception e) {
            stopCryptoThreads();
            loop_.shutdown();
            throw e;
        }
        ikeWriter_ = new DatagramBatcher(ikeChannel_, false);
        natTraversalWriter_ = new DatagramBatcher(natTraversalChannel_, loop_.isUdpGsoSupported());
        LOG.info("Server identity {}, {} client(s), pool {} (gateway {}), DNS via {}", ikeConfig.getServerId(),
                clientsConfig.getClients().size(), networkConfig.getPool(), Ipv4.format(pool_.getGateway()),
                networkConfig.getDnsUpstream());
        stateSaver_ = Executors.newSingleThreadScheduledExecutor(new ThreadFactoryBuilder()
                .setNameFormat("espresso-state").setDaemon(true).build());
        if (stateDir_ != null) {
            final long every = stateConfig.getSaveInterval().toMillis();
            stateSaver_.scheduleWithFixedDelay(this::save, every, every, TimeUnit.MILLISECONDS);
        }
    }

    private Channel bind(
            final InetSocketAddress address,
            final boolean natTraversal,
            final int maxDatagramSize) throws InterruptedException {
        final Bootstrap bootstrap = new Bootstrap()
                .group(loop_.getGroup())
                .channel(loop_.getDatagramChannel());
        if (natTraversal && loop_.isNativeTransport()) {
            // ESP: receive up to RECEIVE_BATCH datagrams per recvmmsg. Each gets a whole slot of
            // the largest size, because recvmmsg truncates what doesn't fit, and a large IKE
            // message (IP fragments the kernel reassembled) arrives here too.
            bootstrap.option(EpollChannelOption.MAX_DATAGRAM_PAYLOAD_SIZE, maxDatagramSize)
                    .option(ChannelOption.RECVBUF_ALLOCATOR,
                            new FixedRecvByteBufAllocator(maxDatagramSize * RECEIVE_BATCH));
        } else {
            bootstrap.option(ChannelOption.RECVBUF_ALLOCATOR, new FixedRecvByteBufAllocator(maxDatagramSize));
        }
        return bootstrap
                .option(ChannelOption.SO_RCVBUF, SOCKET_BUFFER_BYTES)
                .option(ChannelOption.SO_SNDBUF, SOCKET_BUFFER_BYTES)
                .option(ChannelOption.WRITE_BUFFER_WATER_MARK,
                        new WriteBufferWaterMark(SEND_LOW_WATER_MARK, SEND_HIGH_WATER_MARK))
                .handler(new DatagramHandler(natTraversal))
                .bind(address)
                .sync()
                .channel();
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
                ikeChannel_.close();
                natTraversalChannel_.close();
                return null;
            }, CALL_TIMEOUT_MILLIS);
            // Let a save under way finish, then save what's there now, once no device can connect.
            stateSaver_.shutdown();
            stateSaver_.awaitTermination(CALL_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
            save();
        } finally {
            stateSaver_.shutdownNow();
            stopCryptoThreads();
            loop_.shutdown();
        }
    }

    /**
     * Puts back the devices' activity, if kept, moved on by the time since it was saved. Anything
     * wrong with what was kept, and Espresso starts afresh.
     */
    private void restore() {
        if (stateDir_ == null) {
            return;
        }
        final long started = System.nanoTime();
        try {
            final Optional<StateFile.Snapshot> saved = StateFile.read(stateDir_);
            if (saved.isEmpty()) {
                LOG.info("Nothing kept in {}: starting afresh", stateDir_);
                return;
            }
            final StateFile.Snapshot state = saved.get();
            final Instant now = Instant.now();
            final long downMillis = Math.max(0L, now.toEpochMilli() - state.savedAt().toEpochMilli());
            final long elapsedMinutes = Math.max(0L, Math.floorDiv(now.toEpochMilli(), TrafficHistory.BUCKET_MILLIS)
                    - Math.floorDiv(state.savedAt().toEpochMilli(), TrafficHistory.BUCKET_MILLIS));
            final int devices = loop_.call(() -> activity_.restore(state.activity(), elapsedMinutes),
                    CALL_TIMEOUT_MILLIS);
            final String kept = String.format(Locale.US, "%.1f s", downMillis / 1_000.0);
            LOG.info("Restored {} device(s)' activity and the last 24 hours from {}, kept {} ago, in {} ms", devices,
                    stateDir_, kept, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        } catch (final Exception e) {
            LOG.warn("Couldn't restore what was kept in {} ({}): starting afresh", stateDir_, e.toString());
        }
    }

    /**
     * Saves the devices' activity, if it's kept: copied on the event loop, written here.
     */
    private synchronized void save() {
        if (stateDir_ == null) {
            return;
        }
        try {
            final Activity.Saved activity = loop_.call(activity_::save, CALL_TIMEOUT_MILLIS);
            StateFile.write(stateDir_, new StateFile.Snapshot(Instant.now(), activity));
        } catch (final Exception e) {
            LOG.warn("Couldn't save to {}: {}", stateDir_, e.toString());
        }
    }

    private void stopCryptoThreads() {
        for (final CryptoThread thread : cryptoThreads_) {
            thread.stop();
        }
    }

    // Receive path

    private void onDatagram(
            final byte[] datagram,
            final InetSocketAddress source,
            final boolean natTraversal) {
        counters_.datagrams_.increment();
        if (!natTraversal) {
            onIke(datagram, source, false);
            return;
        }
        switch (UdpEncapsulation.classify(ByteBuffer.wrap(datagram))) {
            case IKE -> onIke(Arrays.copyOfRange(datagram, UdpEncapsulation.NON_ESP_MARKER_LENGTH,
                    datagram.length), source, true);
            case ESP -> onEsp(datagram, source);
            case NAT_KEEPALIVE -> counters_.natKeepalives_.increment();
            default -> counters_.malformed_.increment();
        }
    }

    private void onIke(
            final byte[] message,
            final InetSocketAddress source,
            final boolean natTraversal) {
        if (message.length < IkeHeader.LENGTH) {
            counters_.malformed_.increment();
            return;
        }
        counters_.ikeMessages_.increment();
        responder_.onMessage(message, source, natTraversal);
    }

    private void onEsp(
            final byte[] packet,
            final InetSocketAddress source) {
        counters_.espPackets_.increment();
        if (packet.length > MAX_ESP_DATAGRAM) {
            counters_.malformed_.increment();
            return;
        }
        final int spi = ByteBuffer.wrap(packet).getInt();
        final ChildSa child = registry_.findChild(spi).orElse(null);
        if (child == null) {
            counters_.espDropped_.increment();
            responder_.onUnknownEsp(spi, source, packet.length);
            return;
        }
        if (cryptoThreads_.length > 0) {
            cryptoThreadFor(child).queueOpen(child, packet, source);
            return;
        }
        final ChildSa.Opened opened = open(child, packet);
        if (opened != null) {
            afterOpen(child, opened, source);
        }
    }

    /**
     * Authenticates and decrypts an ESP packet, on whichever thread {@code child} is confined to.
     *
     * @return the packet, or null (counted) if it failed authentication or was a replay
     */
    private ChildSa.Opened open(
            final ChildSa child,
            final byte[] packet) {
        final ChildSa.Opened opened;
        try {
            opened = child.open(packet, packet.length);
        } catch (final CryptoException e) {
            counters_.espAuthFailures_.increment();
            return null;
        }
        if (opened == null) {
            counters_.espReplays_.increment();
        }
        return opened;
    }

    /**
     * What to do with an authentic ESP packet, on the event loop.
     */
    private void afterOpen(
            final ChildSa child,
            final ChildSa.Opened opened,
            final InetSocketAddress source) {
        final IkeSa owner = child.getOwner();
        if (owner.getState() == IkeSa.State.DELETED) {
            return;
        }
        if (opened.newest()) {
            // Authentic and the newest yet: follow the client's NAT mapping (RFC 3948 / RFC 7296
            // 2.23). A late packet, reordered or delayed and replayed by someone on the path,
            // must not move the tunnel back to where the client used to be.
            owner.updatePeer(source, true, loop_.now());
        } else {
            owner.touch(loop_.now());
        }
        if (opened.content() == ChildSa.Content.IPV4 && owner.getVirtualIp() != 0) {
            activity_.received(owner.getIdentity(), opened.packet().length, Protocol.of(opened.packet(), true));
            if (!child.allowsDestination(Ipv4.destination(opened.packet()))) {
                counters_.espOutsideSelectors_.increment();
                return;
            }
            netStack_.onPacket(owner.getVirtualIp(), opened.packet());
        }
    }

    /**
     * The configured routes plus the pool, unless a route already covers it: clients reach the
     * gateway (ping and DNS) through the tunnel even when it is split.
     */
    private static List<Cidr> tunnelRoutes(
            final NetworkConfig networkConfig) {
        final List<Cidr> routes = networkConfig.getRoutes();
        final Cidr pool = networkConfig.getPool();
        final List<Cidr> withPool = routes.stream().anyMatch(route -> route.covers(pool))
                ? routes : ImmutableList.<Cidr>builder().addAll(routes).add(pool).build();
        LOG.info("Clients send {} through the tunnel", withPool);
        return withPool;
    }

    // Send path

    private void toClient(
            final int clientIp,
            final byte[] packet) {
        final IkeSa sa = registry_.findByVirtualIp(clientIp).orElse(null);
        final ChildSa child = sa != null ? sa.currentChild().orElse(null) : null;
        if (child == null) {
            counters_.sendDropped_.increment();
            return;
        }
        if (cryptoThreads_.length > 0) {
            cryptoThreadFor(child).queueSeal(sa, child, packet);
            return;
        }
        final byte[] esp = child.seal(packet);
        if (esp != null) {
            sendSealed(sa, esp, packet.length, Protocol.of(packet, false));
        }
    }

    /**
     * Where a new TCP flow's measurements go: the activity of the client with that virtual IP.
     */
    private String identityOf(
            final int clientIp) {
        return registry_.findByVirtualIp(clientIp).map(IkeSa::getIdentity).orElse(null);
    }

    private NetStack.Meter meterFor(
            final int clientIp) {
        return activity_.meter(registry_.findByVirtualIp(clientIp).map(IkeSa::getIdentity).orElse(null));
    }

    /**
     * Sends a sealed ESP packet to the client's current address, on the event loop.
     *
     * @param length the inner packet's length
     * @param protocol what the inner packet is
     */
    private void sendSealed(
            final IkeSa sa,
            final byte[] esp,
            final int length,
            final Protocol protocol) {
        activity_.sent(sa.getIdentity(), length, protocol);
        send(natTraversalChannel_, natTraversalWriter_, esp, sa.getPeer());
    }

    private CryptoThread cryptoThreadFor(
            final ChildSa child) {
        return cryptoThreads_[Math.floorMod(child.getInboundSpi(), cryptoThreads_.length)];
    }

    private void sendIke(
            final byte[] message,
            final InetSocketAddress to,
            final boolean natTraversal) {
        if (natTraversal) {
            final byte[] marked = new byte[NON_ESP_MARKER.length + message.length];
            System.arraycopy(message, 0, marked, NON_ESP_MARKER.length, message.length);
            send(natTraversalChannel_, natTraversalWriter_, marked, to);
        } else {
            send(ikeChannel_, ikeWriter_, message, to);
        }
    }

    /**
     * Sends on the event loop, after the current task with the rest of its burst (see
     * {@link DatagramBatcher}): under epoll in one {@code sendmmsg}, runs of full-size ESP as
     * UDP GSO.
     */
    private void send(
            final Channel channel,
            final DatagramBatcher writer,
            final byte[] datagram,
            final InetSocketAddress to) {
        if (!channel.isWritable()) {
            // UDP: shed load rather than queue without bound; TCP inside will retransmit.
            counters_.sendDropped_.increment();
            return;
        }
        writer.send(datagram, to);
    }

    // Disabling and enabling a client

    /**
     * Disables or enables a configured client. Disabled, it is disconnected at once (every IKE
     * SA, Child SA, virtual IP and open connection of it gone) and refused from then on, until
     * enabled again or Espresso restarts. Enabled, it may connect again; it isn't connected by
     * this. Doing either twice changes nothing more.
     *
     * @param id a configured client's identity
     * @return whether it is enabled now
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

    // Status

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
        return loop_.call(() -> new long[] {natTraversalWriter_.getGsoSends(), natTraversalWriter_.getGsoDatagrams()},
                CALL_TIMEOUT_MILLIS);
    }

    public InetSocketAddress getListenAddress() {
        return (InetSocketAddress) ikeChannel_.localAddress();
    }

    public InetSocketAddress getNatTraversalListenAddress() {
        return (InetSocketAddress) natTraversalChannel_.localAddress();
    }

    public Stats getStats() throws Exception {
        final IkeResponder.Stats ike = responder_.getStats();
        final NetStack.Stats net = netStack_.getStats();
        // The live SA counts come from the registry, which only the event loop may read.
        final long[] live = loop_.call(() -> new long[] {countConnected(), registry_.halfOpenCount(), pool_.inUse(),
                netStack_.getBufferedBytes()}, CALL_TIMEOUT_MILLIS);
        return new Stats(
                (int) live[0],
                (int) live[1],
                (int) live[2],
                live[3],
                counters_.datagrams_.sum(),
                counters_.ikeMessages_.sum(),
                counters_.espPackets_.sum(),
                counters_.natKeepalives_.sum(),
                counters_.malformed_.sum(),
                counters_.espAuthFailures_.sum(),
                counters_.espReplays_.sum(),
                counters_.espDropped_.sum(),
                counters_.espOutsideSelectors_.sum(),
                counters_.sendDropped_.sum(),
                counters_.cryptoDropped_.sum(),
                ike.getEstablished(),
                ike.getAuthFailures(),
                ike.getDropped(),
                ike.getRekeys(),
                ike.getRekeysRefused(),
                ike.getCookiesSent(),
                ike.getHalfOpenEvicted(),
                ike.getUnknownSpiNotifies(),
                net.getTcpFlows(),
                net.getUdpFlows(),
                net.getTcpFlowsOpened(),
                net.getUdpFlowsOpened(),
                net.getRefused());
    }

    /**
     * Each of {@code espresso.network.forwards}, with its use since startup.
     */
    public List<NetStack.ForwardStats> getForwardStats() throws Exception {
        return loop_.call(netStack_::forwardStats, CALL_TIMEOUT_MILLIS);
    }

    /**
     * The gateway's address inside the tunnel, e.g. 192.168.3.1.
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

    private int countConnected() {
        return (int) registry_.all().stream()
                .filter(sa -> sa.getState() == IkeSa.State.ESTABLISHED)
                .count();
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

    /**
     * A client's open connections right now, over each of its tunnels (a rekey briefly leaves
     * two), its DNS lookups in flight, and the packets it sent that weren't relayed.
     *
     * @param connections the connections, TCP then UDP
     * @param dnsLookups DNS lookups in flight, which the connections leave out
     * @param refused the last {@link Activity#MAX_REFUSED} kinds of packet not relayed, newest first
     */
    public record Connections(
            List<NetStack.Connection> connections,
            int dnsLookups,
            List<Activity.Refused> refused) {

    }

    /**
     * What the server has seen since startup, plus the live SA counts.
     *
     * @param connected clients connected right now (established IKE SAs, excluding ones just
     *     replaced by a rekey)
     * @param halfOpen IKE SAs past IKE_SA_INIT but not (yet) authenticated; each expires after
     *     {@code espresso.ike.half-open-timeout}
     * @param addressesInUse virtual IPs allocated from the pool
     * @param bufferedBytes TCP buffer memory the network stack holds right now, both directions
     * @param datagrams every datagram received, on either port
     * @param ikeMessages IKE messages handed to the responder
     * @param espPackets UDP encapsulated ESP packets
     * @param natKeepalives NAT-keepalives (RFC 3948)
     * @param malformed datagrams too short, ESP too large, or of no known kind
     * @param espAuthFailures ESP packets that failed authentication
     * @param espReplays ESP packets rejected by the replay window
     * @param espDropped ESP packets for an unknown SPI
     * @param espOutsideSelectors authentic ESP packets to a destination outside the tunnel's
     *     routes (TSr), e.g. past a split tunnel
     * @param sendDropped packets not sent, because there was no SA or the socket was backed up
     * @param cryptoDropped packets dropped because a crypto thread had {@link #MAX_CRYPTO_BACKLOG}
     *     packets or {@link #MAX_CRYPTO_BACKLOG_BYTES} bytes waiting already
     * @param ikeSasEstablished IKE SAs authenticated
     * @param ikeAuthFailures IKE_AUTH requests that failed authentication
     * @param ikeDropped IKE messages dropped by the responder
     * @param rekeys IKE and Child SA rekeys
     * @param rekeysRefused CREATE_CHILD_SA requests refused because their device was rekeying too
     *     often
     * @param cookiesSent COOKIE challenges sent to IKE_SA_INIT requests under load
     * @param halfOpenEvicted half-open IKE SAs evicted to make room when every slot was taken
     * @param unknownSpiNotifies INVALID_IKE_SPI and INVALID_SPI hints sent for SAs Espresso doesn't
     *     know, e.g. to clients still connected from before a restart
     * @param tcpFlows open TCP flows
     * @param udpFlows open UDP flows
     * @param tcpFlowsOpened TCP flows opened since startup
     * @param udpFlowsOpened UDP flows opened since startup
     * @param netRefused client packets the network stack refused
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
     * @param identity the client identity, once authenticated
     * @param peer the client's current address
     * @param virtualIp the client's tunnel address
     * @param state the SA state
     * @param suite the negotiated IKE algorithms
     * @param mobike whether MOBIKE was negotiated
     * @param postQuantum whether a post-quantum preshared key (RFC 8784) is mixed into its keys
     * @param created when the SA was created
     * @param idleSeconds seconds since the client was last heard from
     * @param children the Child SAs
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
         * @param inboundSpi our SPI
         * @param outboundSpi the client's SPI
         * @param suite the negotiated ESP algorithms
         * @param retired whether a rekey has replaced it
         * @param packetsIn packets received
         * @param bytesIn inner bytes received
         * @param packetsOut packets sent
         * @param bytesOut inner bytes sent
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

    private static final class Counters {

        private final LongAdder datagrams_ = new LongAdder();
        private final LongAdder ikeMessages_ = new LongAdder();
        private final LongAdder espPackets_ = new LongAdder();
        private final LongAdder natKeepalives_ = new LongAdder();
        private final LongAdder malformed_ = new LongAdder();
        private final LongAdder espAuthFailures_ = new LongAdder();
        private final LongAdder espReplays_ = new LongAdder();
        private final LongAdder espDropped_ = new LongAdder();
        private final LongAdder espOutsideSelectors_ = new LongAdder();
        private final LongAdder sendDropped_ = new LongAdder();
        private final LongAdder cryptoDropped_ = new LongAdder();

    }

    /**
     * One crypto thread: seals and opens ESP for the Child SAs pinned to it. The event loop queues
     * work and hands it over in one batch per loop iteration; the crypto thread hands the results
     * back the same way, and the loop does everything else with them.
     */
    private final class CryptoThread {

        private final ExecutorService executor_;
        private final CryptoBacklog backlog_ = new CryptoBacklog(MAX_CRYPTO_BACKLOG, MAX_CRYPTO_BACKLOG_BYTES);

        // Event loop only.
        private List<Inbound> inbound_ = Lists.newArrayList();
        private List<Outbound> outbound_ = Lists.newArrayList();
        private boolean flushScheduled_;

        private CryptoThread(
                final int index) {
            executor_ = Executors.newSingleThreadExecutor(new ThreadFactoryBuilder()
                    .setNameFormat("espresso-crypto-" + index)
                    .setDaemon(true)
                    .build());
        }

        private void queueOpen(
                final ChildSa child,
                final byte[] packet,
                final InetSocketAddress source) {
            if (reserve(packet.length)) {
                inbound_.add(new Inbound(child, packet, source));
                scheduleFlush();
            }
        }

        private void queueSeal(
                final IkeSa sa,
                final ChildSa child,
                final byte[] packet) {
            if (reserve(packet.length)) {
                outbound_.add(new Outbound(sa, child, packet));
                scheduleFlush();
            }
        }

        private boolean reserve(
                final int length) {
            if (!backlog_.reserve(length)) {
                counters_.cryptoDropped_.increment();
                return false;
            }
            return true;
        }

        /**
         * Hands this iteration's packets over once the loop has read what it can, so a burst
         * crosses threads as one batch rather than packet by packet.
         */
        private void scheduleFlush() {
            if (!flushScheduled_) {
                flushScheduled_ = true;
                loop_.execute(this::flush);
            }
        }

        private void flush() {
            flushScheduled_ = false;
            final List<Inbound> inbound = inbound_;
            final List<Outbound> outbound = outbound_;
            inbound_ = Lists.newArrayList();
            outbound_ = Lists.newArrayList();
            final long bytes = inbound.stream().mapToLong(job -> job.packet().length).sum()
                    + outbound.stream().mapToLong(job -> job.packet().length).sum();
            try {
                executor_.execute(() -> process(inbound, outbound, bytes));
            } catch (final RejectedExecutionException e) {
                // Shutting down.
                backlog_.release(inbound.size() + outbound.size(), bytes);
            }
        }

        /**
         * On the crypto thread.
         */
        private void process(
                final List<Inbound> inbound,
                final List<Outbound> outbound,
                final long bytes) {
            final List<OpenedPacket> opened = Lists.newArrayListWithCapacity(inbound.size());
            for (final Inbound job : inbound) {
                try {
                    final ChildSa.Opened packet = open(job.child(), job.packet());
                    if (packet != null) {
                        opened.add(new OpenedPacket(job.child(), packet, job.source()));
                    }
                } catch (final RuntimeException e) {
                    counters_.malformed_.increment();
                    LOG.warn("Failed to open ESP from {}", job.source(), e);
                }
            }
            final List<SealedPacket> sealed = Lists.newArrayListWithCapacity(outbound.size());
            for (final Outbound job : outbound) {
                try {
                    final byte[] esp = job.child().seal(job.packet());
                    if (esp != null) {
                        sealed.add(new SealedPacket(job.sa(), esp, job.packet().length,
                                Protocol.of(job.packet(), false)));
                    }
                } catch (final RuntimeException e) {
                    counters_.sendDropped_.increment();
                    LOG.warn("Failed to seal ESP for {}", job.sa(), e);
                }
            }
            backlog_.release(inbound.size() + outbound.size(), bytes);
            if (opened.isEmpty() && sealed.isEmpty()) {
                return;
            }
            try {
                loop_.execute(() -> deliver(opened, sealed));
            } catch (final RejectedExecutionException e) {
                // Shutting down.
            }
        }

        /**
         * Back on the event loop.
         */
        private void deliver(
                final List<OpenedPacket> opened,
                final List<SealedPacket> sealed) {
            for (final OpenedPacket packet : opened) {
                try {
                    afterOpen(packet.child(), packet.opened(), packet.source());
                } catch (final RuntimeException e) {
                    counters_.malformed_.increment();
                    LOG.warn("Failed to handle ESP from {}", packet.source(), e);
                }
            }
            for (final SealedPacket packet : sealed) {
                sendSealed(packet.sa(), packet.esp(), packet.length(), packet.protocol());
            }
        }

        private void stop() {
            executor_.shutdownNow();
            try {
                executor_.awaitTermination(CALL_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
            } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

    }

    private record Inbound(
            ChildSa child,
            byte[] packet,
            InetSocketAddress source) {

    }

    private record Outbound(
            IkeSa sa,
            ChildSa child,
            byte[] packet) {

    }

    private record OpenedPacket(
            ChildSa child,
            ChildSa.Opened opened,
            InetSocketAddress source) {

    }

    private record SealedPacket(
            IkeSa sa,
            byte[] esp,
            int length,
            Protocol protocol) {

    }

    private final class DatagramHandler extends SimpleChannelInboundHandler<DatagramPacket> {

        private final boolean natTraversal_;

        private DatagramHandler(
                final boolean natTraversal) {
            natTraversal_ = natTraversal;
        }

        @Override
        protected void channelRead0(
                final ChannelHandlerContext ctx,
                final DatagramPacket packet) {
            try {
                onDatagram(ByteBufUtil.getBytes(packet.content()), packet.sender(), natTraversal_);
            } catch (final RuntimeException e) {
                // Nothing received may take the listener down.
                counters_.malformed_.increment();
                LOG.warn("Failed to handle datagram from {}", packet.sender(), e);
            }
        }

        @Override
        public void exceptionCaught(
                final ChannelHandlerContext ctx,
                final Throwable cause) {
            LOG.debug("Socket error on {}: {}", ctx.channel().localAddress(), cause.getMessage());
        }

    }

}
