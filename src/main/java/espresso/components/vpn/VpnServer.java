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
import espresso.crypto.CryptoException;
import espresso.ike.IkeHeader;
import espresso.ike.UdpEncapsulation;
import espresso.ike.sa.ChildSa;
import espresso.ike.sa.IkeResponder;
import espresso.ike.sa.IkeSa;
import espresso.ike.sa.SaRegistry;
import espresso.loop.NettyLoop;
import espresso.net.AddressPool;
import espresso.net.Ipv4;
import espresso.net.NetStack;
import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBufUtil;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOption;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.nio.NioDatagramChannel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.LongAdder;

/**
 * The VPN server: the two UDP listeners (IKE on 500, NAT-T on 4500), the IKE responder, ESP,
 * and the userspace network stack, all on one Netty event loop.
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
     * Socket buffers for the IKE/ESP sockets, so a burst of packets is queued rather than dropped
     * (a drop costs a TCP retransmission inside the tunnel). The OS caps these: on Linux raise
     * {@code net.core.rmem_max} and {@code wmem_max} to at least this to get all of it.
     */
    private static final int SOCKET_BUFFER_BYTES = 4 * 1024 * 1024;

    private final NettyLoop loop_;
    private final SaRegistry registry_;
    private final AddressPool pool_;
    private final NetStack netStack_;
    private final IkeResponder responder_;
    private final Channel ikeChannel_;
    private final Channel natTraversalChannel_;

    private final Counters counters_ = new Counters();

    @Injectable
    public VpnServer(
            final IkeConfig ikeConfig,
            final NetworkConfig networkConfig,
            final ClientsConfig clientsConfig) throws Exception {
        loop_ = new NettyLoop("espresso-vpn");
        registry_ = new SaRegistry();
        pool_ = new AddressPool(networkConfig.getPool());
        netStack_ = new NetStack(loop_, new NetStack.Settings(
                networkConfig.getPool(),
                networkConfig.getDnsUpstream(),
                networkConfig.getTcpMss(),
                networkConfig.getMaxFlowsPerClient(),
                (int) networkConfig.getConnectTimeout().toMillis(),
                networkConfig.getTcpIdleTimeout().toMillis(),
                networkConfig.getUdpIdleTimeout().toMillis(),
                networkConfig.getDnsIdleTimeout().toMillis(),
                networkConfig.getMaxBufferedBytes()), this::toClient);
        responder_ = new IkeResponder(new IkeResponder.Settings(
                ikeConfig.getServerId(),
                id -> clientsConfig.find(id).map(c -> c.psk().getBytes(StandardCharsets.UTF_8)),
                ikeConfig.isMobike(),
                ikeConfig.getHalfOpenLimit(),
                ikeConfig.getHalfOpenTimeout().toMillis(),
                ikeConfig.getIdleTimeout().toMillis(),
                pool_.getGateway(),
                ikeConfig.getCookieThreshold(),
                ikeConfig.getHalfOpenPerAddress()), registry_, pool_, this::sendIke, loop_, netStack_::clientGone);

        try {
            ikeChannel_ = bind(ikeConfig.getBindAddress(), false, ikeConfig.getMaxDatagramSize());
            natTraversalChannel_ = bind(ikeConfig.getNatTraversalBindAddress(), true,
                    ikeConfig.getMaxDatagramSize());
        } catch (final Exception e) {
            loop_.shutdown();
            throw e;
        }
        LOG.info("Server identity {}, {} client(s), pool {} (gateway {}), DNS via {}", ikeConfig.getServerId(),
                clientsConfig.getClients().size(), networkConfig.getPool(), Ipv4.format(pool_.getGateway()),
                networkConfig.getDnsUpstream());
    }

    private Channel bind(
            final InetSocketAddress address,
            final boolean natTraversal,
            final int maxDatagramSize) throws InterruptedException {
        return new Bootstrap()
                .group(loop_.getGroup())
                .channel(NioDatagramChannel.class)
                .option(ChannelOption.RECVBUF_ALLOCATOR, new FixedRecvByteBufAllocator(maxDatagramSize))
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
        } finally {
            loop_.shutdown();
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
        final int spi = ByteBuffer.wrap(packet).getInt();
        final ChildSa child = registry_.findChild(spi).orElse(null);
        if (child == null) {
            counters_.espDropped_.increment();
            return;
        }
        final ChildSa.Opened opened;
        try {
            opened = child.open(packet, packet.length);
        } catch (final CryptoException e) {
            counters_.espAuthFailures_.increment();
            return;
        }
        if (opened == null) {
            counters_.espReplays_.increment();
            return;
        }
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
            netStack_.onPacket(owner.getVirtualIp(), opened.packet());
        }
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
        final byte[] esp = child.seal(packet);
        if (esp != null) {
            send(natTraversalChannel_, esp, sa.getPeer());
        }
    }

    private void sendIke(
            final byte[] message,
            final InetSocketAddress to,
            final boolean natTraversal) {
        if (natTraversal) {
            final byte[] marked = new byte[NON_ESP_MARKER.length + message.length];
            System.arraycopy(message, 0, marked, NON_ESP_MARKER.length, message.length);
            send(natTraversalChannel_, marked, to);
        } else {
            send(ikeChannel_, message, to);
        }
    }

    private void send(
            final Channel channel,
            final byte[] datagram,
            final InetSocketAddress to) {
        if (!channel.isWritable()) {
            // UDP: shed load rather than queue without bound; TCP inside will retransmit.
            counters_.sendDropped_.increment();
            return;
        }
        channel.writeAndFlush(new DatagramPacket(Unpooled.wrappedBuffer(datagram), to));
    }

    // Status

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
                counters_.sendDropped_.sum(),
                ike.getEstablished(),
                ike.getAuthFailures(),
                ike.getDropped(),
                ike.getRekeys(),
                ike.getCookiesSent(),
                net.getTcpFlows(),
                net.getUdpFlows(),
                net.getTcpFlowsOpened(),
                net.getUdpFlowsOpened(),
                net.getRefused());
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
     * What the server has seen since startup, plus the live SA counts.
     *
     * @param connected clients connected right now (established IKE SAs, excluding ones just
     *     replaced by a rekey)
     * @param halfOpen IKE SAs past IKE_SA_INIT but not (yet) authenticated; each expires after
     *     {@code espresso.ike.half-open-timeout}
     * @param addressesInUse virtual IPs allocated from the pool
     * @param bufferedBytes TCP data the network stack holds right now, both directions
     * @param datagrams every datagram received, on either port
     * @param ikeMessages IKE messages handed to the responder
     * @param espPackets UDP encapsulated ESP packets
     * @param natKeepalives NAT-keepalives (RFC 3948)
     * @param malformed datagrams too short or of no known kind
     * @param espAuthFailures ESP packets that failed authentication
     * @param espReplays ESP packets rejected by the replay window
     * @param espDropped ESP packets for an unknown SPI
     * @param sendDropped packets not sent, because there was no SA or the socket was backed up
     * @param ikeSasEstablished IKE SAs authenticated
     * @param ikeAuthFailures IKE_AUTH requests that failed authentication
     * @param ikeDropped IKE messages dropped by the responder
     * @param rekeys IKE and Child SA rekeys
     * @param cookiesSent COOKIE challenges sent to IKE_SA_INIT requests under load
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
            long sendDropped,
            long ikeSasEstablished,
            long ikeAuthFailures,
            long ikeDropped,
            long rekeys,
            long cookiesSent,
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
        private final LongAdder sendDropped_ = new LongAdder();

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
