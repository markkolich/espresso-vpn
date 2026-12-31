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

package espresso.components.vpn;

import espresso.components.ike.IkeConfig;
import espresso.engine.crypto.CryptoException;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.UdpEncapsulation;
import espresso.engine.ike.sa.ChildSa;
import espresso.engine.ike.sa.IkeResponder;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.ike.sa.SaRegistry;
import espresso.engine.loop.DatagramBatcher;
import espresso.engine.loop.NettyLoop;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.Protocol;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelOption;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.epoll.EpollChannelOption;

import javax.annotation.Nullable;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.LongAdder;

/**
 * The {@link VpnServer}'s datapath: its two UDP sockets (IKE on 500, NAT-T on 4500), what arrives
 * on them (IKE messages for the {@link IkeResponder}; ESP, opened, for the {@link NetStack}), and
 * what goes back (IKE responses, and the stack's packets sealed as ESP). With crypto threads, a
 * Child SA's ESP is opened and sealed on the one it is pinned to ({@link CryptoThread}). The
 * counters are read from any thread; everything else is the event loop's.
 */
final class VpnDatapath {

    private static final byte[] NON_ESP_MARKER = new byte[UdpEncapsulation.NON_ESP_MARKER_LENGTH];
    private static final int SEND_LOW_WATER_MARK = 512 * 1024;
    private static final int SEND_HIGH_WATER_MARK = 1024 * 1024;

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
    private final Activity activity_;
    private final CryptoThread[] cryptoThreads_;
    private final Counters counters_;

    // Set once, by listen(), before either socket can receive anything.
    private IkeResponder responder_;
    private NetStack netStack_;
    private Channel ikeChannel_;
    private Channel natTraversalChannel_;
    private DatagramBatcher ikeWriter_;
    private DatagramBatcher natTraversalWriter_;

    /* package */ VpnDatapath(
            final NettyLoop loop,
            final SaRegistry registry,
            final Activity activity,
            final int threads) {
        counters_ = new Counters();

        loop_ = loop;
        registry_ = registry;
        activity_ = activity;
        cryptoThreads_ = new CryptoThread[threads - 1];
        for (int i = 0; i < cryptoThreads_.length; i++) {
            cryptoThreads_[i] = new CryptoThread(this, loop, i);
        }
    }

    /**
     * Binds the two UDP sockets, so a port in use fails startup, with IKE messages going to
     * {@code responder} and the packets clients send to {@code netStack}.
     */
    /* package */ void listen(
            final IkeResponder responder,
            final NetStack netStack,
            final IkeConfig ikeConfig) throws InterruptedException {
        responder_ = responder;
        netStack_ = netStack;
        ikeChannel_ = bind(ikeConfig.getBindAddress(), false, ikeConfig.getMaxDatagramSize());
        natTraversalChannel_ = bind(ikeConfig.getNatTraversalBindAddress(), true,
                ikeConfig.getMaxDatagramSize());
        ikeWriter_ = new DatagramBatcher(ikeChannel_, false);
        natTraversalWriter_ = new DatagramBatcher(natTraversalChannel_, loop_.isUdpGsoSupported());
    }

    /* package */ InetSocketAddress getListenAddress() {
        return (InetSocketAddress) ikeChannel_.localAddress();
    }

    /* package */ InetSocketAddress getNatTraversalListenAddress() {
        return (InetSocketAddress) natTraversalChannel_.localAddress();
    }

    /**
     * The UDP GSO sends on the ESP socket so far, and the datagrams they carried. On the event
     * loop.
     */
    /* package */ long[] getGsoSends() {
        return new long[] {natTraversalWriter_.getGsoSends(), natTraversalWriter_.getGsoDatagrams()};
    }

    /**
     * Closes both sockets. On the event loop.
     */
    /* package */ void close() {
        ikeChannel_.close();
        natTraversalChannel_.close();
    }

    /* package */ void stopCryptoThreads() {
        for (final CryptoThread thread : cryptoThreads_) {
            thread.stop();
        }
    }

    /**
     * The server's counters, with the live SA counts and the responder's and network stack's.
     */
    /* package */ VpnServer.Stats stats(
            final long[] live,
            final IkeResponder.Stats ike,
            final NetStack.Stats net) {
        return new VpnServer.Stats(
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
                ike.getHalfOpenRefused(),
                ike.getKeyExchangeCeilingRefused(),
                ike.getUnknownSpiNotifies(),
                net.getTcpFlows(),
                net.getUdpFlows(),
                net.getTcpFlowsOpened(),
                net.getUdpFlowsOpened(),
                net.getRefused());
    }

    /* package */ void countCryptoDropped() {
        counters_.cryptoDropped_.increment();
    }

    /* package */ void countMalformed() {
        counters_.malformed_.increment();
    }

    /* package */ void countSendDropped() {
        counters_.sendDropped_.increment();
    }

    /* package */ void onDatagram(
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

    /**
     * Authenticates and decrypts an ESP packet, on whichever thread {@code child} is confined to.
     *
     * <p>Returns the packet, or null (counted) if it failed authentication or was a replay.
     */
    @Nullable
    /* package */ ChildSa.Opened open(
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
    /* package */ void afterOpen(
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
            // must not move the tunnel back to where the client used to be, nor may one sent to
            // the network it just left with MOBIKE.
            owner.followEsp(source, loop_.now());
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

    /* package */ void toClient(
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
    /* package */ String identityOf(
            final int clientIp) {
        return registry_.findByVirtualIp(clientIp).map(IkeSa::getIdentity).orElse(null);
    }

    /* package */ NetStack.Meter meterFor(
            final int clientIp) {
        final String identity = registry_.findByVirtualIp(clientIp).map(IkeSa::getIdentity).orElse(null);
        return activity_.meter(identity);
    }

    /**
     * Sends a sealed ESP packet to the client's current address, on the event loop.
     *
     * <p>{@code length}: the inner packet's length. {@code protocol}: what the inner packet is.
     */
    /* package */ void sendSealed(
            final IkeSa sa,
            final byte[] esp,
            final int length,
            final Protocol protocol) {
        activity_.sent(sa.getIdentity(), length, protocol);
        send(natTraversalChannel_, natTraversalWriter_, esp, sa.getPeer());
    }

    /* package */ void sendIke(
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
                .handler(new DatagramHandler(this, natTraversal))
                .bind(address)
                .sync()
                .channel();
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

    private CryptoThread cryptoThreadFor(
            final ChildSa child) {
        return cryptoThreads_[Math.floorMod(child.getInboundSpi(), cryptoThreads_.length)];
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

    private static final class Counters {

        private final LongAdder datagrams_;
        private final LongAdder ikeMessages_;
        private final LongAdder espPackets_;
        private final LongAdder natKeepalives_;
        private final LongAdder malformed_;
        private final LongAdder espAuthFailures_;
        private final LongAdder espReplays_;
        private final LongAdder espDropped_;
        private final LongAdder espOutsideSelectors_;
        private final LongAdder sendDropped_;
        private final LongAdder cryptoDropped_;

        private Counters() {
            datagrams_ = new LongAdder();
            ikeMessages_ = new LongAdder();
            espPackets_ = new LongAdder();
            natKeepalives_ = new LongAdder();
            malformed_ = new LongAdder();
            espAuthFailures_ = new LongAdder();
            espReplays_ = new LongAdder();
            espDropped_ = new LongAdder();
            espOutsideSelectors_ = new LongAdder();
            sendDropped_ = new LongAdder();
            cryptoDropped_ = new LongAdder();
        }

    }

}
