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

import com.google.common.collect.Lists;
import com.google.common.collect.Sets;
import io.netty.buffer.ByteBufUtil;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.DatagramPacket;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Set;

import static espresso.engine.crypto.Bytes.u16;

/**
 * One UDP flow from a VPN client, relayed through its own upstream socket so replies can be
 * matched back to the client's port ("NAT"). Only datagrams from the destination the client
 * sent to are relayed back. DNS responses relayed (from port 53) teach the stack the names behind
 * the addresses they give. Confined to the event loop.
 *
 * <p>The client keeps a flow open. What its server sends does too, but only for so long after the
 * client's last datagram ({@link #SERVER_ONLY_TIMEOUTS}): else a server could hold flows the
 * client was done with for as long as it kept sending, until the device had no more to open.
 */
final class UdpFlow {

    private static final int HEADER_LENGTH = 8;
    private static final int MAX_PENDING = 16;
    private static final int DNS_PORT = 53;
    private static final int QUIC_PORT = 443;
    private static final int ID_LENGTH = 2;

    /**
     * How many idle timeouts a flow stays open when only its server sends: 5 minutes at the default
     * of 60 s, for a stream its client only listens to.
     */
    /* package */ static final int SERVER_ONLY_TIMEOUTS = 5;

    /**
     * The most query IDs remembered for answers to take an added OPT record out of: a device
     * reuses its DNS socket for a few queries at a time.
     */
    private static final int MAX_TAGGED = 64;

    private final FlowManager stack_;
    private final FlowKey key_;
    private final BufferBudget.Device device_;
    private final BufferBudget.FlowKind kind_;
    private final InetSocketAddress upstream_;
    private final long idleTimeoutMillis_;
    // Whether to name the device in its DNS queries (ClientSubnet), and the IDs of those that got
    // an OPT record they didn't have, whose answers lose it again.
    private final boolean clientSubnet_;
    private final Set<Integer> optAdded_;
    private final List<byte[]> pending_;

    private Channel channel_;
    private boolean bound_;
    private long lastActivity_;
    private long lastFromClient_;
    private final long openedAt_;
    private long bytesFromClient_;
    private long bytesToClient_;

    /* package */ UdpFlow(
            final FlowManager stack,
            final FlowKey key,
            final BufferBudget.Device device,
            final BufferBudget.FlowKind kind,
            final InetSocketAddress upstream,
            final long idleTimeoutMillis,
            final boolean clientSubnet) {
        optAdded_ = Sets.newLinkedHashSet();
        pending_ = Lists.newArrayList();

        stack_ = stack;
        key_ = key;
        device_ = device;
        kind_ = kind;
        clientSubnet_ = clientSubnet;
        upstream_ = upstream;
        idleTimeoutMillis_ = idleTimeoutMillis;
        lastActivity_ = stack.now();
        lastFromClient_ = lastActivity_;
        openedAt_ = lastActivity_;
    }

    /* package */ FlowKey getKey() {
        return key_;
    }

    /**
     * The device whose flow limit this flow counts against.
     */
    /* package */ BufferBudget.Device getDevice() {
        return device_;
    }

    /**
     * What this flow was counted as against its device's limits when it opened.
     */
    /* package */ BufferBudget.FlowKind getKind() {
        return kind_;
    }

    /**
     * Whether nothing was sent either way for the idle timeout, or nothing by the client for
     * {@link #SERVER_ONLY_TIMEOUTS} of them.
     */
    /* package */ boolean isIdle(
            final long now) {
        return now - lastActivity_ > idleTimeoutMillis_
                || now - lastFromClient_ > SERVER_ONLY_TIMEOUTS * idleTimeoutMillis_;
    }

    /* package */ void open() {
        final ChannelFuture future = stack_.udpBootstrap(new UpstreamHandler()).bind(0);
        channel_ = future.channel();
        stack_.onLoop(future, f -> {
            if (!f.isSuccess()) {
                close();
                return;
            }

            bound_ = true;
            for (final byte[] payload : pending_) {
                write(payload);
            }

            pending_.clear();
        });
    }

    /**
     * Relays a datagram the client sent.
     */
    /* package */ void send(
            final byte[] payload) {
        lastActivity_ = stack_.now();
        lastFromClient_ = lastActivity_;
        bytesFromClient_ += payload.length;
        final byte[] outgoing = clientSubnet_ ? tag(payload) : payload;
        if (bound_) {
            write(outgoing);
        } else if (pending_.size() < MAX_PENDING) {
            pending_.add(outgoing);
        }
    }

    /* package */ boolean isDns() {
        return key_.remotePort() == DNS_PORT;
    }

    /**
     * What this flow is doing, for the live connections view.
     *
     * <p>{@code now}: the event loop's time. {@code resolvedName}: the name the client looked up
     * for this flow's address, or null.
     */
    /* package */ NetStack.Connection connection(
            final long now,
            final String resolvedName) {
        return new NetStack.Connection(key_.remotePort() == QUIC_PORT ? "QUIC" : "UDP", "open", key_.clientPort(),
                key_.remoteIp(), key_.remotePort(), resolvedName != null ? resolvedName : "",
                resolvedName != null ? NetStack.Connection.FROM_DNS : "", bytesFromClient_, bytesToClient_, -1L, -1L,
                0L, 0L, now - openedAt_, now - lastActivity_);
    }

    /* package */ void close() {
        if (channel_ != null && channel_.isOpen()) {
            channel_.close();
        }

        stack_.removeUdp(this);
    }

    /**
     * Builds an IPv4/UDP packet carrying {@code payload} back to the client.
     */
    /* package */ static byte[] buildPacket(
            final int source,
            final int sourcePort,
            final int destination,
            final int destinationPort,
            final byte[] payload,
            final int identification) {
        // One array for the whole packet: IPv4 header, UDP header, payload.
        final int length = HEADER_LENGTH + payload.length;
        final int udpOffset = Ipv4.MIN_HEADER_LENGTH;
        final byte[] packet = new byte[udpOffset + length];
        ByteBuffer.wrap(packet, udpOffset, HEADER_LENGTH)
                .putShort((short) sourcePort)
                .putShort((short) destinationPort)
                .putShort((short) length)
                .putShort((short) 0);
        System.arraycopy(payload, 0, packet, udpOffset + HEADER_LENGTH, payload.length);
        int checksum = Ipv4.checksum(packet, udpOffset, length,
                Ipv4.pseudoHeaderSum(source, destination, Ipv4.PROTOCOL_UDP, length));
        if (checksum == 0) {
            // RFC 768: a computed zero is sent as all ones; zero means "no checksum".
            checksum = 0xFFFF;
        }

        packet[udpOffset + 6] = (byte) (checksum >>> 8);
        packet[udpOffset + 7] = (byte) checksum;
        Ipv4.writeHeader(packet, Ipv4.PROTOCOL_UDP, source, destination, identification);

        return packet;
    }

    /**
     * A DNS query with the device named in it, remembering its ID if it got an OPT record.
     */
    private byte[] tag(
            final byte[] query) {
        final ClientSubnet.Tagged tagged = ClientSubnet.tag(query, key_.clientIp());
        if (tagged == null) {
            return query;
        }

        if (tagged.optAdded()) {
            if (optAdded_.size() >= MAX_TAGGED) {
                final Integer oldest = optAdded_.iterator().next();
                optAdded_.remove(oldest);
            }

            optAdded_.add(id(query));
        }

        return tagged.query();
    }

    private static int id(
            final byte[] message) {
        return u16(message, 0);
    }

    private void write(
            final byte[] payload) {
        if (channel_.isWritable()) {
            channel_.writeAndFlush(new DatagramPacket(Unpooled.wrappedBuffer(payload), upstream_));
        }
    }

    private final class UpstreamHandler extends SimpleChannelInboundHandler<DatagramPacket> {

        @Override
        protected void channelRead0(
                final ChannelHandlerContext ctx,
                final DatagramPacket packet) {
            if (!upstream_.equals(packet.sender())) {
                return;
            }

            lastActivity_ = stack_.now();
            final byte[] received = ByteBufUtil.getBytes(packet.content());
            // An answer to a query that got an OPT record from us loses it again.
            final byte[] payload = clientSubnet_ && received.length >= ID_LENGTH && optAdded_.remove(id(received))
                    ? ClientSubnet.withoutOpt(received) : received;
            bytesToClient_ += payload.length;
            if (isDns()) {
                stack_.learnHostnames(key_.clientIp(), payload);
            }

            stack_.toClient(key_.clientIp(), buildPacket(key_.remoteIp(), key_.remotePort(), key_.clientIp(),
                    key_.clientPort(), payload, stack_.nextIpId()));
        }

        @Override
        public void exceptionCaught(
                final ChannelHandlerContext ctx,
                final Throwable cause) {
            // E.g. ICMP port unreachable; the flow's idle timeout cleans up.
        }

    }

}
