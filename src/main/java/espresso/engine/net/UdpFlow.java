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

import com.google.common.collect.Lists;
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

/**
 * One UDP flow from a VPN client, relayed through its own upstream socket so replies can be
 * matched back to the client's port ("NAT"). Only datagrams from the destination the client
 * sent to are relayed back. Confined to the event loop.
 */
final class UdpFlow {

    private static final int HEADER_LENGTH = 8;
    private static final int MAX_PENDING = 16;

    private final NetStack stack_;
    private final FlowKey key_;
    private final InetSocketAddress upstream_;
    private final long idleTimeoutMillis_;
    private final List<byte[]> pending_ = Lists.newArrayList();

    private Channel channel_;
    private boolean bound_;
    private long lastActivity_;

    /* package */ UdpFlow(
            final NetStack stack,
            final FlowKey key,
            final InetSocketAddress upstream,
            final long idleTimeoutMillis) {
        stack_ = stack;
        key_ = key;
        upstream_ = upstream;
        idleTimeoutMillis_ = idleTimeoutMillis;
        lastActivity_ = stack.now();
    }

    /* package */ FlowKey getKey() {
        return key_;
    }

    /* package */ long getLastActivity() {
        return lastActivity_;
    }

    /* package */ long getIdleTimeoutMillis() {
        return idleTimeoutMillis_;
    }

    /* package */ void open() {
        final ChannelFuture future = stack_.udpBootstrap(new UpstreamHandler()).bind(0);
        channel_ = future.channel();
        future.addListener(f -> {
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
        if (bound_) {
            write(payload);
        } else if (pending_.size() < MAX_PENDING) {
            pending_.add(payload);
        }
    }

    private void write(
            final byte[] payload) {
        if (channel_.isWritable()) {
            channel_.writeAndFlush(new DatagramPacket(Unpooled.wrappedBuffer(payload), upstream_));
        }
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

    private final class UpstreamHandler extends SimpleChannelInboundHandler<DatagramPacket> {

        @Override
        protected void channelRead0(
                final ChannelHandlerContext ctx,
                final DatagramPacket packet) {
            if (!upstream_.equals(packet.sender())) {
                return;
            }
            lastActivity_ = stack_.now();
            stack_.toClient(key_.clientIp(), buildPacket(key_.remoteIp(), key_.remotePort(), key_.clientIp(),
                    key_.clientPort(), ByteBufUtil.getBytes(packet.content()), stack_.nextIpId()));
        }

        @Override
        public void exceptionCaught(
                final ChannelHandlerContext ctx,
                final Throwable cause) {
            // E.g. ICMP port unreachable; the flow's idle timeout cleans up.
        }

    }

}
