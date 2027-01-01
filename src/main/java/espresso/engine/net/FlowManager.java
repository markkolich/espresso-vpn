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
import com.google.common.collect.Maps;
import espresso.engine.loop.NettyLoop;
import espresso.engine.loop.Scheduler.Cancellable;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelOption;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.WriteBufferWaterMark;

import javax.annotation.Nullable;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * The open flows of a {@link NetStack}, and what they use of it: the event loop's clock and
 * timers, upstream sockets, the buffer budget, IP ids, and the way back to clients. Idle flows
 * are reaped every {@link #REAP_INTERVAL_MILLIS}. Confined to the event loop.
 */
final class FlowManager {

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
     * an allocation: the kernel only uses it while datagrams wait. On Linux,
     * {@code net.core.rmem_max} must be at least this to get all of it.
     */
    private static final int UPSTREAM_UDP_RECEIVE_BUFFER = 1024 * 1024;

    /**
     * The receive and send buffer each upstream TCP socket asks for, so the kernel memory behind a
     * flow is bounded: left to Linux's autotuning, each could grow to {@code net.ipv4.tcp_rmem}'s
     * or {@code tcp_wmem}'s maximum (several megabytes) while its client or server wasn't reading,
     * outside the buffer budget, and one device's flows could take the kernel's TCP memory from
     * every service on the host. A megabyte still lets one flow run at about 160 Mbit/s to or from
     * a server 50 ms away (256 KiB held uploads to about 40). Linux counts double the request, so
     * a flow stalled both ways holds about 4 MiB: {@code network.max-tcp-flows} bounds the total.
     * Setting it turns autotuning off, so on Linux {@code net.core.rmem_max} and {@code wmem_max}
     * must be at least this, or the socket gets less.
     */
    /* package */ static final int UPSTREAM_TCP_SOCKET_BUFFER = 1024 * 1024;

    private static final long REAP_INTERVAL_MILLIS = 15_000L;

    private final NettyLoop loop_;
    private final NetStackSettings settings_;
    private final NetStack.ClientSink sink_;
    private final NetStackStats stats_;
    private final Destinations destinations_;
    private final Hostnames hostnames_;

    private final Map<FlowKey, TcpFlow> tcp_;
    private final Map<FlowKey, UdpFlow> udp_;

    /**
     * Each device's open flows, and the TCP data held right now across every flow: unacknowledged
     * data for clients plus data accepted from clients that the upstream sockets have not written
     * yet.
     */
    private final BufferBudget budget_;

    private int ipId_;
    private Cancellable reaper_;

    /* package */ FlowManager(
            final NettyLoop loop,
            final NetStackSettings settings,
            final NetStack.ClientSink sink,
            final NetStackStats stats,
            final Destinations destinations,
            final Hostnames hostnames) {
        tcp_ = Maps.newHashMap();
        udp_ = Maps.newHashMap();

        loop_ = loop;
        settings_ = settings;
        sink_ = sink;
        stats_ = stats;
        destinations_ = destinations;
        hostnames_ = hostnames;
        budget_ = new BufferBudget(settings.maxBufferedBytes(), settings.maxBufferedBytesPerDevice(),
                settings.maxFlowsPerClient(), settings.maxTcpFlows(), settings.maxTcpFlowsShare());
    }

    /* package */ void start() {
        reaper_ = loop_.schedule(REAP_INTERVAL_MILLIS, this::reapIdleFlows);
    }

    /* package */ void stop() {
        if (reaper_ != null) {
            reaper_.cancel();
        }

        ImmutableList.copyOf(tcp_.values()).forEach(flow -> flow.close(true));
        ImmutableList.copyOf(udp_.values()).forEach(UdpFlow::close);
    }

    /**
     * The open TCP flows' keys, a live view.
     */
    /* package */ Set<FlowKey> getTcpFlowKeys() {
        return tcp_.keySet();
    }

    @Nullable
    /* package */ TcpFlow getTcpFlow(
            final FlowKey key) {
        return tcp_.get(key);
    }

    @Nullable
    /* package */ UdpFlow getUdpFlow(
            final FlowKey key) {
        return udp_.get(key);
    }

    /**
     * Adds a new TCP flow, counts it, and connects it upstream.
     */
    /* package */ void openTcp(
            final FlowKey key,
            final TcpFlow flow) {
        tcp_.put(key, flow);
        destinations_.countForwardOpened(key.remoteIp(), key.remotePort());
        flow.getMeter().opened();
        stats_.countTcpFlowOpened();

        stats_.setTcpFlows(tcp_.size());
        flow.connect();
    }

    /**
     * Adds a new UDP flow, counts it, and opens its socket.
     */
    /* package */ void openUdp(
            final FlowKey key,
            final UdpFlow flow) {
        udp_.put(key, flow);
        stats_.countUdpFlowOpened();
        stats_.setUdpFlows(udp_.size());

        flow.open();
    }

    /**
     * Drops every flow of a client whose tunnel is gone.
     */
    /* package */ void clientGone(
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
    /* package */ List<NetStack.Connection> connections(
            final int clientIp) {
        final long now = now();
        final ImmutableList.Builder<NetStack.Connection> connections = ImmutableList.builder();
        tcp_.values().stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp)
                .forEach(flow -> connections.add(flow.connection(now, destinations_.nameOf(flow.getKey()))));
        udp_.values().stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp && !flow.isDns())
                .forEach(flow -> connections.add(flow.connection(now, destinations_.nameOf(flow.getKey()))));

        return connections.build();
    }

    /**
     * How many DNS lookups a client has in flight.
     */
    /* package */ int dnsLookups(
            final int clientIp) {
        return (int) udp_.values().stream()
                .filter(flow -> flow.getKey().clientIp() == clientIp && flow.isDns())
                .count();
    }

    /* package */ void learnHostnames(
            final int clientIp,
            final byte[] response) {
        hostnames_.learn(clientIp, response);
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

    /* package */ long getBufferedBytes() {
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
        stats_.countPacketToClient();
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
     * <p>{@code handler}: the socket's handler. {@code readAllowance}: how much more the flow may
     * read now: each read is sized to it.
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
                .option(ChannelOption.SO_RCVBUF, UPSTREAM_TCP_SOCKET_BUFFER)
                .option(ChannelOption.SO_SNDBUF, UPSTREAM_TCP_SOCKET_BUFFER)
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
            budget_.closeFlow(flow.getDevice(), BufferBudget.FlowKind.TCP);
            stats_.setTcpFlows(tcp_.size());
        }
    }

    /* package */ void removeUdp(
            final UdpFlow flow) {
        if (udp_.remove(flow.getKey(), flow)) {
            budget_.closeFlow(flow.getDevice(), flow.getKind());
            stats_.setUdpFlows(udp_.size());
        }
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
            if (flow.isIdle(now)) {
                flow.close();
            }
        }

        reaper_ = loop_.schedule(REAP_INTERVAL_MILLIS, this::reapIdleFlows);
    }

}
