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

import espresso.engine.loop.BatchedFlush;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelException;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.socket.ChannelInputShutdownEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nullable;
import java.net.InetSocketAddress;

/**
 * One TCP connection from a VPN client, terminated in userspace and relayed over an ordinary
 * socket from the server ("slirp" style): the client's handshake is answered only once the
 * upstream connect succeeds, bytes are relayed both ways, and each side's FIN is passed on. Its
 * {@link TcpReceiver} takes the client's data to the socket, and its {@link TcpSender} sends the
 * server's to the client, in segments built by {@link ClientSegments}.
 *
 * <p>What it measures goes to its client's {@link NetStack.Meter}: its round-trip samples, the
 * handshake's and those RFC 6298 times for the RTO, as the device's latency (the time from a
 * segment leaving Espresso to the device's ACK, over the tunnel and whatever link the device is
 * on); the upstream connect's time as the internet's; and how many data segments it sent, and
 * how many of them again, as the device's loss. It also keeps its own counts of all of these, and
 * the server name from the client's TLS ClientHello, for the device's live connections.
 *
 * <p>Confined to the event loop.
 */
final class TcpFlow implements BufferBudget.Waiter {

    private static final Logger LOG = LoggerFactory.getLogger(TcpFlow.class);

    /* package */ static final int MAX_WINDOW = 0xFFFF;

    /**
     * The most server data held for the client, sent or not, before upstream reads pause.
     */
    /* package */ static final int MAX_SEND_BUFFER = 1024 * 1024;

    /**
     * What each write of client data to the upstream socket costs beyond its bytes, counted
     * against the buffer budget until the write completes: the segment's array header, Netty's
     * buffer, outbound-buffer entry, promise and listener. A generous estimate: Netty itself
     * counts 96 bytes per entry. Uncounted, a device sending one-byte segments to a server that
     * doesn't read held about 250 bytes of heap for every byte the budget saw.
     */
    /* package */ static final int WRITE_OVERHEAD = 256;

    private static final long CLOSED_LINGER_MILLIS = 10_000L;
    private static final long NANOS_PER_MICRO = 1_000L;

    private enum State {
        CONNECTING,
        SYN_RECEIVED,
        ESTABLISHED,
        CLOSED
    }

    private final FlowManager stack_;
    private final FlowKey key_;
    private final BufferBudget.Device device_;
    private final InetSocketAddress upstream_;
    private final NetStack.Meter meter_;
    // Whether the upstream connect's time is a round trip to the internet.
    private final boolean timeConnect_;
    private final SendBuffer sendBuffer_;
    private final TcpReceiver receiver_;
    private final ClientSegments segments_;
    private final TcpSender sender_;

    private State state_;
    private Channel channel_;
    private BatchedFlush writer_;
    private boolean readPending_;
    private boolean upstreamEof_;

    private long lastActivity_;

    // For the live connections view.
    private final long openedAt_;
    private long bytesToClient_;
    private long connectMicros_;

    /* package */ TcpFlow(
            final FlowManager stack,
            final FlowKey key,
            final BufferBudget.Device device,
            final InetSocketAddress upstream,
            final TcpSegment syn,
            final NetStack.Meter meter,
            final boolean timeConnect) {
        state_ = State.CONNECTING;
        connectMicros_ = -1L;

        stack_ = stack;
        key_ = key;
        device_ = device;
        sendBuffer_ = new SendBuffer(stack.getBufferBudget(), device, MAX_SEND_BUFFER);
        upstream_ = upstream;
        meter_ = meter;
        timeConnect_ = timeConnect;
        receiver_ = new TcpReceiver(stack, device, syn);
        segments_ = new ClientSegments(stack, key, receiver_);
        sender_ = new TcpSender(this, segments_, stack, key, sendBuffer_, meter, syn);
        lastActivity_ = stack.now();
        openedAt_ = lastActivity_;
    }

    /* package */ FlowKey getKey() {
        return key_;
    }

    /* package */ NetStack.Meter getMeter() {
        return meter_;
    }

    /**
     * Shrinks the send buffer to what it holds, and frees it if empty (see {@link SendBuffer#trim()}).
     */
    /* package */ void trimSendBuffer() {
        sendBuffer_.trim();
    }

    /**
     * The device whose limits this flow counts against.
     */
    /* package */ BufferBudget.Device getDevice() {
        return device_;
    }

    /* package */ long getLastActivity() {
        return lastActivity_;
    }

    /* package */ boolean isHalfClosed() {
        return receiver_.isFinReceived() || upstreamEof_;
    }

    /* package */ boolean isSynReceived() {
        return state_ == State.SYN_RECEIVED;
    }

    /* package */ boolean isEstablished() {
        return state_ == State.ESTABLISHED;
    }

    /* package */ boolean isClosed() {
        return state_ == State.CLOSED;
    }

    /**
     * Whether the server has sent its FIN, or the upstream socket is gone.
     */
    /* package */ boolean isUpstreamEof() {
        return upstreamEof_;
    }

    /* package */ void connect() {
        final long started = stack_.nanoTime();
        final ChannelFuture future = stack_.tcpBootstrap(new UpstreamHandler(), this::readAllowance)
                .connect(upstream_);
        channel_ = future.channel();
        writer_ = new BatchedFlush(channel_);
        receiver_.attach(channel_, writer_);
        stack_.onLoop(future, f -> {
            if (state_ == State.CLOSED) {
                // Not a socket that was never created: closing Netty's stand-in for one throws.
                if (channel_.isOpen()) {
                    channel_.close();
                }
            } else if (f.isSuccess()) {
                connectMicros_ = (stack_.nanoTime() - started) / NANOS_PER_MICRO;
                if (timeConnect_) {
                    meter_.internetRoundTrip(connectMicros_);
                }

                state_ = State.SYN_RECEIVED;
                sender_.sendSynAck();
                sender_.armRetransmitTimer();
            } else {
                LOG.debug("{}: connect to {} failed: {}", key_, upstream_, f.cause().getMessage());
                // Refuse the client's connection, as the server would have.
                segments_.send(0, TcpSegment.RST | TcpSegment.ACK, new byte[0]);
                close(false);
            }
        });
    }

    /* package */ void onSegment(
            final TcpSegment segment) {
        lastActivity_ = stack_.now();
        if (segment.has(TcpSegment.RST)) {
            close(false);
            return;
        }

        if (segment.has(TcpSegment.SYN)) {
            // A retransmitted SYN: our SYN-ACK was lost.
            if (state_ == State.SYN_RECEIVED && segment.sequence() + 1 == receiver_.rcvNxt()) {
                sender_.sendSynAck();
            }

            return;
        }

        if (state_ == State.CLOSED && segment.has(TcpSegment.FIN)) {
            // Our ACK of the client's FIN was lost.
            sender_.sendAck();
            return;
        }

        if (state_ == State.CONNECTING || state_ == State.CLOSED) {
            return;
        }

        if (segment.has(TcpSegment.ACK)) {
            onAck(segment);
            if (state_ == State.CLOSED) {
                return;
            }
        }

        if (state_ == State.ESTABLISHED && (segment.payload().length > 0 || segment.has(TcpSegment.FIN))) {
            // Data or a FIN, in order or not, is always answered with an ACK.
            receiver_.onData(segment);
            sender_.sendAck();
        }

        maybeFinish();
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
        final String state = switch (state_) {
            case CONNECTING, SYN_RECEIVED -> "connecting";
            case ESTABLISHED -> isHalfClosed() ? "closing" : "open";
            case CLOSED -> "closed";
        };
        final String serverName = receiver_.getServerName();
        final String host = serverName != null ? serverName : resolvedName;
        final String source = hostSource(serverName, resolvedName);

        return new NetStack.Connection("TCP", state, key_.clientPort(), key_.remoteIp(), key_.remotePort(),
                host != null ? host : "", source, receiver_.getBytesFromClient(), bytesToClient_,
                sender_.getLowestRttMicros(), connectMicros_, sender_.getSegmentsSent(),
                sender_.getSegmentsRetransmitted(), now - openedAt_, now - lastActivity_);
    }

    /**
     * How much more the upstream socket may read now: what the send buffer can take in, within
     * its limit and the device's buffer budget. Each read is sized to it ({@link
     * BudgetedRecvAllocator}), so a flow can't take in more than either allows.
     */
    /* package */ long readAllowance() {
        if (state_ == State.CLOSED) {
            return 0L;
        }

        return sendBuffer_.allowance();
    }

    /**
     * Called by the stack once buffer budget is free again: resume reading, and tell the client
     * the window may have reopened.
     */
    @Override
    public void onBudgetAvailable() {
        if (state_ == State.ESTABLISHED) {
            sender_.sendAck();
            requestRead();
        }
    }

    /**
     * Closes the flow and the upstream socket.
     *
     * <p>{@code resetUpstream}: true to abort the upstream connection rather than close it cleanly.
     */
    /* package */ void close(
            final boolean resetUpstream) {
        state_ = State.CLOSED;
        sender_.stop();
        if (channel_ != null && channel_.isOpen()) {
            if (resetUpstream) {
                // SO_LINGER 0 makes close() send RST instead of FIN. Best effort: some systems
                // refuse it on a socket that is already half closed.
                try {
                    channel_.config().setOption(ChannelOption.SO_LINGER, 0);
                } catch (final ChannelException e) {
                    LOG.debug("{}: could not set SO_LINGER: {}", key_, e.getMessage());
                }
            } else {
                writer_.flushNow();
            }

            channel_.close();
        }

        sendBuffer_.release();
        stack_.removeTcp(this);
    }

    /**
     * Aborts the flow toward the client too, e.g. when the client's IKE SA is gone.
     */
    /* package */ void abort() {
        if (state_ != State.CLOSED) {
            sender_.sendReset();
        }

        close(true);
    }

    private void onAck(
            final TcpSegment segment) {
        if (state_ == State.SYN_RECEIVED) {
            if (sender_.onHandshakeAck(segment)) {
                state_ = State.ESTABLISHED;
                requestRead();
            }

            return;
        }

        if (sender_.onAck(segment)) {
            requestRead();
        }
    }

    private void requestRead() {
        if (!wantsRead()) {
            return;
        }

        if (sendBuffer_.allowance() <= 0L) {
            // The send buffer is full, and this device, or every device together, holds as much as
            // the stack allows: wait to be woken.
            stack_.waitForBufferBudget(this);
            return;
        }

        readPending_ = true;
        channel_.read();
    }

    /**
     * Whether to pull another read from the upstream socket: established, the server not done,
     * no read pending, and room in the send buffer.
     */
    private boolean wantsRead() {
        if (state_ != State.ESTABLISHED || upstreamEof_ || readPending_) {
            return false;
        }

        return channel_.isActive() && sendBuffer_.readableBytes() < MAX_SEND_BUFFER;
    }

    private void maybeFinish() {
        if (receiver_.isFinReceived() && sender_.isFinAcked()) {
            // Both directions are closed. Linger briefly to re-ACK a retransmitted FIN.
            state_ = State.CLOSED;
            sender_.stop();
            stack_.schedule(CLOSED_LINGER_MILLIS, () -> close(false));
        }
    }

    /**
     * Where a connection's host name came from: the TLS server name, else the client's DNS
     * lookup, else nowhere.
     */
    private static String hostSource(
            @Nullable final String serverName,
            @Nullable final String resolvedName) {
        if (serverName != null) {
            return NetStack.Connection.FROM_TLS;
        } else if (resolvedName != null) {
            return NetStack.Connection.FROM_DNS;
        }

        return "";
    }

    /**
     * Receives from the upstream socket. Reads are pulled ({@code autoRead} is off) only while
     * the send buffer has room, which is what applies the client's backpressure to the server.
     */
    private final class UpstreamHandler extends ChannelInboundHandlerAdapter {

        @Override
        public void channelRead(
                final ChannelHandlerContext ctx,
                final Object msg) {
            final ByteBuf data = (ByteBuf) msg;
            try {
                if (state_ != State.CLOSED) {
                    bytesToClient_ += data.readableBytes();
                    sendBuffer_.write(data);
                    lastActivity_ = stack_.now();
                }
            } finally {
                data.release();
            }
        }

        @Override
        public void channelReadComplete(
                final ChannelHandlerContext ctx) {
            readPending_ = false;
            sender_.trySend();
            requestRead();
        }

        @Override
        public void channelWritabilityChanged(
                final ChannelHandlerContext ctx) {
            if (ctx.channel().isWritable() && state_ == State.ESTABLISHED) {
                // Our window reopened: tell the client.
                sender_.sendAck();
            }
        }

        @Override
        public void userEventTriggered(
                final ChannelHandlerContext ctx,
                final Object event) {
            if (event instanceof ChannelInputShutdownEvent) {
                // The server sent FIN. Keep the socket open for whatever the client still
                // sends, and pass the FIN on after the server's data.
                upstreamEof_ = true;
                readPending_ = false;
                sender_.trySend();
            }
        }

        @Override
        public void channelInactive(
                final ChannelHandlerContext ctx) {
            upstreamEof_ = true;
            readPending_ = false;
            if (state_ == State.ESTABLISHED) {
                sender_.trySend();
            }
        }

        @Override
        public void exceptionCaught(
                final ChannelHandlerContext ctx,
                final Throwable cause) {
            LOG.debug("{}: upstream error: {}", key_, cause.getMessage());
            abort();
        }

    }

}
